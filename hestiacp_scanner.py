#!/usr/bin/env python3
"""Detection-only triage for the HestiaCP December 2026 batch.

Eleven CVEs published 11 Dec 2026 against Hestia Control Panel
(HestiaCP), the open-source web hosting panel (panel on :8083):

  CVE-2026-84976  CVSS 3.1 9.8  unauthenticated root shell via the
                                web-terminal session parser mismatch
                                (record: fixed 1.9.6; code: fix is in
                                the 1.9.5 tag, see below)
  CVE-2026-84979  CVSS 3.1 9.9  panel user to root via cron newline
                                injection (fixed 1.9.5)
  CVE-2026-84981  CVSS 3.1 9.9  panel user to root via double eval
                                of stored values (fixed 1.9.5)
  CVE-2026-84984  CVSS 3.1 9.9  panel user to root via quote-bearing
                                web.conf paths (fixed 1.9.7)
  CVE-2026-137009 CVSS 3.1 9.9  panel user to root via unescaped
                                restic restore queue write (fixed 1.9.8)
  CVE-2026-84980  CVSS 3.1 8.8  panel user to root via nested quoting
                                in the restore queue (fixed 1.9.7)
  CVE-2026-84982  CVSS 3.1 8.8  broken admin check, privileged cron
                                and admin password reset (fixed 1.9.7)
  CVE-2026-84983  CVSS 3.1 8.8  SQL injection via the database
                                password field (fixed 1.9.7)
  CVE-2026-84977  CVSS 3.1 8.6  CF-Connecting-IP trusted from any
                                client, IP spoofing (fixed 1.9.5)
  CVE-2026-84978  CVSS 4.0 7.0  stored XSS in self-signed certificate
                                fields (fixed 1.9.5)
  CVE-2026-137010 CVSS 3.1 6.5  non-root administrator takes over the
                                ROOT_USER account (fixed 1.9.8)

Batch minimum safe version is 1.9.8; the current line is 1.10.x
(1.10.10 at writing). No payloads, no login attempts, no session
markers: remote mode reads the version the login page prints in its
own asset URLs and checks whether the web-terminal route answers,
nothing more.

The record-vs-code trap: the CVE-2026-84976 record names 1.9.6 as
the fix, but the 1.9.5 tag already ships the fixed
src/deb/web-terminal/server.js (it calls web-terminal-session-auth.php
and refuses sessions the helper does not confirm). The 1.9.4 tag
parses the session file with plain string splitting. This scanner
grades 1.9.5 as PATCHED for CVE-2026-84976 and says why, in the
output, every time.
"""
import argparse
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

BATCH_SAFE = (1, 9, 8)
CURRENT_LINE = "1.10.10"

# fixed: first patched release per the CVE record.
# fixed_code: first release whose shipped code contains the fix,
#   when that differs from the record (CVE-2026-84976 only).
# from_ver: first affected release, None = every earlier release.
# needs: precondition for exploitation:
#   terminal   web terminal enabled
#   panel_user a non-admin panel account exists
#   admin      a non-root administrator account exists
#   network    reachable, no account (IP-trust flaw; see notes)
CVES = [
    {
        "id": "CVE-2026-84976", "cvss": 9.8,
        "title": "unauthenticated root shell via web-terminal session parsing mismatch",
        "fixed": (1, 9, 6), "fixed_code": (1, 9, 5),
        "from_ver": (1, 9, 0), "needs": "terminal",
    },
    {
        "id": "CVE-2026-84979", "cvss": 9.9,
        "title": "panel user to root via cron newline injection and double eval",
        "fixed": (1, 9, 5), "fixed_code": None,
        "from_ver": None, "needs": "panel_user", "impact": "reach root",
    },
    {
        "id": "CVE-2026-84981", "cvss": 9.9,
        "title": "panel user to root via stored values evaluated twice by root",
        "fixed": (1, 9, 5), "fixed_code": None,
        "from_ver": None, "needs": "panel_user",
    },
    {
        "id": "CVE-2026-84984", "cvss": 9.9,
        "title": "panel user to root via quote-bearing web.conf paths in panel search",
        "fixed": (1, 9, 7), "fixed_code": None,
        "from_ver": None, "needs": "panel_user",
    },
    {
        "id": "CVE-2026-137009", "cvss": 9.9,
        "title": "panel user to root via unescaped restic restore queue write",
        "fixed": (1, 9, 8), "fixed_code": None,
        "from_ver": (1, 9, 0), "needs": "panel_user",
    },
    {
        "id": "CVE-2026-84980", "cvss": 8.8,
        "title": "panel user to root via nested quoting in the backup restore queue",
        "fixed": (1, 9, 7), "fixed_code": None,
        "from_ver": None, "needs": "panel_user",
    },
    {
        "id": "CVE-2026-84982", "cvss": 8.8,
        "title": "broken admin check allows privileged cron and admin password reset",
        "fixed": (1, 9, 7), "fixed_code": None,
        "from_ver": None, "needs": "panel_user",
        "impact": "schedule privileged commands and reset an administrator password",
    },
    {
        "id": "CVE-2026-84983", "cvss": 8.8,
        "title": "SQL injection through the database password field",
        "fixed": (1, 9, 7), "fixed_code": None,
        "from_ver": None, "needs": "panel_user",
        "impact": "inject SQL through the database password field",
    },
    {
        "id": "CVE-2026-84977", "cvss": 8.6,
        "title": "CF-Connecting-IP header trusted from any client (IP spoofing)",
        "fixed": (1, 9, 5), "fixed_code": None,
        "from_ver": (1, 2, 0), "needs": "network",
    },
    {
        "id": "CVE-2026-84978", "cvss": 7.0,
        "title": "stored XSS in self-signed certificate fields (admin login-as)",
        "fixed": (1, 9, 5), "fixed_code": None,
        "from_ver": None, "needs": "panel_user",
        "impact": "store script that runs when an administrator logs in as that user",
    },
    {
        "id": "CVE-2026-137010", "cvss": 6.5,
        "title": "non-root administrator takes over the ROOT_USER account",
        "fixed": (1, 9, 8), "fixed_code": None,
        "from_ver": (1, 6, 0), "needs": "admin",
    },
]

VERSION_RE = re.compile(
    r"(?<!\d)v?(?P<maj>\d+)\.(?P<min>\d+)\.(?P<pat>\d+)"
    r"(?P<suffix>[-+][0-9A-Za-z.\-]+)?"
)
BARE_RE = re.compile(r"^\s*(?:hestia\w*[:/ ]*)?v?(\d+)\.(\d+)\s*$", re.IGNORECASE)
# Login-page asset version: JS_LATEST_UPDATE is "v=" . VERSION on
# release installs with DEBUG_MODE=false (web/inc/main.php), printed
# by web/templates/includes/css.php and js.php.
ASSET_VER_RE = re.compile(
    r"(?:default\.min\.css|main\.min\.js|alpinejs(?:-collapse)?\.min\.js)"
    r"\?v=(\d+)\.(\d+)\.(\d+)"
)
ASSET_DEBUG_RE = re.compile(
    r"(?:default\.min\.css|main\.min\.js)\?r=(\d+)"
)


def parse_version(text):
    """Return (tuple_or_None, note). 3-part tuple, or 2-part for bare."""
    if not text:
        return None, "no version supplied"
    text = str(text).strip()
    m = BARE_RE.match(text)
    if m:
        return (int(m.group(1)), int(m.group(2))), "bare release, patch level unknown"
    m = VERSION_RE.search(text)
    if not m:
        return None, "no x.y.z version found in %r" % text[:60]
    ver = (int(m.group("maj")), int(m.group("min")), int(m.group("pat")))
    suffix = (m.group("suffix") or "").lower()
    if any(s in suffix for s in ("snapshot", "rc", "beta", "alpha", "dev")):
        return ver, "pre-release build (%s), grade with care" % suffix
    return ver, ""


def fmt_ver(ver):
    if ver is None:
        return "unknown"
    return ".".join(str(x) for x in ver)


def cmp_bare(ver, fixed):
    """Compare a possibly-bare version against a 3-part fixed version.

    Returns -1 (below fixed), 0 (at/above fixed), None (bare release
    level matches the fixed release, patch level decides).
    """
    if len(ver) == 3:
        return -1 if ver < fixed else 0
    pair = (ver[0], ver[1])
    fixed_pair = (fixed[0], fixed[1])
    if pair < fixed_pair:
        return -1
    if pair > fixed_pair:
        return 0
    return None


def below_from(ver, from_ver):
    """True when the version is provably before the affected range."""
    if from_ver is None:
        return False
    if len(ver) == 3:
        return ver < from_ver
    return (ver[0], ver[1]) < (from_ver[0], from_ver[1])


def grade_one(cve, ver, posture, code_state=None):
    """Grade one CVE. posture keys: terminal (True/False/None),
    panel_users (bool), single_admin (bool), cloudflare_locked (bool).
    code_state: optional dict from a local tree (server.js check)."""
    finding = {"cve": cve["id"], "cvss": cve["cvss"],
               "title": cve["title"], "status": "UNKNOWN", "detail": ""}
    if ver is None:
        finding["detail"] = "no version to grade against"
        return finding
    # Local code evidence settles CVE-2026-84976 directly.
    if cve["id"] == "CVE-2026-84976" and code_state:
        if code_state.get("terminal_parser") == "auth-helper":
            finding["status"] = "PATCHED"
            finding["detail"] = (
                "local server.js calls web-terminal-session-auth.php and "
                "refuses unconfirmed sessions; the vulnerable parser is gone"
            )
            return finding
        if code_state.get("terminal_parser") == "string-split":
            if posture.get("terminal") is False:
                finding["status"] = "NOT-EXPOSED"
                finding["detail"] = (
                    "local server.js still parses sessions by string "
                    "splitting, but the web terminal is disabled"
                )
            else:
                finding["status"] = "VULNERABLE"
                finding["detail"] = (
                    "local server.js parses the session file by string "
                    "splitting (pre-fix parser) and the terminal is on"
                )
            return finding
    if below_from(ver, cve["from_ver"]):
        finding["status"] = "NOT-AFFECTED"
        finding["detail"] = "affected range starts at %s" % fmt_ver(cve["from_ver"])
        return finding
    effective_fixed = cve["fixed_code"] or cve["fixed"]
    rel = cmp_bare(ver, effective_fixed)
    if rel is None:
        finding["detail"] = (
            "bare %s does not settle a %s fix boundary; supply the patch level"
            % (fmt_ver(ver), fmt_ver(effective_fixed))
        )
        return finding
    if rel == 0:
        finding["status"] = "PATCHED"
        if cve["fixed_code"] and len(ver) == 3 and ver == cve["fixed_code"]:
            finding["detail"] = (
                "the CVE record names %s, but the %s tag already ships the "
                "fixed server.js (session-auth helper); graded on the code"
                % (fmt_ver(cve["fixed"]), fmt_ver(ver))
            )
        else:
            finding["detail"] = "fixed in %s" % fmt_ver(cve["fixed"])
        return finding
    # In the affected range: apply the exploitation precondition.
    needs = cve["needs"]
    if needs == "terminal":
        if posture.get("terminal") is False:
            finding["status"] = "NOT-EXPOSED"
            finding["detail"] = (
                "version is in range, but the flaw needs the web terminal "
                "enabled and it is off; the code stays vulnerable if the "
                "terminal is ever switched on"
            )
        elif posture.get("terminal") is True:
            finding["status"] = "VULNERABLE"
            finding["detail"] = (
                "web terminal is up on a pre-fix parser; an unauthenticated "
                "network attacker can reach a root shell"
            )
        else:
            finding["status"] = "VULNERABLE"
            finding["detail"] = (
                "in range; exploitable unauthenticated IF the web terminal "
                "is enabled (pass --terminal-disabled, or use --url / "
                "--local, to settle it)"
            )
    elif needs == "panel_user":
        if posture.get("panel_users") is False:
            finding["status"] = "NOT-EXPOSED"
            finding["detail"] = (
                "version is in range, but exploitation needs a non-admin "
                "panel account and none exists"
            )
        else:
            finding["status"] = "VULNERABLE"
            finding["detail"] = (
                "in range; any non-admin panel account can %s "
                "(fixed in %s)" % (cve.get("impact", "reach root"),
                                   fmt_ver(cve["fixed"]))
            )
    elif needs == "admin":
        if posture.get("single_admin"):
            finding["status"] = "NOT-EXPOSED"
            finding["detail"] = (
                "version is in range, but takeover needs a non-root "
                "administrator account and the panel has only ROOT_USER"
            )
        else:
            finding["status"] = "VULNERABLE"
            finding["detail"] = (
                "in range; a non-root administrator can take over ROOT_USER "
                "(fixed in %s)" % fmt_ver(cve["fixed"])
            )
    else:  # network (CVE-2026-84977)
        if posture.get("cloudflare_locked"):
            finding["status"] = "NOT-EXPOSED"
            finding["detail"] = (
                "version trusts CF-Connecting-IP, but the origin only "
                "accepts Cloudflare traffic, so the header cannot be "
                "forged from outside"
            )
        else:
            finding["status"] = "VULNERABLE"
            finding["detail"] = (
                "in range; any client can spoof its source IP via "
                "CF-Connecting-IP, defeating IP allowlists and fail2ban "
                "(fixed in %s)" % fmt_ver(cve["fixed"])
            )
    return finding


def grade(ver, posture, code_state=None):
    return [grade_one(cve, ver, posture, code_state) for cve in CVES]


def overall(findings):
    statuses = [f["status"] for f in findings]
    if "VULNERABLE" in statuses:
        return "VULNERABLE", 1
    if "UNKNOWN" in statuses:
        return "UNKNOWN", 2
    return "CLEAN", 0


# ---------------------------------------------------------------- local

def read_local(root):
    """Read version and posture from a HestiaCP install tree.

    Looks at conf/hestia.conf (VERSION, WEB_TERMINAL), the shipped
    web-terminal server.js parser, and data/users for panel accounts.
    """
    out = {"version": None, "version_note": "", "terminal": None,
           "panel_users": None, "code_state": {}, "evidence": []}
    conf_path = os.path.join(root, "conf", "hestia.conf")
    if os.path.isfile(conf_path):
        try:
            with open(conf_path, "r", encoding="utf-8", errors="replace") as fh:
                conf = fh.read()
        except OSError as exc:
            conf = ""
            out["evidence"].append("hestia.conf unreadable: %s" % exc)
        m = re.search(r"(?m)^VERSION=['\"]?([0-9][^'\"\s]*)", conf)
        if m:
            out["version"], out["version_note"] = parse_version(m.group(1))
            out["evidence"].append("conf/hestia.conf VERSION=%s" % m.group(1))
        m = re.search(r"(?m)^WEB_TERMINAL=['\"]?(true|false)", conf)
        if m:
            out["terminal"] = m.group(1) == "true"
            out["evidence"].append("conf/hestia.conf WEB_TERMINAL=%s" % m.group(1))
    server_js = os.path.join(root, "src", "deb", "web-terminal", "server.js")
    if not os.path.isfile(server_js):
        server_js = os.path.join(root, "web-terminal", "server.js")
    if os.path.isfile(server_js):
        try:
            with open(server_js, "r", encoding="utf-8", errors="replace") as fh:
                js = fh.read()
        except OSError:
            js = ""
        if "web-terminal-session-auth" in js:
            out["code_state"]["terminal_parser"] = "auth-helper"
            out["evidence"].append("server.js uses the session-auth helper (fixed parser)")
        elif "user|s:" in js:
            out["code_state"]["terminal_parser"] = "string-split"
            out["evidence"].append("server.js splits the session file on user|s: (vulnerable parser)")
        if out["terminal"] is None:
            out["terminal"] = True
            out["evidence"].append("web-terminal server.js present on disk")
    users_dir = os.path.join(root, "data", "users")
    if os.path.isdir(users_dir):
        try:
            users = [d for d in os.listdir(users_dir)
                     if os.path.isdir(os.path.join(users_dir, d))]
        except OSError:
            users = []
        if users:
            out["panel_users"] = len(users) > 1
            out["evidence"].append("data/users holds %d account(s)" % len(users))
    return out


# ---------------------------------------------------------------- remote

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch(url, timeout, headers=None, insecure=False):
    """GET a URL. Returns (status, body_text, final_url, tls_note)."""
    hdrs = {"User-Agent": "hestiacp-scanner (detection-only triage)"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    ctx = ssl._create_unverified_context() if insecure else None
    tls_note = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(262144).decode("utf-8", "replace")
            return resp.status, body, resp.geturl(), tls_note
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536).decode("utf-8", "replace")
        except Exception:
            body = ""
        return exc.code, body, url, tls_note
    except (ssl.SSLError, urllib.error.URLError) as exc:
        is_ssl_error = isinstance(exc, ssl.SSLError) or (
            isinstance(exc, urllib.error.URLError)
            and isinstance(getattr(exc, "reason", None), ssl.SSLError)
        )
        if is_ssl_error and not insecure:
            # Panels commonly ship self-signed certificates. Detection
            # of your own panel should not die on that; retry once
            # unverified and say so in the output.
            status, body, final, _ = _fetch(url, timeout, headers, insecure=True)
            return status, body, final, "TLS verification failed (%s); retried unverified" % exc
        return None, "", url, "fetch failed: %s" % exc


def probe_remote(base_url, timeout=10):
    """Fingerprint a live panel with plain GETs only.

    1. GET /login/ and read the asset version the page prints.
    2. GET /_shell/ (plain, then a bare WebSocket handshake with no
       cookie and no forwarded-for header) to see whether the
       web-terminal service answers. 502 means the route is proxied
       to a service that is not running.
    """
    out = {"version": None, "version_note": "", "terminal": None,
           "is_hestia": False, "evidence": [], "tls_note": ""}
    base = base_url.rstrip("/")
    if not re.match(r"^https?://", base):
        base = "https://" + base
    status, body, final, tls_note = _fetch(base + "/login/", timeout)
    out["tls_note"] = tls_note
    if status is None:
        out["evidence"].append("GET /login/ failed: %s" % tls_note)
        return out
    out["evidence"].append("GET /login/ -> HTTP %s" % status)
    markers = 0
    if 'action="/login/"' in body or "login-form" in body:
        markers += 1
        out["evidence"].append("login form posts to /login/")
    if "/images/logo.svg" in body:
        markers += 1
        out["evidence"].append("panel logo at /images/logo.svg")
    m = ASSET_VER_RE.search(body)
    if m:
        markers += 1
        out["version"] = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        out["evidence"].append(
            "asset URLs print v=%s (JS_LATEST_UPDATE = VERSION on release installs)"
            % fmt_ver(out["version"])
        )
    elif ASSET_DEBUG_RE.search(body):
        out["version_note"] = (
            "asset URLs carry ?r=<timestamp>: DEBUG_MODE or a non-release "
            "branch, so the login page does not print the version"
        )
        out["evidence"].append(out["version_note"])
    out["is_hestia"] = markers >= 2 or (markers >= 1 and m is not None)
    if not out["is_hestia"]:
        out["evidence"].append("response does not fingerprint as HestiaCP")
        return out
    # Web-terminal differential.
    status, _body, _final, _ = _fetch(base + "/_shell/", timeout)
    out["evidence"].append("GET /_shell/ -> HTTP %s" % status)
    if status in (502, 503, 504):
        out["terminal"] = False
        out["evidence"].append("terminal route is proxied to a service that is not running")
        return out
    if status in (401, 403, 426):
        out["terminal"] = True
        out["evidence"].append("terminal service answered the plain GET")
        return out
    if status in (404, 410):
        out["evidence"].append("no /_shell/ route on this panel; terminal state unknown")
        return out
    # Ambiguous plain-GET answer: one bare handshake attempt, no
    # cookie, no session data, no forwarded-for header. An
    # unauthenticated handshake is refused; the refusal itself is
    # the signal that the service is up.
    ws_headers = {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "aGVzdGlhY3Atc2Nhbm5lcg==",
    }
    status, _body, _final, _ = _fetch(base + "/_shell/", timeout, headers=ws_headers)
    out["evidence"].append("GET /_shell/ (bare handshake, no cookie) -> HTTP %s" % status)
    if status in (401, 403, 426):
        out["terminal"] = True
        out["evidence"].append("terminal service refused the unauthenticated handshake: it is up")
    elif status in (502, 503, 504):
        out["terminal"] = False
        out["evidence"].append("terminal service is not running")
    elif status == 101:
        out["terminal"] = True
        out["evidence"].append("terminal service accepted the handshake upgrade (connection closed immediately)")
    else:
        out["evidence"].append("terminal state could not be settled remotely")
    return out


# ---------------------------------------------------------------- output

def print_report(name, ver, ver_note, posture, findings, evidence):
    verdict, _code = overall(findings)
    print("== %s ==" % name)
    print("version: %s%s" % (fmt_ver(ver), (" (%s)" % ver_note) if ver_note else ""))
    term = posture.get("terminal")
    print("web terminal: %s" % ("enabled" if term is True else
                                "disabled" if term is False else "unknown"))
    print("batch minimum safe: %s (current line %s)" % (fmt_ver(BATCH_SAFE), CURRENT_LINE))
    for ev in evidence or []:
        print("  evidence: %s" % ev)
    for f in findings:
        print("  [%s] %s (CVSS %.1f) %s" % (f["status"], f["cve"], f["cvss"], f["title"]))
        if f["detail"]:
            print("      %s" % f["detail"])
    print("verdict: %s" % verdict)
    print()
    return verdict


def build_posture(args, remote=None, local=None):
    posture = {"terminal": None, "panel_users": None,
               "single_admin": False, "cloudflare_locked": False}
    if local:
        if local.get("terminal") is not None:
            posture["terminal"] = local["terminal"]
        if local.get("panel_users") is not None:
            posture["panel_users"] = local["panel_users"]
    if remote and remote.get("terminal") is not None:
        posture["terminal"] = remote["terminal"]
    if args.terminal_enabled:
        posture["terminal"] = True
    if args.terminal_disabled:
        posture["terminal"] = False
    if args.no_panel_users:
        posture["panel_users"] = False
    if args.single_admin:
        posture["single_admin"] = True
    if args.cloudflare_locked_origin:
        posture["cloudflare_locked"] = True
    return posture


def run_inventory(path):
    with open(path, "r", encoding="utf-8") as fh:
        fleet = json.load(fh)
    results = []
    worst = 0
    for item in fleet:
        ver, note = parse_version(item.get("version"))
        posture = {
            "terminal": item.get("terminal_enabled"),
            "panel_users": item.get("panel_users"),
            "single_admin": bool(item.get("single_admin")),
            "cloudflare_locked": bool(item.get("cloudflare_locked_origin")),
        }
        findings = grade(ver, posture)
        verdict, code = overall(findings)
        worst = max(worst, code)
        results.append({"name": item.get("name", "unnamed"),
                        "version": fmt_ver(ver), "verdict": verdict,
                        "findings": findings})
    return results, worst


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Detection-only triage for the HestiaCP December 2026 batch "
                    "(11 CVEs, batch minimum safe 1.9.8). No payloads, no logins.")
    ap.add_argument("--version", help="grade one deployment, e.g. 1.9.4")
    ap.add_argument("--url", help="fingerprint a live panel, e.g. https://panel.example.com:8083")
    ap.add_argument("--local", action="store_true", help="grade a local install tree")
    ap.add_argument("--local-root", default="/usr/local/hestia",
                    help="install root for --local (default /usr/local/hestia)")
    ap.add_argument("--inventory-json", help="grade a fleet from a JSON file")
    ap.add_argument("--list", action="store_true", help="print the CVE table")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--terminal-enabled", action="store_true",
                    help="the web terminal is enabled (CVE-2026-84976 precondition)")
    ap.add_argument("--terminal-disabled", action="store_true",
                    help="the web terminal is disabled")
    ap.add_argument("--no-panel-users", action="store_true",
                    help="no non-admin panel accounts exist")
    ap.add_argument("--single-admin", action="store_true",
                    help="only the ROOT_USER administrator exists")
    ap.add_argument("--cloudflare-locked-origin", action="store_true",
                    help="the origin only accepts traffic from Cloudflare")
    ap.add_argument("--timeout", type=float, default=10.0,
                    help="remote probe timeout in seconds")
    args = ap.parse_args(argv)

    if args.list:
        print("HestiaCP December 2026 batch (published 11 Dec 2026)")
        print("batch minimum safe: %s | current line: %s" % (fmt_ver(BATCH_SAFE), CURRENT_LINE))
        for cve in CVES:
            fixed = fmt_ver(cve["fixed"])
            if cve["fixed_code"]:
                fixed += " (code fix in %s tag)" % fmt_ver(cve["fixed_code"])
            rng = ">= %s" % fmt_ver(cve["from_ver"]) if cve["from_ver"] else "all earlier"
            print("  %s  CVSS %.1f  fixed %s  affected %s  needs %s"
                  % (cve["id"], cve["cvss"], fixed, rng, cve["needs"]))
            print("      %s" % cve["title"])
        return 0

    if args.inventory_json:
        results, worst = run_inventory(args.inventory_json)
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for r in results:
                print_report(r["name"], parse_version(r["version"])[0], "",
                             {"terminal": None}, r["findings"], [])
        return worst

    remote = None
    local = None
    evidence = []
    ver, ver_note = None, ""
    name = "deployment"
    if args.url:
        remote = probe_remote(args.url, timeout=args.timeout)
        evidence.extend(remote["evidence"])
        if remote.get("tls_note"):
            evidence.append(remote["tls_note"])
        ver, ver_note = remote["version"], remote["version_note"]
        name = args.url
        if not remote["is_hestia"]:
            if args.json:
                print(json.dumps({"target": name, "is_hestia": False,
                                  "evidence": evidence}, indent=2))
            else:
                print("== %s ==" % name)
                for ev in evidence:
                    print("  evidence: %s" % ev)
                print("verdict: UNKNOWN (target does not fingerprint as HestiaCP)")
            return 2
    if args.local:
        local = read_local(args.local_root)
        evidence.extend(local["evidence"])
        if ver is None:
            ver, ver_note = local["version"], local["version_note"]
        name = args.local_root
    if args.version:
        ver, ver_note = parse_version(args.version)
        name = "version %s" % args.version
    if ver is None and not args.url and not args.local:
        ap.print_help()
        return 2

    posture = build_posture(args, remote=remote, local=local)
    code_state = local.get("code_state") if local else None
    findings = grade(ver, posture, code_state=code_state)
    verdict, code = overall(findings)
    if args.json:
        print(json.dumps({
            "target": name, "version": fmt_ver(ver),
            "version_note": ver_note, "terminal": posture["terminal"],
            "verdict": verdict, "evidence": evidence,
            "findings": findings,
        }, indent=2))
    else:
        print_report(name, ver, ver_note, posture, findings, evidence)
    return code


if __name__ == "__main__":
    sys.exit(main())
