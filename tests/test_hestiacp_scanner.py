#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import hestiacp_scanner as hs


def posture(terminal=None, panel_users=None, single_admin=False, cloudflare_locked=False):
    return {"terminal": terminal, "panel_users": panel_users,
            "single_admin": single_admin, "cloudflare_locked": cloudflare_locked}


def by_id(findings):
    return {f["cve"]: f for f in findings}


def grade_str(version, **kw):
    ver, _note = hs.parse_version(version)
    return by_id(hs.grade(ver, posture(**kw)))


class TestVersionParsing(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(hs.parse_version("1.9.4")[0], (1, 9, 4))

    def test_v_prefix_and_tag(self):
        self.assertEqual(hs.parse_version("v1.10.10")[0], (1, 10, 10))
        self.assertEqual(hs.parse_version("hestiacp:1.9.8")[0], (1, 9, 8))

    def test_bare(self):
        ver, note = hs.parse_version("1.9")
        self.assertEqual(ver, (1, 9))
        self.assertIn("patch level unknown", note)

    def test_garbage(self):
        self.assertIsNone(hs.parse_version("latest")[0])
        self.assertIsNone(hs.parse_version("")[0])


class TestGrading(unittest.TestCase):
    def test_194_terminal_on(self):
        f = grade_str("1.9.4", terminal=True)
        self.assertEqual(f["CVE-2026-84976"]["status"], "VULNERABLE")
        self.assertEqual(f["CVE-2026-84979"]["status"], "VULNERABLE")
        self.assertEqual(f["CVE-2026-137009"]["status"], "VULNERABLE")
        self.assertEqual(f["CVE-2026-137010"]["status"], "VULNERABLE")
        self.assertEqual(hs.overall(list(f.values())), ("VULNERABLE", 1))

    def test_195_record_vs_code_trap(self):
        f = grade_str("1.9.5", terminal=True)
        self.assertEqual(f["CVE-2026-84976"]["status"], "PATCHED")
        self.assertIn("already ships the fixed server.js",
                      f["CVE-2026-84976"]["detail"])
        self.assertEqual(f["CVE-2026-84979"]["status"], "PATCHED")
        self.assertEqual(f["CVE-2026-84977"]["status"], "PATCHED")
        self.assertEqual(f["CVE-2026-84984"]["status"], "VULNERABLE")
        self.assertEqual(f["CVE-2026-137009"]["status"], "VULNERABLE")

    def test_196_and_197_boundaries(self):
        f = grade_str("1.9.6", terminal=True)
        self.assertEqual(f["CVE-2026-84976"]["status"], "PATCHED")
        self.assertEqual(f["CVE-2026-84984"]["status"], "VULNERABLE")
        f = grade_str("1.9.7")
        self.assertEqual(f["CVE-2026-84984"]["status"], "PATCHED")
        self.assertEqual(f["CVE-2026-84980"]["status"], "PATCHED")
        self.assertEqual(f["CVE-2026-137009"]["status"], "VULNERABLE")
        self.assertEqual(f["CVE-2026-137010"]["status"], "VULNERABLE")

    def test_198_and_11010_clean(self):
        for version in ("1.9.8", "1.10.10"):
            f = grade_str(version, terminal=True)
            self.assertTrue(all(x["status"] == "PATCHED" for x in f.values()), version)
            self.assertEqual(hs.overall(list(f.values())), ("CLEAN", 0))

    def test_terminal_disabled_is_not_exposed_not_patched(self):
        f = grade_str("1.9.4", terminal=False)
        self.assertEqual(f["CVE-2026-84976"]["status"], "NOT-EXPOSED")
        self.assertIn("stays vulnerable", f["CVE-2026-84976"]["detail"])

    def test_terminal_unknown_still_flags_with_condition(self):
        f = grade_str("1.9.4")
        self.assertEqual(f["CVE-2026-84976"]["status"], "VULNERABLE")
        self.assertIn("IF the web terminal is enabled", f["CVE-2026-84976"]["detail"])

    def test_no_attacker_preconditions(self):
        f = grade_str("1.9.4", terminal=False, panel_users=False,
                      single_admin=True, cloudflare_locked=True)
        self.assertEqual(f["CVE-2026-84979"]["status"], "NOT-EXPOSED")
        self.assertEqual(f["CVE-2026-137010"]["status"], "NOT-EXPOSED")
        self.assertEqual(f["CVE-2026-84977"]["status"], "NOT-EXPOSED")
        self.assertEqual(hs.overall(list(f.values())), ("CLEAN", 0))

    def test_pre_190_ranges(self):
        f = grade_str("1.8.12", terminal=True)
        self.assertEqual(f["CVE-2026-84976"]["status"], "NOT-AFFECTED")
        self.assertEqual(f["CVE-2026-137009"]["status"], "NOT-AFFECTED")
        self.assertEqual(f["CVE-2026-84979"]["status"], "VULNERABLE")
        self.assertEqual(f["CVE-2026-137010"]["status"], "VULNERABLE")
        self.assertEqual(f["CVE-2026-84977"]["status"], "VULNERABLE")

    def test_very_old_ranges(self):
        f = grade_str("1.1.0")
        self.assertEqual(f["CVE-2026-84977"]["status"], "NOT-AFFECTED")
        self.assertEqual(f["CVE-2026-137010"]["status"], "NOT-AFFECTED")

    def test_bare_versions(self):
        f = grade_str("1.9", terminal=True)
        self.assertEqual(f["CVE-2026-84976"]["status"], "UNKNOWN")
        self.assertEqual(f["CVE-2026-137009"]["status"], "UNKNOWN")
        self.assertEqual(hs.overall(list(f.values())), ("UNKNOWN", 2))
        f = grade_str("1.10", terminal=True)
        self.assertTrue(all(x["status"] == "PATCHED" for x in f.values()))
        f = grade_str("1.8", terminal=True)
        self.assertEqual(f["CVE-2026-84976"]["status"], "NOT-AFFECTED")
        self.assertEqual(f["CVE-2026-84979"]["status"], "VULNERABLE")


class TestLocalTree(unittest.TestCase):
    def _tree(self, version, web_terminal, server_js, users=("admin",)):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "conf"))
        with open(os.path.join(root, "conf", "hestia.conf"), "w") as fh:
            fh.write("VERSION='%s'\nWEB_TERMINAL='%s'\n" % (version, web_terminal))
        if server_js is not None:
            d = os.path.join(root, "src", "deb", "web-terminal")
            os.makedirs(d)
            with open(os.path.join(d, "server.js"), "w") as fh:
                fh.write(server_js)
        for u in users:
            os.makedirs(os.path.join(root, "data", "users", u))
        return root

    def test_vulnerable_parser_on_disk(self):
        root = self._tree("1.9.4", "true",
                          "const login = session.split('user|s:')[1];")
        local = hs.read_local(root)
        self.assertEqual(local["version"], (1, 9, 4))
        self.assertIs(local["terminal"], True)
        f = by_id(hs.grade(local["version"], posture(terminal=True),
                           code_state=local["code_state"]))
        self.assertEqual(f["CVE-2026-84976"]["status"], "VULNERABLE")
        self.assertIn("string splitting", f["CVE-2026-84976"]["detail"])

    def test_code_wins_over_version_string(self):
        # Panel says 1.9.6 but the terminal deb was never upgraded.
        root = self._tree("1.9.6", "true",
                          "const login = session.split('user|s:')[1];")
        local = hs.read_local(root)
        f = by_id(hs.grade(local["version"], posture(terminal=True),
                           code_state=local["code_state"]))
        self.assertEqual(f["CVE-2026-84976"]["status"], "VULNERABLE")

    def test_fixed_parser_on_disk(self):
        root = self._tree("1.9.4", "true",
                          "execFile('web-terminal-session-auth.php');"
                          "if (!authResult?.ok) refuse();")
        local = hs.read_local(root)
        f = by_id(hs.grade(local["version"], posture(terminal=True),
                           code_state=local["code_state"]))
        self.assertEqual(f["CVE-2026-84976"]["status"], "PATCHED")

    def test_single_user_tree(self):
        root = self._tree("1.9.4", "false", None, users=("admin",))
        local = hs.read_local(root)
        self.assertIs(local["panel_users"], False)
        self.assertIs(local["terminal"], False)


LOGIN_PAGE = """<!DOCTYPE html><html><head>
<link rel="stylesheet" href="/css/themes/default.min.css?{asset}">
<script defer src="/js/dist/main.min.js?{asset}"></script>
</head><body>
<img src="/images/logo.svg" alt="Hestia Control Panel">
<form id="login-form" method="post" action="/login/">
<input type="hidden" name="token" value="abc">
</form></body></html>"""


class _PanelHandler(BaseHTTPRequestHandler):
    asset = "v=1.9.4"
    shell_plain = 426
    shell_upgrade = 401

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/login/"):
            body = LOGIN_PAGE.format(asset=self.asset).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/_shell/"):
            if self.headers.get("Upgrade", "").lower() == "websocket":
                self.send_response(self.shell_upgrade)
            else:
                self.send_response(self.shell_plain)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


def _serve(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class TestRemoteProbe(unittest.TestCase):
    def test_vulnerable_panel_terminal_up(self):
        server, base = _serve(_PanelHandler)
        try:
            out = hs.probe_remote(base, timeout=5)
        finally:
            server.shutdown()
        self.assertTrue(out["is_hestia"])
        self.assertEqual(out["version"], (1, 9, 4))
        self.assertIs(out["terminal"], True)

    def test_terminal_down_502(self):
        class Down(_PanelHandler):
            shell_plain = 502
        server, base = _serve(Down)
        try:
            out = hs.probe_remote(base, timeout=5)
        finally:
            server.shutdown()
        self.assertIs(out["terminal"], False)

    def test_handshake_differential(self):
        class Ambiguous(_PanelHandler):
            shell_plain = 200
            shell_upgrade = 401
        server, base = _serve(Ambiguous)
        try:
            out = hs.probe_remote(base, timeout=5)
        finally:
            server.shutdown()
        self.assertIs(out["terminal"], True)

    def test_debug_mode_hides_version(self):
        class Debug(_PanelHandler):
            asset = "r=1765000000"
        server, base = _serve(Debug)
        try:
            out = hs.probe_remote(base, timeout=5)
        finally:
            server.shutdown()
        self.assertTrue(out["is_hestia"])
        self.assertIsNone(out["version"])
        self.assertIn("DEBUG_MODE", out["version_note"])

    def test_not_hestia(self):
        class Other(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"<html><body>hello</body></html>")
        server, base = _serve(Other)
        try:
            out = hs.probe_remote(base, timeout=5)
        finally:
            server.shutdown()
        self.assertFalse(out["is_hestia"])


class TestCliAndInventory(unittest.TestCase):
    def test_main_exit_codes(self):
        self.assertEqual(hs.main(["--version", "1.9.4", "--terminal-enabled"]), 1)
        self.assertEqual(hs.main(["--version", "1.10.10"]), 0)
        self.assertEqual(hs.main(["--version", "1.9"]), 2)
        self.assertEqual(hs.main(["--list"]), 0)

    def test_inventory(self):
        fleet = [
            {"name": "old-panel", "version": "1.9.4", "terminal_enabled": True},
            {"name": "new-panel", "version": "1.10.10", "terminal_enabled": True},
            {"name": "quiet-panel", "version": "1.9.4", "terminal_enabled": False,
             "panel_users": False, "single_admin": True,
             "cloudflare_locked_origin": True},
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(fleet, fh)
            path = fh.name
        try:
            results, worst = hs.run_inventory(path)
        finally:
            os.unlink(path)
        verdicts = {r["name"]: r["verdict"] for r in results}
        self.assertEqual(verdicts["old-panel"], "VULNERABLE")
        self.assertEqual(verdicts["new-panel"], "CLEAN")
        self.assertEqual(verdicts["quiet-panel"], "CLEAN")
        self.assertEqual(worst, 1)


if __name__ == "__main__":
    unittest.main()
