# `hestiacp-scanner`

Detection-only triage for the `Hestia Control Panel` (`HestiaCP`) December `2026` batch: eleven `CVEs` published `11 Dec 2026` against the open-source hosting panel (panel on `:8083`). Five at `CVSS 3.1 9.8+`, four of them panel-user-to-root.

## `the flaws`

- `CVE-2026-84976` (`9.8`, unauthenticated): with the web terminal enabled, an attacker with no account can place a serialized `user|s:` marker in an `HTTP` header that `web/inc/main.php` stores in the session's `user_combined_ip` value. The terminal service (`src/deb/web-terminal/server.js`) parsed that session file with plain string splitting instead of `PHP` serialization semantics and never required an authenticated user field, so the marker reads as the `root` username and the root-running terminal spawns a root shell. Affects `1.9.0` to before `1.9.6` per the record, web terminal only. See the record-vs-code trap below: the fix is already in the `1.9.5` tag.
- `CVE-2026-84979` (`9.9`): a low-privilege panel user submits a cron command that `bin/v-add-cron-job` writes with an unquoted `echo`, injecting newlines into `cron.conf`. `func/main.sh` `parse_object_kv_list` then evaluates matching key-value output again in the root caller, so stored command substitution runs as root during cron synchronisation. Fixed in `1.9.5`.
- `CVE-2026-84981` (`9.9`): the same double-eval root cause through stored values in `cron.conf`, `DNS TXT` records, or mail forward addresses. Fixed in `1.9.5`.
- `CVE-2026-84984` (`9.9`): a panel user stores a quote-bearing directory path in the `CUSTOM_DOCROOT`, `CUSTOM_PHPROOT`, or `FTP_PATH` field of `web.conf`; `bin/v-search-user-object` evaluates matched configuration data before validating its type, so opening panel search runs command substitution from the stored path as root. Fixed in `1.9.7`.
- `CVE-2026-137009` (`9.9`, `1.9.0` to before `1.9.8`): crafted snapshot or restore-target values reach `bin/v-schedule-user-restore-restic`, which writes them unescaped into the root-executed `$HESTIA/data/queue/backup.pipe` queue. One quote terminates the queued argument and the rest runs as root when the backup queue processes. Fixed in `1.9.8`.
- `CVE-2026-84980` (`8.8`): the sibling queue flaw. `bin/v-schedule-user-restore` wraps already-quoted restore values in a second layer of single quotes on the way into `backup.pipe`; breaking the nested quoting runs commands as root. Fixed in `1.9.7`.
- `CVE-2026-84982` (`8.8`): the authorisation condition in `web/edit/server/hestiaweb/index.php` combines a non-admin check with an undefined `ROOT_USER` comparison, so the rejection branch never fires for low-privilege users. A panel user can submit the crontab form, add a privileged scheduled command, and change a target administrator's password when cron runs. Fixed in `1.9.7`.
- `CVE-2026-84983` (`8.8`): `SQL` injection through the database password field, reachable by any panel user. Fixed in `1.9.7`.
- `CVE-2026-84977` (`8.6`, `1.2.0` to before `1.9.5`): the panel trusts the `CF-Connecting-IP` header from any client without checking the request actually came from `Cloudflare`. Any network attacker can spoof their source `IP`, defeating `IP` allowlists, audit trails, and `fail2ban`. Fixed in `1.9.5`.
- `CVE-2026-84978` (`7.0`, `CVSS 4.0`): stored `XSS` in self-signed certificate fields. Script stored by a panel user runs when an administrator logs in as that user. Fixed in `1.9.5`.
- `CVE-2026-137010` (`6.5`, `1.6.0` to before `1.9.8`): a session-initialisation logic defect lets a non-root administrator reach an impersonation path and take over the `ROOT_USER` account. Fixed in `1.9.8`.

Batch minimum safe is `1.9.8`; the current line is `1.10.x` (`1.10.10` at writing). The root cause and session-file format for `CVE-2026-84976` are public in the `GHSA` advisory, and a proof of concept is public for at least `CVE-2026-84980`, so reproduction is not the hard part. No confirmed in-the-wild exploitation and no `CISA KEV` listing for any of the eleven as of `14 Dec 2026` (`KEV` catalog `2026.12.11`, latest addition `11 Dec`).

## `what it does`

Grades all eleven `CVEs` against the signal that decides each one: the panel version, whether the web terminal is actually up, whether non-admin accounts exist to attack from, and (locally) the terminal parser code on disk. No payloads, no login attempts, no session markers, no `X-Forwarded-For` tricks.

- `--version` grades one deployment. Posture flags settle the preconditions: `--terminal-enabled` / `--terminal-disabled`, `--no-panel-users`, `--single-admin`, `--cloudflare-locked-origin`.
- `--url` fingerprints a live panel with plain `GET`s. `GET /login/` prints the exact version in its own asset URLs (`/css/themes/default.min.css?v=1.9.6`, `/js/dist/main.min.js?v=1.9.6`): `JS_LATEST_UPDATE` is `"v=" . VERSION` on release installs with `DEBUG_MODE=false` (`web/inc/main.php`, printed by `web/templates/includes/css.php` and `js.php` through the login header). Then `GET /_shell/` settles the terminal: the route always proxies to `localhost:8085`, so `502` means the terminal service is not running, while `401`/`426` (including refusal of one bare, cookieless `WebSocket` handshake) means it is up. Panels with self-signed certificates are retried unverified once, and the output says so.
- `--local` grades an install tree: `VERSION` and `WEB_TERMINAL` from `conf/hestia.conf`, the account count from `data/users`, and the shipped `server.js` parser itself. The parser check outranks the version string (see the traps).
- `--inventory-json` grades a fleet. `--list` prints the table. `--json` for machine output. Exit `1` vulnerable, `2` unknown, `0` clean.

Verdicts: `VULNERABLE`, `NOT-EXPOSED` (in range, but the precondition is absent: terminal off, no panel accounts, single admin, `Cloudflare`-locked origin), `PATCHED`, `NOT-AFFECTED` (before the affected range), `UNKNOWN` (the evidence does not settle it, and the output says what would).

## `the traps`

- The `CVE-2026-84976` record and the shipped code disagree. The record names `1.9.6` as the fix, but the `1.9.5` tag already ships the fixed `server.js`: it calls `web-terminal-session-auth.php`, parses the `JSON` verdict, and refuses any session the helper does not confirm (`authResult.ok`). The `1.9.4` tag still does `session.split('user|s:')`. This scanner grades `1.9.5` `PATCHED` for `CVE-2026-84976` and prints the discrepancy in the finding. If you only read the record, you will flag every `1.9.5` panel wrong.
- The vendor changelog disagrees with the records the other way: it groups most of these advisories under its `1.9.7` security section, with the restic-restore and root-account fixes in `1.9.8`, while the `CVE` records name `1.9.5`/`1.9.6`/`1.9.7`/`1.9.8` per flaw with fix commits attached. This scanner follows the `CVE` records (and the code, for `84976`). Either way, nothing below `1.9.8` is a safe place to stop.
- `1.9.5` and `1.9.6` look patched and are not. Both still carry `CVE-2026-84984`, `CVE-2026-84980`, `CVE-2026-84982`, `CVE-2026-84983`, `CVE-2026-137009`, and `CVE-2026-137010`. A panel-user-to-root path stays open until `1.9.8`.
- The terminal is a separate package (`hestia-web-terminal`) from the panel, so versions can skew: a panel upgraded to `1.9.6` with a stale terminal package still runs the vulnerable parser. That is why `--local` reads `server.js` off disk and lets the code overrule the version string, in both directions.
- Terminal off is `NOT-EXPOSED`, not patched. Disabling the web terminal closes the unauthenticated path today; the vulnerable parser is still on disk and the flaw returns the day someone enables the terminal. The four authenticated root flaws do not care about the terminal at all.
- `DEBUG_MODE` hides the version. On debug or non-release installs `JS_LATEST_UPDATE` becomes `r=<timestamp>` and the login page prints no version. Remote mode then grades `UNKNOWN` and says why, instead of guessing; use `--local` or `--version` from `v-list-sys-info`.
- `CVE-2026-84977` grades the trust, not your topology. A `1.9.4` panel behind `Cloudflare` with the origin locked to `Cloudflare` ranges cannot be spoofed from outside (`--cloudflare-locked-origin` grades it `NOT-EXPOSED`); the same panel reachable directly is spoofable by anyone. Know which one you run.
- Bare `1.9` proves nothing: every fix boundary in this batch is a `1.9.x` patch level, so a bare release grades `UNKNOWN` across the board. Bare `1.10` is past every boundary and grades `PATCHED`.

## `usage`

```bash
# grade one deployment, terminal on
python3 hestiacp_scanner.py --version 1.9.4 --terminal-enabled

# the record-vs-code case
python3 hestiacp_scanner.py --version 1.9.5 --terminal-enabled

# single-admin panel, terminal off, behind Cloudflare
python3 hestiacp_scanner.py --version 1.9.4 --terminal-disabled \
  --no-panel-users --single-admin --cloudflare-locked-origin

# live fingerprint (plain GETs, no login, no session marker)
python3 hestiacp_scanner.py --url https://panel.example.com:8083

# local install tree (reads the parser code, not just the version)
python3 hestiacp_scanner.py --local --local-root /usr/local/hestia

# fleet
python3 hestiacp_scanner.py --inventory-json fleet.example.json --json

# table
python3 hestiacp_scanner.py --list
```

## `fixing it`

Upgrade to the current `1.10.x` release, or at minimum `1.9.8`, through the system package manager, then confirm the running version in the panel and restart the services. Keep the web terminal disabled unless there is a documented operational need for it. Afterwards audit the host: panel accounts you do not recognise, cron entries, `web.conf` document-root and `FTP` paths, restore-queue history, administrator password changes, and `ROOT_USER` sessions. The authenticated flaws mean a tenant account may already have root; patching does not evict anyone. Restrict `:8083` to trusted networks where you can, and if the panel sits behind `Cloudflare`, lock the origin to `Cloudflare` ranges so the `IP` the panel trusts is the `IP` that connected.

## `caveats`

- Scores are `CVSS 3.1` from the `GitHub` CNA records, except `CVE-2026-84978` (`CVSS 4.0 7.0`). The scanner grades ranges and preconditions, not scores.
- Affected ranges follow the `CVE` records. Where a record gives no lower bound (`CVE-2026-84979`, `84981`, `84984`, `84980`, `84982`, `84983`, `84978`), every earlier release grades in range; the flaws live in long-standing panel code paths (`parse_object_kv_list`, the backup queue, `v-search-user-object`).
- The remote terminal differential assumes the stock `nginx` layout (`/_shell/` proxied to `localhost:8085`). A reverse proxy in front of the panel can mask the route (`404` grades the terminal `UNKNOWN`, never disabled), and a proxy that answers `502` for its own reasons can make a live terminal look down. Local mode is the tiebreaker.
- The remote version comes from the panel's own `VERSION` session value. A panel whose assets are rewritten by a caching proxy may print a stale `v=`; the scanner reports the evidence it used so you can see the basis of the grade.
- Authenticated flaws grade exposure conditional on accounts existing. `--no-panel-users` and `--single-admin` are operator assertions; the scanner cannot enumerate your users remotely, by design.

## `tests`

```bash
python3 -m unittest discover -s tests -v
```

`25` tests: the full version table (including the `1.9.5` record-vs-code trap, the `1.9.7`/`1.9.8` boundaries, pre-`1.9.0` ranges, and bare releases), every precondition (`terminal`, panel users, single admin, `Cloudflare`-locked origin), local-tree fixtures (vulnerable parser, fixed parser, and version-skew where the code overrules the version string), inventory mode and exit codes, and mock-panel `--url` probes (terminal up, terminal down `502`, handshake differential, `DEBUG_MODE` version hiding, and a non-`HestiaCP` target). The scanner was also run against the real upstream `server.js` from the `1.9.4` and `1.9.5` tags: it flags the `1.9.4` parser and clears the `1.9.5` one.

## `thanks to`

- `HestiaCP` project for the advisories, fix commits, and the `1.9.5`-`1.9.8` releases.
- The `GitHub` CNA records and the independent write-ups used to cross-check ranges, scores, and fix boundaries.

## `disclaimer`

Detection only, for defensive use. This tool grades versions and posture you give it, reads install trees you point it at, and fingerprints live panels with plain `GET`s plus one bare, cookieless handshake attempt that carries no session data and no payload. It never logs in, never sends a session marker, never writes to the target. Do not point it at systems you do not own or have permission to test. Educational and authorised defensive use only.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
