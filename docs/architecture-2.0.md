# Architecture contracts for 2.0

What the 2.0 rewrite must keep, read from the 1.2.0 source. Modules named below are in `backend/qsuite/`. "Unverified" marks anything not confirmed in code or tests.

## Components

| Unit or command | Runs as | Does | May touch |
| --- | --- | --- | --- |
| `qsuite-agent.service` (`api.py`) | `qsuite` | HTTPS API, static UI, jobs, news delivery | Writes `/var/lib/qsuite`; no capabilities |
| `qsuite-helper.service` (`helper.py`) | root, group `qsuite` | Fixed privileged operations, terminal spawning | Bounded capabilities; `/run/qsuite-helper`, `/var/lib/qsecurity`, `/var/lib/qsuite-terminal`, plus configuration and timer drop-in paths added at install |
| `qsecurity.service` (`security.py`) | root | Observes SSH journal and integrity, sends security alerts | Writes `/var/lib/qsecurity`; only the file permission override capabilities (`DAC_OVERRIDE`, `DAC_READ_SEARCH`) |
| `qsuite-watchdog.service` and `.timer` | root, no capabilities | Every 2 minutes checks QSecurity and code integrity | Writes `/var/lib/qsuite-watchdog` |
| `qsuite-network-guard.service` | root, `NET_ADMIN`, `NET_RAW` | `reconcile` of the optional VPN block | `/etc/ufw`, `/run`, timer links, its state directory |
| `qsuite-network-guard-refresh.service` and `.timer` | same | Refreshes block lists every 6 hours | `/etc/ufw`, `/run`, its state directory |
| Terminal child (`terminal_child.py`) | `qsuite-terminal` | `bash` without rc files on a PTY | Only what that account may |
| `qsuite` CLI (`cli.py`) | caller | Status, doctor, users, install, access, update | Root runs operations in-process; others go through the helper socket |
| `qsecurity` CLI | caller | Status, events, scan, baseline | Observe, scan and baseline need root |
| Package script (`scripts/package.py`) | root via dpkg | Installs runtime, stops and resumes units | `/opt/qsuite`, `/etc/systemd/system`, watchdog state |

Unit files are in `packaging/systemd/`; command syntax is in [cli.md](cli.md).

## Trust boundaries

**Browser to web app** (`api.py`)

- Host must match the configured origin. Production requires HTTPS. `X-Forwarded-*` is ignored.
- Mutations need the exact `Origin` and `application/json`. Request bodies are capped at 8192 bytes and concurrency is bounded.
- Responses carry `no-store`, `nosniff`, `no-referrer`, frame denial and a self-only CSP, plus HSTS in production.
- Validation and internal errors are generic. The agent refuses to run as root.

**Web app to root helper** (`helper.py`)

- Unix stream socket, default `/run/qsuite-helper/control.sock`: directory 0750, socket 0660, both `root:qsuite`.
- One request per connection: one JSON line with only the strings `operation` and `target`, at most 8192 bytes. Reply is `{"data":...}` or one fixed error, at most 524288 bytes.
- The server requires the peer UID to be the agent user. The client requires peer UID 0 **before** sending.
- Only `terminal.open` and `backup.open` pass a descriptor (`SCM_RIGHTS`, exactly one).
- Operations are a closed list: status, history, backups, services and logs for allowlisted units, package inventory and configuration, Minecraft/Crafty/SMART/maintenance reads, news watchdog policy, security reads, scan and baseline, VPN status, TLS trust policy, terminal open/close, backup open, and configured legacy adapters.
- Children get fixed argv, a minimal environment, no shell, bounded time and output, and redacted results. Critical and `qsuite-*` units cannot be controlled.

**Terminal**: off by default. The helper refuses a root or privileged-group account, drops supplementary groups, allows 4 sessions and reaps them after an hour.

**Adapters**: paths come only from root-owned `[integration.legacy_commands]`. The file and every ancestor must be root-owned and not group/world writable. Callers supply no parameters. Package manifests in `packages.d` cannot weaken a reviewed permission (`packages.py`).

**Updater** (`qsuite update`, `installer.py`): root only, local non-symlink `.deb` with a required SHA-256, private staged copy, package name check, database and configuration snapshot. The package script verifies wheel hashes and installs offline.

**Watchdog**: independent of the API and both databases. It trusts only a root-owned heartbeat file and its own baseline.

## Data formats and locations

Everything marked "yes" must open unchanged after the upgrade.

| Item | Location | Format and rule | Unchanged |
| --- | --- | --- | --- |
| Configuration | `/etc/qsuite/config.toml` (`QSUITE_CONFIG`), 0644 root | TOML; unknown keys rejected; `[services]`, `[integration]`, `[security]` (`config.py`) | yes |
| Configuration lock | `.package-config.lock` beside it, 0600 | `flock`, 10 s timeout, shared by all configuration writers (`package_config.py`) | same name |
| Package settings | `package-config.json` beside it | Backup schedule; rollback copies `config.pre-*` | yes |
| App database | `<data_dir>/qsuite.db`, 0600 | SQLite WAL, `user_version` 3 (`db.py`) | yes |
| Security database | `<security_dir>/qsecurity.db`, 0600 | SQLite WAL, `user_version` 1 (`security.py`) | yes |
| Security files | same directory | `heartbeat.json`, `scan.lock` | yes |
| Watchdog | `/var/lib/qsuite-watchdog/`, 0700 | `baseline.json` (`{module: {sha256, uid, mode}}`), `state.json`, `maintenance.json` (`until` at most 900 s ahead), `package-integrity.json` | yes |
| Package lifecycle | same directory | `package-services.json` (resume), `package-enabled.json` (re-enable) | yes |
| Network guard | `/var/lib/qsecurity/network-guard/` | `status.json`, `cache.json`, `.lock` | yes |
| Runtime | `/usr/lib/qsuite/`, `/opt/qsuite/<version>/`, `/opt/qsuite/current` | Version, wheel manifest, virtual environment | replaced |
| Update snapshots | `/var/backups/qsuite/` 0700, files 0600 | Database and configuration copies | keep |
| Off-site backup status | `integration.offsite_status` | No symlink, at most 128 bytes, `timestamp<TAB>PASS\|FAIL\|RUNNING`; otherwise unknown | yes |

- App tables: `migrations`, `users`, `recovery`, `sessions`, `login_limits`, `audit`, `jobs`, `samples`, `terminal_tickets`, `roles`, `configuration`, `news_events`, `news_routes`, `news_delivery`, `package_settings`. Also `data_repairs` (one-time repair markers; keep `totp-pending-1.2.0`).
- App migration: a newer version is refused. Upgrades from 1 and 2 first write an exclusive `qsuite.db.v1.rollback` or `.v2.rollback`, and a failed migration rolls back.
- Security tables: `events`, `incidents`, `scans`, `baseline`, `state`, `outbox`, `risk`. A newer version is refused.

| Secret (location only) | Permission | Use |
| --- | --- | --- |
| `/etc/qsuite/secrets/` | 0700 root | Directory |
| `auth-key` | 0600, loaded as a systemd credential | Encrypts TOTP secrets and news webhooks; losing it makes them unreadable |
| `security-webhook` | 0600 root | QSecurity alerts, watchdog fallback |
| `admin-news-watchdog.json` | 0600 | Encrypted webhook, policy and generation; higher generation wins |
| `bootstrap-<user>.cred` | 0600 | systemd-encrypted first password |
| `tls_key` path | operator provided, systemd credential | TLS |

Password hashes (Argon2id) and SHA-256 hashes of session tokens, CSRF tokens and recovery codes must keep verifying. [migration-plan.md](migration-plan.md) requires existing sessions to survive.

## API contracts

**Sessions** (`auth.py`, `api.py`)

- Cookies `__Host-qsuite` (HttpOnly) and `__Host-qsuite-csrf` (readable); development uses `qsuite-dev` and `qsuite-dev-csrf`. `SameSite=Strict`, `Path=/`, `Secure` in production.
- Every authenticated non-GET needs `X-CSRF-Token`. Defaults: 8 h lifetime, 30 min idle, 5 min fresh window, 5 sessions per user.
- Step-up: login or `POST /api/v1/auth/reauthenticate` (password, plus code if enrolled) opens the fresh window.
- Argon2id (time 3, 64 MiB, parallelism 2); passwords 10 to 256 characters; 10 login attempts per 5 minutes per source (successful attempts are refunded); failures are indistinguishable.
- MFA is required for fresh actions over WAN, and for flagged users or, under the privileged policy, administrative permissions. Until setup (password change or MFA) is done, only `/api/v1/auth/*` and `/api/v1/settings` work.
- Password change or reset revokes all sessions and pending enrollment. Account changes, MFA reset and custom role edits also revoke the affected users' sessions (`accounts.py`).

**Enrollment and recovery** (`totp.py`, `auth.py`)

- TOTP: SHA-1, 6 digits, 30 s, one step of drift, no code reuse. The secret is encrypted with `auth-key`.
- `POST /api/v1/auth/totp/enroll` and `/confirm` need CSRF, fresh authentication, no pending password change and a session still live inside the write transaction. A pending secret is reused until confirmed or cleared. Confirmation allows 10 attempts per 5 minutes per account and revokes the account's other sessions.
- Account-wide revocation (`revoke_user`: password change or reset, account or role change, MFA reset, revoke all sessions) clears pending secrets; logout and single-session revocation do not. The first 1.2.0 start also clears them once.
- Ten one-use recovery codes, shown once, stored hashed. An Owner can reset another account's MFA, never their own.

**Permissions** (`permissions.py`, `accounts.py`)

- Dotted permission names; preset and custom roles; only Owner edits custom roles. Ceilings apply on every check, so `security.*` stays Owner-only and incidents/Admin News stay Owner/Admin.
- Old permission names remain as aliases (stored jobs and route checks use them). The last active Owner cannot be removed; nobody can grant beyond their own set.

**Endpoints**: [api.md](api.md) and [api-v1.openapi.json](api-v1.openapi.json) cover auth, status and performance, packages, users and roles, news, backups and download, security, incidents, audit, logs, services, jobs, access policy and terminal. The JSON omits only the WebSocket.

- Actions (validate, restore verify, incident capture, maintenance, scan, baseline, service control) return 202 with a job. At most 4 queued or running, one per operation; permission is checked again at execution; interrupted jobs are never replayed (`api.py`).
- Downloads: GET/HEAD, single byte range, ETag and If-Range, 2 at once, fresh authentication, access rechecked while streaming (`downloads.py`).

**Terminal** (`api.py`, `web/app.js`)

- `POST /api/v1/terminal/ticket` (permission plus fresh) returns a 30 s, one-use ticket bound to the session, stored hashed.
- `WS /api/v1/terminal` checks origin, host, TLS, session, freshness, setup state, permission, the enable switch and WAN MFA. The ticket is the first message (text, within 5 s), never in the URL.
- After the ticket, binary frames are PTY input and text frames are controls. The only control is `{"resize":[rows,cols]}` (integers, rows 1-200, cols 1-400). Any other text, or a frame over 4096 bytes, closes the session. Output is binary and is not dropped when the client is slow.
- Limits: 4 sessions, 5 minutes without input, 1 hour lifetime. Session and setup state are rechecked every 5 s. Open and close are audited, keystrokes never.

**Delivery** (`news.py`, `security.py`, `watchdog.py`). Discord webhooks only, no redirects, no proxy environment; 200 or 204 is success.

| Behaviour | News (member, admin) | QSecurity outbox | Watchdog |
| --- | --- | --- | --- |
| Retry | 15 s doubling to 10 min; failed after 5 | 30 s doubling to 1 h; deleted after 8th failure | 30 s doubling to 1 h; keeps trying |
| 429 | Honours `Retry-After` up to 1 h, holds the channel, costs no attempt | Treated as any failure | Treated as any failure |
| Other 4xx | Failed immediately | Retried | Retried |
| Dedupe | Event id, one delivery per channel | None at send; integrity changes deduplicate upstream | Only a changed condition alerts |
| Ageing | Each hour waiting raises priority one level. Saving a webhook skips unconfigured events over 24 h old; the first save also skips stale queued ones | Dropped when 24 h past due; 500 cap | None |

- Delivery is at least once. Member News accepts only public-safe events, enforced from ingress to delivery.
- Mentions: level 0 not sent, 1 none, 2 the configured user, 3 and above everyone. The Admin News policy can turn mentions off (`news.py`, `watchdog.py`).

## Behaviour that must not regress

| Invariant | Proof in `tests/` |
| --- | --- |
| Helper accepts a closed schema and listed operations only; no critical service control; no shell | `test_boundaries.py` |
| Helper client authenticates the server before sending | `test_boundaries.py` |
| No anonymous administration; CSRF, origin, host, body limits, secure cookies, HTTPS | `test_auth_api.py` |
| Idle and absolute expiry, last Owner protection, audit without secrets | `test_auth_api.py` |
| TOTP replay, concurrency and password-before-MFA ordering | `test_totp.py` |
| Role ceilings clamp saved and cached grants | `test_owner_security.py` |
| No privilege escalation; setup state blocks terminal tickets; job output stays private | `test_control_center.py` |
| Public/private news separation, mention policy, 429 handling | `test_news.py` |
| Downloads reject unsafe paths and abort on revocation or mutation | `test_downloads.py` |
| Migration preserves accounts and sessions and rolls back on failure | `test_expansion_migration.py` |
| Watchdog detects stall and code change without the database | `test_watchdog.py`, `test_watchdog_news.py` |
| Purge keeps data; runtime trust and wheel verification | `test_packaging.py` |
| Serialized configuration writes with rollback; manifests cannot weaken authorization | `test_package_config.py` |
| Geography alone is not hostility; no automatic bans; private redacted storage | `test_security.py` |
| Certificate trust optional, hostname and key match never | `test_tls_policy.py` |
| VPN block is off by default, narrow, reversible and keeps management access | `test_network_guard.py` |
| Game logs expose player activity only and refuse symlinks | `test_game_projection.py` |

Unverified: a test for the helper server rejecting a wrong peer UID, and one for the terminal launcher refusing privileged accounts.

## Known gaps to settle before 2.0

- The watchdog module list omits `totp.py` and `network_guard.py`, so changes to them are not detected (`watchdog.py`).
- The baseline and the package script's check of the new release name Python modules (`watchdog.py`, `scripts/package.py`). The 1.x to 2.0 handover for both needs a defined rule.
- [implementation-status.md](implementation-status.md) and [backups.md](backups.md) still describe 1.0.0.
- [architecture.md](architecture.md) omits the network guard processes.
- `scripts/run-upgrade-tests.sh` covers the 1.1.0 to 1.2.0 upgrade (results in [release-readiness-v1.2.0.md](release-readiness-v1.2.0.md)). Rollback is unqualified. The update snapshot covers only the app database and configuration.
- While terminal input is stalled on a program that does not read, a closed tab is noticed only at the 5-minute idle limit, holding one of 4 sessions; a read-ahead buffer is planned for 1.2.1.
- QSecurity `enforce`, quarantine, lockdown and privileged terminal are reserved, not implemented.
