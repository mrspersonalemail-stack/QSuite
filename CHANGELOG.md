# QSuite 1.2.0

Unreleased. See the [release notes](docs/release-notes-v1.2.0.md) before upgrading.

## Accounts and 2FA

- Keep TOTP pending enrollment stable across retries/tabs; share one setup UI.
- Verify enrollment and authentication with explicit SHA-1/6-digit/30-second
  parameters and ±1 step, preserving exact-counter replay and recovery protection.
- Bound confirmation attempts and prevent stale/concurrent MFA state from
  replacing an enrollment or bypassing a login factor. Stale requests cannot start
  or finish 2FA setup after a password change or revocation.
- Add opt-in secret-safe TOTP diagnostics and RFC/enrollment regression tests.
  See [TOTP troubleshooting](docs/totp.md).
- Every administrative grant, including maintenance, now falls under the privileged
  MFA policy; view-only grants are exempt.
- A temporary password must be changed before 2FA setup. Password changes and the
  upgrade clear unfinished setups. The Owner can reset another account's 2FA.
- Successful logins no longer use up the rate limit of failed attempts.

## Panel, helper and terminal

- Job admission no longer blocks the server while the database is busy; package
  actions keep working with it.
- The terminal keeps all output, accepts large pastes and separates control messages
  from input. The terminal home is excluded from Python module lookup.
- The agent checks that the helper is root before sending a request.
- Legacy script adapters run the validated, resolved path.
- The off-site status file is read only if it is a small regular file.
- Configuration writers are serialized with a bounded wait, and rollback restarts
  the network guard.

## QSecurity, alerts and VPN protection

- Parse SSH peers before key trailers; record unclear logins without attribution.
- Keep SSH journal progress through clock changes and skip invalid entries atomically.
- Cover symlinked baseline roots and report unapproved symlinks before approval.
- Count ClamAV detections before output is redacted.
- Watchdog alerts retry hourly until delivered, including ones 1.1.0 gave up on.
- Discord rate limits no longer use up delivery attempts; saving a webhook skips
  events over 24 hours old that were waiting for one.
- Protect connected SSH peers on any port when activating VPN protection.

## Packaging and upgrades

- Stage packages before verifying and installing them.
- Verify installed code before approving the package baseline, and report
  differences from the old baseline.
- Restore saved services when a package step is aborted.
- Retire managed VPN firewall rules on package removal.
- Add a 1.1.0 to 1.2.0 upgrade test.
- Update the locked `certifi` and `opentelemetry-api` dependencies, which had known
  vulnerabilities.
- Document the missing network protection and MFA reset routes in OpenAPI.

# QSuite 1.1.0 — 17 October 2026

- Optional QSecurity VPN/proxy firewall add-on, disabled by default. Reviewed
  settings toggle, IPv4/IPv6 UFW sets, fixed HTTPS feeds, offline cache restore,
  narrow exceptions and a separate network-privileged service. See
  [scope and limitations](docs/vpn-protection.md).
- QSecurity and security logs are Owner-only, including VPN controls and direct
  API/package access. Saved legacy/custom grants cannot bypass the role ceiling.
  Incidents and Admin News remain available to Owner/Admin; lower roles cannot
  obtain those reserved views through custom grants.
- Regression tests for role ceilings, firewall configuration preservation, cached
  feed failures and set rollback; disposable VM native IPv4/IPv6 packet qualification.

# QSuite 1.0.0

Initial public release — 16 October 2026. See the [validation record](docs/release-readiness.md).

## Added

- Responsive web control center, permission-filtered dashboard and 13 module entries.
- Linux status/history, explicit service operations, unified CLI and optional game status.
- Typed configuration preview/apply, revision checks, verification and rollback copies.

## Authentication and security

- Argon2id, opaque sessions, CSRF, TOTP, one-use recovery, expiry and revocation.
- Owner/Admin/Mod/Helper/Log Viewer/custom roles and per-source backend authorization.
- Exact origin/Host and production HTTPS; optional WAN CA policy preserves all other checks.
- Closed root broker, separate unprivileged terminal identity and independent CERBERUS.
- SSH/integrity observations, explicit ClamAV integration and private incidents.

## Notifications

- Classified Member/Admin News, independent encrypted webhook secrets, bounded delivery,
  safe mention policy, explicit test messages and private watchdog policy synchronization.

## Backups and recovery

- Authenticated ZIP downloads with resume ranges, bounded transfers and descriptor cleanup.
- Adapter-based validation/isolated verification; backup creation/production restore absent.

## Packaging and documentation

- Canonical version metadata, offline ABI-specific Debian payload and verified wheel manifest.
- Data-preserving removal with a self-contained post-removal script; active QSuite unit resume.
- Safe runtime creation under permissive umasks/inherited ACLs; untrusted existing code is rejected before execution.
- Real installed-service qualification on disposable Ubuntu 24.04/26.04 VMs.
- Public examples, complete guide index, contributor/issue templates and release checks.

## Known limitations

Ubuntu 24.04/26.04 amd64 clean installation and same-version reinstall/removal are qualified.
Debian systemd lifecycle, reboot/power-loss and real mobile/terminal acceptance remain unqualified.
Automatic containment, protected quarantine, geolocation provider, root terminal,
native backup creation and automated full rollback remain unavailable. Minecraft/Crafty
is optional; manager service controls are not per-server game lifecycle controls.
