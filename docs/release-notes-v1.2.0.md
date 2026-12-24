# QSuite v1.2.0

Fixes for 2FA, QSecurity alerts, the terminal and package upgrades.

## Highlights

- Safer 2FA setup: stable pending enrollment, rate-limited confirmation, and no
  stale request can finish it. The Owner can reset another account's 2FA.
- The privileged MFA policy now covers every administrative grant.
- The terminal keeps all output and accepts large pastes.
- Watchdog alerts keep retrying, and Discord rate limits no longer lose alerts early.
- Stricter SSH log parsing, symlink reporting and package verification.
- Package actions, configuration writes and service restore are more robust.

Full list: [CHANGELOG](https://github.com/mrspersonalemail-stack/QSuite/blob/v1.2.0/CHANGELOG.md).

## Before you upgrade / what you will notice

- If the privileged MFA policy is on, users whose administrative permissions it
  newly covers must enroll in 2FA before they can use the panel. A temporary
  password must be changed before 2FA setup. Anyone in the middle of 2FA setup
  scans a new code. The Owner can reset another account's 2FA.
- The off-site status file must be a regular file, not a symlink. Legacy script
  adapters reached through a symlink see the resolved path as `$0`.
- You get one notice listing existing unapproved symlinks; approve them with
  `qsecurity baseline update`. A successful SSH login with an ambiguous peer is no
  longer treated as trusted.
- Saving a webhook skips events over 24 hours old that were waiting for one (the
  first save also skips old queued ones). Watchdog outage alerts retry hourly
  without end.
- Activating VPN protection needs readable SSH login records in the journal and can
  refuse while a listed address is connected. Known limit: a root `ssh -N` tunnel
  without a login record is not detected.
- Removing 1.1.0 directly leaves its firewall rules behind, so upgrade first, then
  remove.
- Reload open browser tabs after the upgrade.
- Known gap until 1.2.1: the code integrity baseline does not cover
  `network_guard.py` and `totp.py`.

## Installation and upgrading

Download the package matching your Python version and `SHA256SUMS`, then verify:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

For a new installation:

```sh
sudo apt install ./qsuite_1.2.0_py312_amd64.deb
qsuite version
```

To upgrade from 1.1.0 (use `py314` on Ubuntu 26.04):

```sh
sudo qsuite update ./qsuite_1.2.0_py312_amd64.deb --sha256 VERIFIED_SHA256
```

Back up first and keep SSH or console access.

[Installation](https://github.com/mrspersonalemail-stack/QSuite/blob/v1.2.0/docs/installation.md)
· [Upgrading](https://github.com/mrspersonalemail-stack/QSuite/blob/v1.2.0/docs/upgrading.md)
· [VPN guide](https://github.com/mrspersonalemail-stack/QSuite/blob/v1.2.0/docs/vpn-protection.md)
· [Documentation](https://github.com/mrspersonalemail-stack/QSuite/blob/v1.2.0/docs/README.md)

## Supported systems and validation

Ubuntu 24.04 amd64/Python 3.12 and Ubuntu 26.04 amd64/Python 3.14 are the binary
targets. No Debian-specific or ARM64 binary is supplied. Release gates and their
results are in the
[release record](https://github.com/mrspersonalemail-stack/QSuite/blob/v1.2.0/docs/release-readiness-v1.2.0.md).

## Security and limits

IP lists cannot identify every VPN or residential proxy and can produce false
positives. Host filtering does not protect the internet link from floods. QSuite has
not received an independent security audit or certification. Reboot and power-loss
drills, mobile/terminal identity acceptance and full software/database rollback are
not qualified. Backup creation and production restore remain unavailable.

Report vulnerabilities privately using
[SECURITY.md](https://github.com/mrspersonalemail-stack/QSuite/blob/v1.2.0/SECURITY.md).
License remains MIT; bundled upstream notices are retained.

## Checksums

`SHA256SUMS` covers every attached wheel and Debian package.
