# v1.2.0 release readiness

A gate counts only when its result is recorded here.

| Gate | Covers | Result |
| --- | --- | --- |
| Local tests | pytest, ruff, `scripts/check-release.py` | PASS at `637eb65`, 2026-12-24: 409 tests on Python 3.13 and 3.14; ruff and release check clean |
| Upgrade test | 1.1.0 to 1.2.0 on Ubuntu 24.04 and 26.04 (`scripts/run-upgrade-tests.sh`) | PASS at `637eb65`, 2026-12-24: 8 of 8 cases on both |
| Live SSH/firewall test | VPN protection activation keeps SSH access, in throwaway Ubuntu containers (not on a real host) | PASS at `637eb65`, 2026-12-24: 12 of 12 cases on Ubuntu 24.04 and 26.04 |
| CI | All jobs in `.github/workflows/checks.yml` | PASS at `1e37a6c`, 2026-12-24: 9 of 9 jobs ([run 51663613334](https://github.com/mrspersonalemail-stack/QSuite/actions/runs/51663613334)) |
| Publishing | Tag, release assets and `SHA256SUMS` | PENDING |

[Release notes](release-notes-v1.2.0.md) · [Previous record](release-readiness-v1.1.0.md)
