# v1.2.0 release readiness

A gate counts only when its result is recorded here.

| Gate | Covers | Result |
| --- | --- | --- |
| Local tests | pytest, ruff, `scripts/check-release.py` | PENDING |
| Upgrade test | 1.1.0 to 1.2.0 on Ubuntu 24.04 and 26.04 (`scripts/run-upgrade-tests.sh`) | PENDING |
| Live SSH/firewall test | VPN protection activation keeps SSH access, in throwaway Ubuntu containers (not on a real host) | PENDING |
| CI | All jobs in `.github/workflows/checks.yml` | PENDING |
| Publishing | Tag, release assets and `SHA256SUMS` | PENDING |

[Release notes](release-notes-v1.2.0.md) · [Previous record](release-readiness-v1.1.0.md)
