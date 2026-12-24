# Upgrading

These notes cover upgrading from 1.1.0 to 1.2.0 on Ubuntu 24.04/26.04 amd64.
`scripts/run-upgrade-tests.sh` tests that path from the published 1.1.0 packages; see
the [validation record](release-readiness-v1.2.0.md) for results. Schema migration and
failed-migration recovery are covered by automated tests. Reboot and full
software/database rollback have not been qualified; preserve independent recovery copies.
Read [what you will notice](release-notes-v1.2.0.md) first. To move off 1.1.0 and
remove QSuite, upgrade first, then remove. Reload open browser tabs afterwards.

1. Read release notes, verify provenance, Python minor, architecture and checksum.
2. Keep SSH/console access. Record active QSuite and managed-workload services.
3. Independently back up configuration, authentication encryption key, both databases
   through SQLite's online backup API, and workload data. Protect snapshots and keys.
4. Use the local verified package:

```sh
sudo qsuite update ./qsuite_1.2.0_py314_amd64.deb --sha256 VERIFIED_SHA256
```

The installed version runs `qsuite update`, so upgrading from 1.1.0 verifies and
installs the file you name directly; keep it where only you or root can write. From 1.2.0
on, the command first copies the package (up to 1 GiB) into a private staging directory
under `/var/lib`. Both versions snapshot the application DB and configuration under
`/var/backups/qsuite` and set finite watchdog maintenance. This
is not a complete backup of QSecurity, TLS material, other credentials or workloads.
The package records active QSuite units before stopping them and resumes those units
after a successful install. Abort hooks also resume saved units, including from the
new postrm when unpack fails against 1.1.0. Aborted removal restores saved
enablement as well as running state. Existing recovery files survive removal
after a failed upgrade. A failed unit does not block the others;
recovery files and maintenance remain until all saved units recover. A new install stays stopped for onboarding. No Crafty
or game unit is restarted by the package itself.

Application migrations are transactional and reject schemas newer than supported.
Known schema 1/2 upgrades preserve an online rollback snapshot and refuse to overwrite
an existing one. Schema is not the application release number. Never delete an
unreviewed rollback snapshot simply to force a migration.

After upgrade, check `qsuite version`, `systemctl --failed`, HTTPS login, roles/CSRF,
news isolation, QSecurity heartbeat and watchdog; compare managed workload state
with the inventory. A successful dpkg exit alone does not prove readiness.

Before pip changes a runtime or the current link switches, the new package hashes
the old baseline's named modules without importing old code. Each discrepancy is
printed and journaled; missing or unreadable old approval is reported separately.
Findings survive failed configuration and retries in
`/var/lib/qsuite-watchdog/package-integrity.json`. The watchdog sends pending reports
through its normal bounded webhook retry path and retains the evidence after delivery.
Pending reports retain live outage and recovery conditions in watchdog logs and alerts.
After pip, installation verifies the monitored modules against the manifest-checked
wheel and writes those verified hashes as approval directly after switching `current`,
before application installation, so configure retries compare the matching code.
A discrepancy fails configuration.
Manual root `qsuite-watchdog --baseline-update` remains an explicit local approval.

## Failure and rollback

Keep old versioned runtimes and verified packages. A failed package step can leave
QSuite stopped or dpkg unconfigured. Preserve journals and snapshots; use SSH for
recovery. Do not merely repoint `/opt/qsuite/current` if schema has changed.
Validate the old runtime with the matching database snapshot in isolation before
an operator-controlled switch. Full automated transactional software/database
rollback is not implemented. Preserve current failed state as evidence and never
overwrite workload data as part of a panel repair.

[Recovery](disaster-recovery.md) · [Uninstall](uninstall.md)
