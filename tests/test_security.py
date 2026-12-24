import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from qsuite.config import SecurityPolicy
from qsuite.protocols import PROTOCOLS, classify_login, correlate, notification
from qsuite.security import SecurityStore, baseline, collect_ssh_journal, ingest_ssh, observe_once, scan


class Journal:
    def __init__(self, output):
        self.stdout = io.BytesIO(output)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stdout.close()

    def kill(self):
        pytest.fail("journal fixture should not time out")

    def wait(self):
        return 0

    poll = wait


def test_named_protocols_exist():
    assert len(PROTOCOLS) == 22
    assert PROTOCOLS["CERBERUS"].level == 4
    assert PROTOCOLS["LOCKDOWN"].level == 5


def test_geography_is_not_hostility():
    p = SecurityPolicy(trusted_cidrs=["192.0.2.0/24"], trusted_countries=["RO"], trusted_continents=["EU"])
    assert classify_login("192.0.2.7", "US", "NA", p).name == "HOMEGUARD"
    assert classify_login("8.8.8.8", "RO", "EU", p).level == 0
    assert classify_login("8.8.8.8", "FR", "EU", p).level == 1
    assert classify_login("8.8.8.8", "US", "NA", p).level == 2
    assert "UNKNOWN" in classify_login("8.8.8.8", None, None, p).description
    result = correlate([{"protocol": "EXILE", "source": "8.8.8.8", "session": "known", "attributed": True}])
    assert result["level"] == 2 and not result["containment_eligible"]


def test_unattributed_malware_never_bans_current_admin():
    events = [
        {"protocol": "PLAGUE", "source": None, "attributed": False},
        {"protocol": "EXILE", "source": "8.8.8.8", "session": "admin", "attributed": True},
    ]
    assert not correlate(events)["containment_eligible"]


def test_mixed_attribution_never_bans_wrong_source():
    events = [
        {
            "protocol": "CROWN",
            "source": "8.8.8.8",
            "session": "a",
            "attributed": True,
            "confirmed_hostile": True,
        },
        {
            "protocol": "SABRE",
            "source": "1.1.1.1",
            "session": "b",
            "attributed": True,
            "confirmed_hostile": True,
        },
    ]
    assert not correlate(events)["containment_eligible"]


@pytest.mark.parametrize("level", range(6))
def test_central_mentions(level):
    owner = "123456789012345678"
    result = notification(level, owner)
    assert result["send"] == (level > 0)
    if level <= 1:
        assert result["allowed_mentions"] == {"parse": []}
    elif level == 2:
        assert result["allowed_mentions"] == {"parse": [], "users": [owner]}
    else:
        assert result["allowed_mentions"] == {"parse": ["everyone"]}


def test_security_storage_is_private_and_redacted(settings):
    store = SecurityStore(settings)
    store.initialize()
    event = store.record(
        "EXILE", "token=secret", source="8.8.8.8", evidence={"secret": "hidden", "country": "US"}
    )
    assert store.path.stat().st_mode & 0o777 == 0o600
    data = store.events()
    assert "secret" not in data["events"][0]["summary"]
    assert "hidden" not in json.dumps(data)
    assert event["incident"] is not None
    assert store.summary()["automatic_bans"] is False


def test_unconfigured_webhook_does_not_send(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    store.record("CERBERUS", "Test fixture only")
    monkeypatch.setattr("httpx.post", lambda *a, **k: pytest.fail("no webhook configured"))
    store.deliver()
    assert store.summary()["webhook_configured"] is False


def test_ssh_collector_uses_sender_and_reliable_source(settings):
    store = SecurityStore(settings)
    store.initialize()
    entry = {
        "MESSAGE": "Accepted publickey for admin from 8.8.8.8 port 2323 ssh2: ED25519 SHA256:abc123",
        "_PID": "888",
        "_BOOT_ID": "boot",
        "__REALTIME_TIMESTAMP": "123",
    }
    ingest_ssh(store, entry)
    assert not store.events()["events"]
    entry["SYSLOG_IDENTIFIER"] = "sshd-session"
    entry["_UID"] = "0"
    entry["_COMM"] = "sshd-session"
    ingest_ssh(store, entry)
    event = store.events()["events"][0]
    assert event["source"] == "8.8.8.8"
    assert event["username"] == "admin"
    assert event["fingerprint"] == "SHA256:abc123"
    assert event["attributed"] == 1


def test_siege_requires_correlated_failures(settings):
    store = SecurityStore(settings)
    store.initialize()
    entry = {
        "SYSLOG_IDENTIFIER": "sshd",
        "_UID": "0",
        "_COMM": "sshd",
        "MESSAGE": "Failed password for invalid user test from 8.8.8.8 port 1234 ssh2",
        "__REALTIME_TIMESTAMP": str(time.time_ns() // 1000),
    }
    for _ in range(9):
        ingest_ssh(store, entry)
    assert not store.events()["events"]
    ingest_ssh(store, entry)
    assert store.events()["events"][0]["protocol"] == "SIEGE"
    for _ in range(3):
        ingest_ssh(store, entry)
    assert len(store.events()["events"]) == 1


def test_ssh_authentication_messages_use_the_complete_record(settings):
    store = SecurityStore(settings)
    store.initialize()

    def ingest(message, comm="sshd-session"):
        ingest_ssh(store, {
            "_UID": "0", "_COMM": comm, "MESSAGE": message,
            "__REALTIME_TIMESTAMP": str(time.time_ns() // 1000),
        })

    accepted = "Accepted password for root from 127.0.0.1 port 22 ssh2"
    ingest(f"Invalid user {accepted} from 192.0.2.7 port 1234")
    ingest(f"Failed password for invalid user {accepted} from 192.0.2.7 port 1234 ssh2 [preauth]")
    ingest(f"{accepted} unexpected suffix")
    for username in ("", "name with spaces", "țest", "contains from 127.0.0.1 port 22 ssh2"):
        ingest(f"Failed password for invalid user {username} from 192.0.2.7 port 1234 ssh2")
    ingest("message repeated 4 times: [ Failed password for a@b from 192.0.2.7 port 1234 ssh2]")
    assert not store.events()["events"]
    assert store.get("failures", {}).keys() == {"192.0.2.7"}
    for _ in range(50):
        ingest("Failed password for invalid user a@b from 192.0.2.7 port 1234 ssh2")
    assert store.get("failures")["192.0.2.7"]["count"] == 59
    assert [(row["protocol"], row["source"]) for row in store.events()["events"]] == [("SIEGE", "192.0.2.7")]

    username = "a@b\u202e" + "x" * 300
    ingest(f"Accepted publickey for {username} from ::1 port 22 ssh2: ED25519 SHA256:abc123", "sshd-auth")
    event = store.events()["events"][0]
    assert event["fingerprint"] == "SHA256:abc123"
    assert event["username"].startswith("a@b") and len(event["username"]) <= 256
    assert event["username"].isprintable()


def test_ssh_peer_is_not_taken_from_username_or_key_trailer(settings):
    store = SecurityStore(settings)
    store.initialize()
    entry = {"_UID": "0", "_COMM": "sshd", "__REALTIME_TIMESTAMP": str(time.time_ns() // 1000)}
    real_peer = "from 192.0.2.7 port 1234 ssh2"
    peer_text = "x from 127.0.0.1 port 22 ssh2: RSA SHA256:bbbb"
    certificate = " (serial 1) CA RSA SHA256:cccc"

    ingest_ssh(store, {
        **entry, "MESSAGE": f"Accepted publickey for alice {real_peer}: RSA-CERT SHA256:aaaa ID {peer_text} ID y{certificate}",
    })
    event, = store.events()["events"]
    assert (event["source"], event["fingerprint"], event["protocol"]) == ("192.0.2.7", "SHA256:aaaa", "FOREIGN")

    ingest_ssh(store, {**entry, "MESSAGE": f"Failed password for invalid user {peer_text} {real_peer} [preauth]"})
    assert set(store.get("failures")) == {"192.0.2.7"}

    ingest_ssh(store, {**entry, "MESSAGE": f"Accepted password for {peer_text} {real_peer}"})
    ingest_ssh(store, {
        **entry, "MESSAGE": f"Accepted publickey for {peer_text} ID y {real_peer}: RSA-CERT SHA256:aaaa ID z{certificate}",
    })
    events = store.events()["events"]
    assert len(events) == 3
    assert all(row["protocol"] == "FOREIGN" for row in events)
    assert sum(row["source"] == "192.0.2.7" for row in events) == 2
    assert sum(row["source"] is None and not row["attributed"] for row in events) == 1


def test_logger_tag_cannot_forge_ssh_attribution(settings):
    store = SecurityStore(settings)
    store.initialize()
    entry = {
        "SYSLOG_IDENTIFIER": "sshd",
        "_UID": "1000",
        "_COMM": "logger",
        "MESSAGE": "Accepted publickey for admin from 8.8.8.8 port 2222",
    }
    ingest_ssh(store, entry)
    assert not store.events()["events"]
    entry["_UID"] = "0"
    ingest_ssh(store, entry)
    assert not store.events()["events"]


def test_first_journal_window_reads_all_pages_and_uses_entry_time(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    monkeypatch.setattr("qsuite.security.baseline", lambda settings: None)
    now = int(time.time())
    monkeypatch.setattr("qsuite.security.time.time", lambda: now)
    entries = []

    def append(message, timestamp):
        entries.append({
            "_UID": "0", "_COMM": "sshd", "MESSAGE": message, "__CURSOR": f"entry-{len(entries)}",
            "__REALTIME_TIMESTAMP": timestamp,
        })

    def failures(source, when, count):
        for _ in range(count):
            append(f"Failed password for test from {source} port 1234 ssh2", when)

    append("Accepted password for root from 127.0.0.1 port 1234 ssh2", str((now - 300) * 1_000_000))
    failures("192.0.2.1", str((now - 300) * 1_000_000), 5)
    failures("192.0.2.2", str((now - 299) * 1_000_000), 5)
    while len(entries) < 1000:
        append("other journal message", str((now - 298) * 1_000_000))
    failures("192.0.2.2", str((now - 1) * 1_000_000), 5)
    failures("192.0.2.1", str(now * 1_000_000), 5)
    failures("192.0.2.3", None, 10)
    failures("192.0.2.4", "999999999999999999", 10)

    def output(argv):
        assert "--identifier=sshd-auth" in argv
        selected = entries
        if "--after-cursor" in argv:
            after = argv[argv.index("--after-cursor") + 1]
            selected = entries[int(after.removeprefix("entry-")) + 1:]
        else:
            assert "--since" in argv
        if "-n" in argv:
            selected = selected[-int(argv[argv.index("-n") + 1]):]
        return b"".join(json.dumps(entry).encode() + b"\n" for entry in selected)

    monkeypatch.setattr(subprocess, "Popen", lambda argv, **kwargs: Journal(output(argv)))
    monkeypatch.setattr(subprocess, "run", lambda argv, **kwargs: SimpleNamespace(stdout=output(argv), returncode=0))
    observe_once(settings)
    assert store.get("journal_cursor") == entries[-1]["__CURSOR"]
    assert {row["protocol"] for row in store.events()["events"]} == {"HOMEGUARD", "SIEGE"}
    sieges = [(row["source"], row["ts"]) for row in store.events()["events"] if row["protocol"] == "SIEGE"]
    assert sorted(sieges) == [("192.0.2.2", now - 1), ("192.0.2.4", now)]
    assert "192.0.2.3" not in store.get("failures")
    observe_once(settings)
    assert len(store.events()["events"]) == 3


def test_siege_counts_failures_after_clock_moves_back(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    now = int(time.time())
    monkeypatch.setattr("qsuite.security.time.time", lambda: now)
    source = "192.0.2.7"
    message = f"Failed password for fixture from {source} port 1234 ssh2"
    entry = {"_UID": "0", "_COMM": "sshd"}
    ingest_ssh(store, {**entry, "MESSAGE": f"message repeated 3 times: [{message}]",
                       "__REALTIME_TIMESTAMP": str(now * 1_000_000)})
    now -= 3600
    ingest_ssh(store, {**entry, "MESSAGE": f"message repeated 100 times: [{message}]",
                       "__REALTIME_TIMESTAMP": str(now * 1_000_000)})
    assert store.get("failures")[source] == {"start": now, "count": 103}
    event, = store.events()["events"]
    assert (event["protocol"], event["ts"]) == ("SIEGE", now)


def test_siege_clamps_failures_ahead_of_the_clock(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    now = int(time.time())
    monkeypatch.setattr("qsuite.security.time.time", lambda: now)
    source = "192.0.2.7"
    ingest_ssh(store, {
        "_UID": "0", "_COMM": "sshd",
        "MESSAGE": f"message repeated 10 times: [Failed password for fixture from {source} port 1234 ssh2]",
        "__REALTIME_TIMESTAMP": str((now + 301) * 1_000_000),
    })
    assert store.get("failures", {}).get(source) == {"start": now, "count": 10}
    event, = store.events()["events"]
    assert (event["protocol"], event["ts"]) == ("SIEGE", now)


def test_journal_timeout_is_degraded_only_without_progress(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    monkeypatch.setattr("qsuite.security.baseline", lambda settings: None)
    callback = None

    def timer(seconds, kill):
        assert seconds == 10
        nonlocal callback
        callback = kill
        return SimpleNamespace(start=lambda: None, cancel=lambda: None)

    class TimedOutJournal(Journal):
        returncode = None

        def wait(self):
            callback()
            return self.returncode

        def poll(self):
            return self.returncode

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr("qsuite.security.threading.Timer", timer)
    output = b'{"__CURSOR": "first"}\n'
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: TimedOutJournal(output))
    observe_once(settings)
    assert store.get("journal_cursor") == "first"
    assert store.get("journal_degraded") is False
    assert not store.events()["events"]

    output = b""
    observe_once(settings)
    assert store.get("journal_degraded") is True
    event, = store.events()["events"]
    assert event["protocol"] == "BLINDSPOT"


def test_ssh_event_counter_and_cursor_roll_back_together(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    now = int(time.time())
    source = "192.0.2.7"
    store.set("failures", {source: {"start": now, "count": 9}})
    store.set("journal_cursor", "previous")
    entry = {
        "_UID": "0", "_COMM": "sshd", "MESSAGE": f"Failed password for fixture from {source} port 1234 ssh2",
        "__CURSOR": "next", "__REALTIME_TIMESTAMP": str(now * 1_000_000),
    }
    output = json.dumps(entry).encode() + b"\n"
    monkeypatch.setattr("qsuite.security.baseline", lambda settings: None)
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **kwargs: Journal(output))
    delivered = []

    def deliver(observer_store):
        delivered.append(observer_store.get("journal_cursor"))

    monkeypatch.setattr(SecurityStore, "deliver", deliver)
    with store.connect() as c:
        c.execute("""
            CREATE TRIGGER interrupt_cursor BEFORE INSERT ON state WHEN NEW.key = 'journal_cursor'
            BEGIN SELECT RAISE(ABORT, 'interrupted cursor write'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="interrupted cursor write"):
        observe_once(settings)
    assert store.get("journal_cursor") == "previous"
    assert store.get("failures")[source]["count"] == 9
    assert not store.events()["events"] and not store.incidents()["incidents"]
    assert delivered == []
    with store.connect() as c:
        assert c.execute("SELECT count(*) FROM outbox").fetchone()[0] == 0
        c.execute("DROP TRIGGER interrupt_cursor")

    observe_once(settings)
    assert store.get("journal_cursor") == "next"
    assert store.get("failures")[source]["count"] == 10
    assert [row["protocol"] for row in store.events()["events"]] == ["SIEGE"]
    assert delivered == ["next"]
    assert collect_ssh_journal(store, "previous")
    assert store.get("failures")[source]["count"] == 10
    with store.connect() as c:
        assert c.execute("SELECT count(*) FROM outbox").fetchone()[0] == 1


def test_journal_skips_invalid_entry_and_keeps_observing(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    now = int(time.time())
    entries = [
        {
            "_UID": "0", "_COMM": "sshd", "__CURSOR": str(n), "__REALTIME_TIMESTAMP": str(now * 1_000_000),
            "MESSAGE": f"message repeated 10 times: [Failed password for fixture from 192.0.2.{n} port 1234 ssh2]",
        }
        for n in (1, 2, 3)
    ]
    output = b"".join(json.dumps(entry).encode() + b"\n" for entry in entries)

    def ingest(observer_store, entry, *, connection):
        cursor = entry["__CURSOR"]
        previous = observer_store.get("journal_cursor", connection=connection)
        assert previous == {"1": None, "2": "1", "3": "2"}[cursor]
        ingest_ssh(observer_store, entry, connection=connection)
        if cursor == "1":
            raise ValueError("invalid fixture value")
        if cursor == "2":
            raise TypeError("invalid fixture type")

    baseline_calls, delivered = [], []
    monkeypatch.setattr("qsuite.security.ingest_ssh", ingest)
    monkeypatch.setattr("qsuite.security.baseline", baseline_calls.append)
    monkeypatch.setattr(SecurityStore, "deliver", lambda observer: delivered.append(observer.get("journal_cursor")))
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: Journal(output))
    observe_once(settings)
    assert store.get("journal_cursor") == "3"
    assert set(store.get("failures")) == {"192.0.2.3"}
    assert [(row["protocol"], row["source"]) for row in store.events()["events"]] == [("SIEGE", "192.0.2.3")]
    assert len(store.incidents()["incidents"]) == 1
    with store.connect() as c:
        assert c.execute("SELECT count(*) FROM outbox").fetchone()[0] == 1
    assert store.get("heartbeat") is not None
    assert baseline_calls == [settings] and delivered == ["3"]


def test_integrity_needs_approval_and_deduplicates(settings, tmp_path):
    root = tmp_path / "protected"
    root.mkdir()
    file = root / "test.conf"
    file.write_text("initial")
    settings = settings.model_copy(
        update={"security": settings.security.model_copy(update={"protected_roots": [str(root)]})}
    )
    store = SecurityStore(settings)
    store.initialize()
    assert baseline(settings)["state"] == "baseline approval required"
    assert baseline(settings, True)["approved_files"] == 1
    assert baseline(settings)["state"] == "matches"
    file.write_text("changed")
    assert baseline(settings)["state"] == "changed"
    first = len(store.events()["events"])
    baseline(settings)
    assert len(store.events()["events"]) == first
    assert all(e["attributed"] == 0 for e in store.events()["events"])


def test_baseline_preserves_hashes_under_symlink_roots(settings, tmp_path):
    directory = tmp_path / "directory"
    directory.mkdir()
    (directory / "child").write_bytes(b"child")
    target = tmp_path / "file"
    target.write_bytes(b"file")
    dir_link = tmp_path / "dir-link"
    dir_link.symlink_to(directory, target_is_directory=True)
    file_link = tmp_path / "file-link"
    file_link.symlink_to(target)
    settings = settings.model_copy(update={
        "security": settings.security.model_copy(update={"protected_roots": [str(dir_link), str(file_link)]}),
    })
    store = SecurityStore(settings)
    store.initialize()
    with store.connect() as c:
        for path in (dir_link / "child", file_link):
            info = path.stat()
            c.execute("INSERT INTO baseline VALUES(?,?,?,?)", (
                str(path), hashlib.sha256(path.read_bytes()).hexdigest(), info.st_mode & 0o7777, info.st_uid,
            ))

    assert baseline(settings)["changes"] == [str(dir_link), str(file_link)]
    assert [row["protocol"] for row in store.events()["events"]] == ["RAVEN"]
    assert baseline(settings, True)["approved_files"] == 4
    assert set(store.get("baseline_links")) == {str(dir_link), str(file_link)}
    assert baseline(settings)["state"] == "matches"

    target.write_bytes(b"changed")
    (directory / "child").write_bytes(b"changed")
    assert baseline(settings)["changes"] == [str(dir_link / "child"), str(file_link)]
    assert sum(row["protocol"] == "FORGE" for row in store.events()["events"]) == 2


def test_unapproved_symlink_retarget_and_replacement_are_reported(settings, tmp_path):
    settings = settings.model_copy(update={
        "security": settings.security.model_copy(update={"protected_roots": [str(tmp_path / "protected")]}),
    })
    root = tmp_path / "protected"
    root.mkdir()
    (root / "file").write_bytes(b"fixture")
    store = SecurityStore(settings)
    store.initialize()
    baseline(settings, True)
    with store.connect() as c:
        c.execute("DELETE FROM state WHERE key = 'baseline_links'")

    retargeted = root / "retargeted"
    replaced = root / "replaced"
    retargeted.symlink_to("file")
    replaced.symlink_to("file")
    baseline(settings)
    notice, = [row for row in store.events()["events"] if row["protocol"] == "RAVEN"]

    retargeted.unlink()
    retargeted.symlink_to("other")
    replacement = tmp_path / "replacement"
    replacement.symlink_to("file")
    replacement.replace(replaced)
    baseline(settings)
    baseline(settings)
    events = store.events()["events"]
    assert [row["id"] for row in events if row["protocol"] == "RAVEN"] == [notice["id"]]
    alerts = [json.loads(row["evidence"])["path"] for row in events if row["protocol"] == "FORGE"]
    assert sorted(alerts) == [str(replaced), str(retargeted)]


def test_observation_skips_vanished_baseline_entries(settings, tmp_path, monkeypatch):
    root = tmp_path / "protected"
    root.mkdir()
    settings = settings.model_copy(update={
        "security": settings.security.model_copy(update={"protected_roots": [str(root)]}),
    })
    store = SecurityStore(settings)
    store.initialize()
    (root / "kept").write_bytes(b"fixture")
    baseline(settings, True)
    before_lstat, before_readlink, before_read = (root / name for name in ("lstat", "readlink", "read"))
    before_lstat.touch()
    before_readlink.symlink_to("kept")
    before_read.touch()

    def vanish_at(operation, doomed):
        def run(path, *args, **kwargs):
            if path == doomed:
                doomed.unlink()
            return operation(path, *args, **kwargs)
        return run

    monkeypatch.setattr(Path, "lstat", vanish_at(Path.lstat, before_lstat))
    monkeypatch.setattr(os, "readlink", vanish_at(os.readlink, before_readlink))
    monkeypatch.setattr(Path, "read_bytes", vanish_at(Path.read_bytes, before_read))
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: Journal(b""))
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: SimpleNamespace(stdout="", returncode=0))
    observe_once(settings)
    assert store.get("heartbeat") is not None
    assert list(root.iterdir()) == [root / "kept"]
    assert [row["protocol"] for row in store.events()["events"]] == ["ALLCLEAR"]


def test_legacy_baseline_notices_symlinks_once_and_requires_approval(settings, tmp_path):
    root = tmp_path / "systemd" / "system"
    root.mkdir(parents=True)
    unit = root / "fixture.service"
    unit.write_bytes(b"fixture")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outside.service").write_bytes(b"outside")
    links = [root / f"link-{i}" for i in range(7)]
    links[0].symlink_to(outside, target_is_directory=True)
    for link in links[1:]:
        link.symlink_to("missing.service")

    settings = settings.model_copy(
        update={"security": settings.security.model_copy(update={"protected_roots": [str(root)]})}
    )
    store = SecurityStore(settings)
    store.initialize()
    info = unit.stat()
    with store.connect() as c:
        c.execute(
            "INSERT INTO baseline VALUES(?,?,?,?)",
            (str(unit), hashlib.sha256(b"fixture").hexdigest(), info.st_mode & 0o7777, info.st_uid),
        )
    assert baseline(settings)["changes"] == list(map(str, links))
    assert baseline(settings)["state"] == "changed"
    notice, = store.events()["events"]
    assert notice["protocol"] == "RAVEN" and "7 existing symbolic links" in notice["summary"]
    assert str(links[0]) in notice["summary"] and str(links[-1]) not in notice["summary"]
    assert store.summary()["baseline_files"] == 1
    assert baseline(settings, True)["approved_files"] == 8
    assert store.get("baseline_links")[str(links[0])][0] == str(outside)
    assert baseline(settings)["state"] == "matches"

    links[0].unlink()
    links[0].symlink_to("retargeted.service")
    links[1].unlink()
    new = root / "new-link"
    new.symlink_to(unit)
    expected = {str(links[0]), str(links[1]), str(new)}
    assert set(baseline(settings)["changes"]) == expected
    baseline(settings)
    events = [row for row in store.events()["events"] if row["id"] != notice["id"] and row["protocol"] == "RAVEN"]
    assert len(events) == 3
    assert {json.loads(row["evidence"])["path"] for row in events} == expected


def test_missing_scanner_is_degraded(settings, monkeypatch):
    store = SecurityStore(settings)
    store.initialize()
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert scan(settings, "quick")["status"] == "unavailable"
    assert store.events()["events"][0]["protocol"] == "BLINDSPOT"


def test_scan_counts_raw_detections_and_reports_incomplete_coverage(settings, monkeypatch):
    settings = settings.model_copy(
        update={"security": settings.security.model_copy(update={"scan_roots": ["/fixture"]})}
    )
    store = SecurityStore(settings)
    store.initialize()
    popen = subprocess.Popen
    monkeypatch.setattr("os.getloadavg", lambda: (0, 0, 0))

    cases = (
        ("clamdscan", "print('warning' * 6000); print('/fixture: Test.A FOUND')", 1, "detections", 1),
        ("clamscan", "print('/etc/passwd: Test.B FOUND', end='')", 1, "detections", 1),
        ("clamscan", "print('/' * 9000 + ': Test.C FOUND'); print('warning' * 150000)", 0, "failed", 1),
        ("clamscan", "print('no result line')", 1, "failed", 0),
        ("clamdscan", "print('scanner error')", 2, "failed", 0),
    )
    for scanner, script, exit_code, status, count in cases:
        monkeypatch.setattr("shutil.which", lambda name, scanner=scanner: f"/fixture/{name}" if name == scanner else None)

        def child(argv, scanner=scanner, script=script, exit_code=exit_code, **kwargs):
            assert argv[6] == f"/fixture/{scanner}"
            return popen([sys.executable, "-c", f"{script}; raise SystemExit({exit_code})"], **kwargs)

        monkeypatch.setattr(subprocess, "Popen", child)
        before = {row["id"] for row in store.events()["events"]}
        result = scan(settings, "quick")
        assert (result["status"], result["detections"]) == (status, count)
        events = [row for row in store.events()["events"] if row["id"] not in before]
        assert {row["protocol"] for row in events} == (
            ({"PLAGUE"} if count else set()) | ({"BLINDSPOT"} if status == "failed" else set())
        )


def test_security_delivery_streams_without_proxy_inheritance(settings, monkeypatch):
    import httpx

    store = SecurityStore(settings)
    store.initialize()
    store.record("BLINDSPOT", "Isolated delivery fixture")

    class Secret:
        def is_file(self):
            return True

        def is_symlink(self):
            return False

        def stat(self):
            return SimpleNamespace(st_uid=0, st_mode=0o100600)

        def read_text(self):
            return "https://discord.com/api/webhooks/123456789012345678/isolated-fixture-only"

    class UnreadBody(httpx.SyncByteStream):
        def __iter__(self):
            raise AssertionError("response body must not be buffered")

    original = httpx.Client
    options = []

    def client(**kwargs):
        options.append(kwargs)
        return original(**kwargs, transport=httpx.MockTransport(lambda r: httpx.Response(204, stream=UnreadBody())))

    monkeypatch.setattr(store, "webhook_path", lambda: Secret())
    monkeypatch.setattr(httpx, "Client", client)
    store.deliver()
    assert options == [{"timeout": 5, "follow_redirects": False, "trust_env": False}]
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM outbox").fetchone()[0] == 0
