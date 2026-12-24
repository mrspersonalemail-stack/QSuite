import json
import subprocess
import sys
import time

import pytest

from qsuite.config import SecurityPolicy
from qsuite.protocols import PROTOCOLS, classify_login, correlate, notification
from qsuite.security import SecurityStore, baseline, ingest_ssh, scan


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
    from types import SimpleNamespace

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
