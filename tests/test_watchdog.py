import json
from pathlib import Path
from types import SimpleNamespace
import time

import httpx

from qsuite import watchdog, watchdog_news


def prepare(settings, tmp_path, monkeypatch, state="active", enabled="enabled", heartbeat=True):
    directory = tmp_path / "watchdog"
    directory.mkdir()
    code = {"security.py": {"sha256": "approved-test-code", "uid": 0, "mode": 0o644}}
    watchdog.atomic(directory / "baseline.json", code)
    monkeypatch.setattr(watchdog, "fingerprints", lambda: code)
    monkeypatch.setattr(watchdog, "trusted_heartbeat", lambda path: True)
    # Fresh CI runners can have less than 120 seconds of host uptime. Model an
    # established engine explicitly instead of depending on the runner's clock.
    monkeypatch.setattr(watchdog.time, "monotonic", lambda: 1000)
    output = f"ActiveState={state}\nUnitFileState={enabled}\nActiveEnterTimestampMonotonic=1\n"
    monkeypatch.setattr(
        watchdog.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=output, returncode=0)
    )
    if heartbeat:
        Path(settings.security_dir).mkdir(parents=True, exist_ok=True)
        watchdog.atomic(Path(settings.security_dir) / "heartbeat.json", {"timestamp": int(time.time())})
    return directory


def test_watchdog_healthy_with_independent_baseline(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch)
    assert watchdog.check(settings, state_dir=directory)["state"] == "healthy"


def test_watchdog_reports_dead_engine_without_its_database(settings, tmp_path, monkeypatch, capsys):
    directory = prepare(settings, tmp_path, monkeypatch, state="inactive", heartbeat=False)
    result = watchdog.check(settings, state_dir=directory)
    assert "inactive" in result["state"]
    assert result["configured"] is False
    assert "CERBERUS" in capsys.readouterr().out


def test_watchdog_detects_stalled_active_engine(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch)
    watchdog.atomic(Path(settings.security_dir) / "heartbeat.json", {"timestamp": int(time.time()) - 1000})
    assert "stalled" in watchdog.check(settings, state_dir=directory)["state"]


def test_watchdog_works_without_security_database(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch)
    assert not settings.security_database.exists()
    assert watchdog.check(settings, state_dir=directory)["state"] == "healthy"


def test_watchdog_rejects_untrusted_heartbeat(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch)
    monkeypatch.setattr(watchdog, "trusted_heartbeat", lambda path: False)
    assert "unreadable" in watchdog.check(settings, state_dir=directory)["state"]


def test_watchdog_missing_heartbeat_is_not_healthy(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch, heartbeat=False)
    assert "unreadable" in watchdog.check(settings, state_dir=directory)["state"]


def test_watchdog_allows_startup_grace_only_until_deadline(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch, heartbeat=False)
    monkeypatch.setattr(watchdog.time, "monotonic", lambda: 60)
    assert watchdog.check(settings, state_dir=directory)["state"] == "healthy"
    monkeypatch.setattr(watchdog.time, "monotonic", lambda: 121)
    assert "unreadable" in watchdog.check(settings, state_dir=directory)["state"]


def test_watchdog_detects_code_change(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch)
    monkeypatch.setattr(
        watchdog, "fingerprints", lambda: {"security.py": {"sha256": "changed", "uid": 0, "mode": 0o644}}
    )
    assert "differs" in watchdog.check(settings, state_dir=directory)["state"]


def test_watchdog_detects_disabled_engine(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch, enabled="disabled")
    assert "disabled" in watchdog.check(settings, state_dir=directory)["state"]


def test_watchdog_deduplicates_unchanged_alert(settings, tmp_path, monkeypatch, capsys):
    directory = prepare(settings, tmp_path, monkeypatch, state="inactive")
    watchdog.check(settings, state_dir=directory)
    capsys.readouterr()
    watchdog.check(settings, state_dir=directory)
    assert capsys.readouterr().out == ""
    saved = json.loads((directory / "state.json").read_text())
    assert saved["condition"].startswith("qsecurity inactive")


def test_watchdog_keeps_retrying_an_undelivered_alert(settings, tmp_path, monkeypatch):
    directory = prepare(settings, tmp_path, monkeypatch, state="inactive", heartbeat=False)
    url = "https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    policy = SimpleNamespace(l3_plus_mentions_everyone=False)
    monkeypatch.setattr(watchdog_news, "channel", lambda s: (url, policy))
    statuses, client_class = [], httpx.Client

    def respond(request):
        statuses.append(503 if not statuses else 200)
        return httpx.Response(statuses[-1])

    monkeypatch.setattr(
        watchdog.httpx, "Client", lambda **kw: client_class(**kw, transport=httpx.MockTransport(respond))
    )
    condition = watchdog.check(settings, state_dir=directory)["state"]
    path = directory / "state.json"
    # State written by 1.1.0 after it gave up.
    stuck = {"condition": condition, "delivered": False, "attempts": 8, "next_attempt": 0}
    statuses[:] = []
    watchdog.atomic(path, stuck)
    assert not watchdog.check(settings, state_dir=directory)["delivered"]
    saved = json.loads(path.read_text())
    assert saved["attempts"] == 7 and 0 < saved["next_attempt"] - time.time() <= 3600
    watchdog.atomic(path, saved | {"next_attempt": 0})
    assert watchdog.check(settings, state_dir=directory)["delivered"]
    for damaged in (
        [],
        stuck | {"attempts": "8", "next_attempt": "soon", "delivered": "false"},
        stuck | {"attempts": 10**9, "next_attempt": float("inf")},
        stuck | {"attempts": -5, "next_attempt": float("nan")},
    ):
        watchdog.atomic(path, damaged)
        assert watchdog.check(settings, state_dir=directory)["delivered"]


def test_pending_package_report_preserves_outage_and_recovery(settings, tmp_path, monkeypatch, capsys):
    directory = prepare(settings, tmp_path, monkeypatch)
    code = watchdog.fingerprints()
    payloads, client_class = [], httpx.Client

    def respond(request):
        payloads.append(json.loads(request.content))
        return httpx.Response(503)

    monkeypatch.setattr(watchdog.httpx, "Client", lambda **kw: client_class(**kw, transport=httpx.MockTransport(respond)))
    for webhook in (False, True):
        monkeypatch.setattr(watchdog_news, "channel", lambda s, webhook=webhook: (
            ("https://discord.com/api/webhooks/123/fixture", SimpleNamespace(l3_plus_mentions_everyone=False))
            if webhook else None))
        watchdog.atomic(directory / "package-integrity.json", {"modules": ["security.py"], "pending": True})
        (directory / "state.json").unlink(missing_ok=True)
        baseline = watchdog.check(settings, state_dir=directory)["state"]
        capsys.readouterr()
        for failure in ("inactive", "heartbeat", "code"):
            monkeypatch.setattr(watchdog.subprocess, "run", lambda *a, failure=failure, **k: SimpleNamespace(
                stdout=f"ActiveState={'inactive' if failure == 'inactive' else 'active'}\nUnitFileState=enabled\nActiveEnterTimestampMonotonic=1\n", returncode=0))
            watchdog.atomic(Path(settings.security_dir) / "heartbeat.json", {"timestamp": int(time.time()) - (1000 if failure == "heartbeat" else 0)})
            monkeypatch.setattr(watchdog, "fingerprints", lambda failure=failure: code | ({"new.py": {"uid": 0, "mode": 0o644}} if failure == "code" else {}))
            before = len(payloads)
            result = watchdog.check(settings, state_dir=directory)
            assert result["state"] != baseline
            assert "security.py" in result["state"]
            assert json.loads(capsys.readouterr().out)["condition"] == result["state"]
            assert len(payloads) == before + int(webhook)
            monkeypatch.setattr(watchdog.subprocess, "run", lambda *a, **k: SimpleNamespace(
                stdout="ActiveState=active\nUnitFileState=enabled\nActiveEnterTimestampMonotonic=1\n", returncode=0))
            watchdog.atomic(Path(settings.security_dir) / "heartbeat.json", {"timestamp": int(time.time())})
            monkeypatch.setattr(watchdog, "fingerprints", lambda: code)
            assert watchdog.check(settings, state_dir=directory)["state"] == baseline
            assert json.loads(capsys.readouterr().out)["condition"] == baseline
            assert json.loads((directory / "package-integrity.json").read_text())["pending"] is True
