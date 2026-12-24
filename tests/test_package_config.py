import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from qsuite import package_config
from qsuite.config import load
from qsuite.packages import registry


@pytest.fixture
def config_path(tmp_path, settings, monkeypatch):
    monkeypatch.setattr(package_config, "check_root_file", lambda p: None)
    monkeypatch.setattr("qsuite.config.check_root_file", lambda p: None)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    lockpath = tmp_path / ".package-config.lock"
    fstat = os.fstat

    def root_lock_stat(fd):
        info = fstat(fd)
        if lockpath.exists() and os.path.samestat(info, lockpath.stat()):
            return SimpleNamespace(st_uid=0, st_mode=info.st_mode)
        return info

    monkeypatch.setattr(os, "fstat", root_lock_stat)
    path = tmp_path / "config.toml"
    settings = settings.model_copy(update={"package_dir": str(tmp_path / "packages.d")})
    path.write_text(package_config.toml(settings.model_dump()))
    return path


def test_preview_apply_and_stale_revision(config_path):
    values = package_config.current(load(config_path), "qperf") | {"sample_seconds": 600}
    request = {"package": "qperf", "values": values}
    preview = package_config.operation(config_path, request)
    assert load(config_path).sample_seconds == 300
    result = package_config.operation(config_path, request | {"expected": preview["expected"]}, apply=True)
    assert result["verified"] and load(config_path).sample_seconds == 600
    assert Path(config_path.parent / result["rollback"]).read_text()
    assert (config_path.parent / result["rollback_bundle"] / "manifest.json").is_file()
    # Existing renewal/trust helpers edit bare top-level TOML keys by anchored regex.
    import re

    assert re.search(r"^origin\s*=", config_path.read_text(), re.M)
    assert re.search(r"^require_trusted_tls\s*=", config_path.read_text(), re.M)
    with pytest.raises(ValueError, match="preview again"):
        package_config.operation(config_path, request | {"expected": preview["expected"]}, apply=True)


@pytest.mark.parametrize(
    "values", [{"sample_seconds": 0}, {"sample_seconds": "$(reboot)"}, {"command": "sudo reboot"}]
)
def test_typed_package_config_rejects_commands_and_malformed_values(config_path, values):
    original = config_path.read_bytes()
    with pytest.raises(ValueError):
        package_config.operation(config_path, {"package": "qperf", "values": values})
    assert config_path.read_bytes() == original


def test_qsecurity_validation_refuses_unsafe_network_and_protocol(config_path):
    values = package_config.current(load(config_path), "qsecurity")
    with pytest.raises(ValueError):
        package_config.operation(
            config_path, {"package": "qsecurity", "values": values | {"trusted_cidrs": ["0.0.0.0/$(reboot)"]}}
        )
    with pytest.raises(ValueError, match="unknown risk"):
        package_config.operation(
            config_path, {"package": "qsecurity", "values": values | {"risk_weights": {"SHELL": 100}}}
        )


def test_timer_verification_failure_restores_all_config_and_dropin(config_path, tmp_path):
    settings = load(config_path)
    data = settings.model_dump()
    data["integration"]["package_timers"] = {"qbackup": "fixture-validation.timer"}
    config_path.write_text(package_config.toml(data))
    original = config_path.read_bytes()
    root = tmp_path / "units"
    root.mkdir()
    dropin = root / "fixture-validation.timer.d"
    dropin.mkdir()
    (dropin / "qsuite.conf").write_text("[Timer]\nOnCalendar=*-*-* 06:00:00\n")
    before = (dropin / "qsuite.conf").read_text()
    request = {"package": "qbackup", "values": {"validation_schedule": "*-*-* 07:00:00"}}
    preview = package_config.operation(config_path, request, timer_root=root)
    calls = []

    def runner(argv):
        calls.append(argv)
        if "is-active" in argv:
            raise RuntimeError("fixture timer failed validation")

    with pytest.raises(RuntimeError):
        package_config.operation(
            config_path, request | {"expected": preview["expected"]}, True, runner=runner, timer_root=root
        )
    assert config_path.read_bytes() == original
    assert (dropin / "qsuite.conf").read_text() == before
    assert not (config_path.parent / "package-config.json").exists()
    assert sum("daemon-reload" in a for a in calls) == 2


def test_manifest_cannot_weaken_status_or_action_authorization(tmp_path, monkeypatch):
    monkeypatch.setattr("qsuite.packages.check_root_file", lambda p: None)
    path = tmp_path / "qextra.json"
    manifest = {
        "name": "qextra",
        "label": "Extra",
        "permission": "minecraft.view",
        "status": "security.status",
    }
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="status capability"):
        registry(tmp_path)
    manifest |= {
        "permission": "security.view",
        "actions": {
            "bad": {
                "label": "Bypass",
                "permission": "minecraft.view",
                "operation": "security.baseline",
                "target": "update",
                "fresh_auth": False,
            }
        },
    }
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="authorization contract"):
        registry(tmp_path)


def test_manifest_adds_reviewed_capability_without_browser_shell(tmp_path, monkeypatch):
    monkeypatch.setattr("qsuite.packages.check_root_file", lambda p: None)
    manifest = {
        "name": "qextra",
        "label": "Extra",
        "permission": "security.view",
        "status": "security.status",
        "actions": {
            "quick": {
                "label": "Quick",
                "permission": "security.scan",
                "operation": "security.scan",
                "target": "quick",
            }
        },
    }
    (tmp_path / "qextra.json").write_text(json.dumps(manifest))
    assert registry(tmp_path)["qextra"].actions["quick"].target == "quick"


def test_legacy_retention_config_applies_and_is_in_rollback_bundle(config_path, tmp_path):
    data = load(config_path).model_dump()
    path = tmp_path / "performance.conf"
    path.write_text('{"history_days": 30}')
    data["integration"]["performance_config"] = str(path)
    config_path.write_text(package_config.toml(data))
    values = package_config.current(load(config_path), "qperf") | {"history_days": 60}
    request = {"package": "qperf", "values": values}
    preview = package_config.operation(config_path, request)
    result = package_config.operation(config_path, request | {"expected": preview["expected"]}, True)
    assert json.loads(path.read_text()) == {"history_days": 60}
    bundle = config_path.parent / result["rollback_bundle"]
    entries = json.loads((bundle / "manifest.json").read_text())
    before = next(e for e in entries if e["destination"] == str(path))
    assert json.loads((bundle / before["file"]).read_text()) == {"history_days": 30}


def test_public_maintenance_configuration_rejects_diagnostics(config_path):
    with pytest.raises(ValueError, match="public announcement"):
        package_config.operation(
            config_path,
            {"package": "qmaintenance", "values": {"maintenance_message": "SSH compromised 192.0.2.4"}},
        )


@pytest.mark.parametrize("first", ["package", "access", "trust"])
def test_config_writers_serialize_verification_and_rollback(config_path, tmp_path, monkeypatch, first):
    import fcntl
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from qsuite import installer

    initial = load(config_path).model_dump()
    initial["require_trusted_tls"] = False
    initial["integration"]["package_timers"] = {"qperf": "fixture.timer"}
    config_path.write_text(package_config.toml(initial))
    original = config_path.read_bytes()
    values = package_config.current(load(config_path), "qperf") | {"sample_seconds": 600}
    request = {"package": "qperf", "values": values}
    preview = package_config.operation(config_path, request, timer_root=tmp_path)
    paused, resume, second_attempted = Event(), Event(), Event()
    lockpath = config_path.parent / ".package-config.lock"
    flock = fcntl.flock
    failed_service = "fixture.timer" if first == "package" else "qsuite-agent.service"

    def watch_flock(fd, mode):
        try:
            flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            second_attempted.set()
            flock(fd, mode)

    monkeypatch.setattr(fcntl, "flock", watch_flock)

    def pause():
        paused.set()
        assert resume.wait(3)

    def runner(argv):
        if first != "trust" and argv[-1] == failed_service:
            if "is-active" in argv:
                pause()
                raise OSError("fixture verification failed")
            if paused.is_set() and "restart" in argv:
                assert config_path.read_bytes() == original
                with lockpath.open("rb") as lock, pytest.raises(BlockingIOError):
                    flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def trust_load(*args, **kwargs):
        settings = load(*args, **kwargs)
        if first == "trust":
            pause()
        return settings

    monkeypatch.setattr(installer, "command", runner)
    monkeypatch.setattr(installer, "load", trust_load)
    operations = {
        "package": lambda: package_config.operation(
            config_path, request | {"expected": preview["expected"]}, True, runner=runner, timer_root=tmp_path
        ),
        "access": lambda: installer.change_access(str(config_path), "lan", origin="http://localhost"),
        "trust": lambda: installer.change_trust(str(config_path), True),
    }
    second = "trust" if first == "package" else "package"
    with ThreadPoolExecutor(max_workers=2) as pool:
        before = pool.submit(operations[first])
        try:
            assert paused.wait(3)
            after = pool.submit(operations[second])
            after.add_done_callback(lambda _: second_attempted.set())
            assert second_attempted.wait(3)
            assert not after.done(), "second config writer bypassed the lock"
        finally:
            resume.set()
        if first == "trust":
            assert before.result(timeout=3)["require_trusted_tls"]
            with pytest.raises(ValueError, match="preview again"):
                after.result(timeout=3)
        else:
            with pytest.raises(OSError, match="fixture verification failed"):
                before.result(timeout=3)
            assert after.result(timeout=3)["verified" if second == "package" else "require_trusted_tls"]
    settings = load(config_path)
    assert settings.require_trusted_tls == (first != "access")
    assert settings.sample_seconds == (600 if first == "access" else initial["sample_seconds"])
    assert settings.origin == initial["origin"]


def test_install_loads_config_under_lock(config_path, tmp_path, monkeypatch):
    import fcntl
    import platform

    from qsuite import installer

    class ConfigLoaded(Exception):
        pass

    def load_locked(path, *, privileged):
        assert path == config_path and privileged
        with (path.parent / ".package-config.lock").open("a") as lock, pytest.raises(BlockingIOError):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        raise ConfigLoaded

    (tmp_path / "system").mkdir()
    monkeypatch.setattr(platform, "freedesktop_os_release", lambda: {"ID": "debian"})
    monkeypatch.setattr(installer, "Path", lambda path: tmp_path / Path(path).name)
    monkeypatch.setattr(installer, "check_root_file", lambda path: None)
    monkeypatch.setattr(installer.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=100, pw_gid=100))
    monkeypatch.setattr(installer.os, "chown", lambda *args: None)
    monkeypatch.setattr(installer.os, "chmod", lambda *args: None)
    monkeypatch.setattr(installer, "load", load_locked)
    monkeypatch.setattr(installer, "command", lambda argv: pytest.fail(f"unexpected command: {argv}"))
    with pytest.raises(ConfigLoaded):
        installer.install(str(tmp_path))


@pytest.mark.parametrize("failure", ["command", "rollback", "lock", "network-guard"])
def test_apply_timeout_restores_configuration(config_path, tmp_path, monkeypatch, failure):
    import fcntl
    import subprocess
    from concurrent.futures import ThreadPoolExecutor, wait

    data = load(config_path).model_dump()
    data["integration"]["package_timers"] = {"qperf": "fixture.timer"}
    config_path.write_text(package_config.toml(data))
    original = config_path.read_bytes()
    dropin = tmp_path / "fixture.timer.d" / "qsuite.conf"
    dropin.parent.mkdir()
    dropin.write_text("[Timer]\nOnUnitActiveSec=300s\n")
    values = package_config.current(load(config_path), "qperf") | {"sample_seconds": 600}
    request = {"package": "qperf", "values": values}
    if failure == "network-guard":
        values = package_config.current(load(config_path), "qsecurity") | {"vpn_protection_enabled": True}
        request = {"package": "qsecurity", "values": values}
    preview = package_config.operation(config_path, request, timer_root=tmp_path)
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs.get("timeout")))
        if "is-active" in argv or (failure == "network-guard" and len(calls) == 1):
            if failure == "network-guard":
                assert config_path.read_bytes() != original
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout") or 60)
        if failure == "network-guard":
            assert config_path.read_bytes() == original
        if failure == "rollback" and len(calls) == 4:
            raise subprocess.CalledProcessError(1, argv)

    def apply():
        return package_config.operation(
            config_path, request | {"expected": preview["expected"]}, True, timer_root=tmp_path
        )

    monkeypatch.setattr(subprocess, "run", run)
    if failure == "lock":
        monkeypatch.setattr(package_config, "CONFIG_LOCK_TIMEOUT", 0.05, raising=False)
        with ThreadPoolExecutor(max_workers=1) as pool:
            lockpath = config_path.parent / ".package-config.lock"
            with lockpath.open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                future = pool.submit(apply)
                # Record completion while the other descriptor still owns the lock.
                done, _ = wait([future], timeout=1)
            assert done, "apply did not finish within the lock wait deadline"
            with pytest.raises(TimeoutError, match="timed out waiting for.*configuration lock"):
                future.result()
        assert calls == []
    elif failure == "network-guard":
        with pytest.raises(TimeoutError, match="systemctl start timed out"):
            apply()
        assert [argv for argv, _ in calls] == [
            ["/usr/bin/systemctl", "start", "qsuite-network-guard.service"],
            ["/usr/bin/systemctl", "restart", "qsuite-network-guard.service"],
        ]
    else:
        message = "timed out.*rollback failed" if failure == "rollback" else "systemctl is-active timed out"
        with pytest.raises(OSError, match=message):
            apply()
        expected = ["daemon-reload", "restart", "is-active", "daemon-reload"]
        if failure == "command":
            expected.append("restart")
        assert [argv[1] for argv, _ in calls] == expected
        assert all(timeout > 0 for _, timeout in calls)
    assert config_path.read_bytes() == original
    assert dropin.read_text() == "[Timer]\nOnUnitActiveSec=300s\n"
