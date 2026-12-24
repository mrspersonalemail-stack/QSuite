import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parents[1] / "scripts" / filename)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def test_package_builder_normalizes_writable_umask(tmp_path, monkeypatch):
    builder = module("qsuite_deb_builder", "build-deb.py")
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / "qsuite-1.1.0-py3-none-any.whl").write_bytes(b"isolated fixture, not an installable wheel")

    def fake_build(argv, **kwargs):
        staging = Path(argv[-2])
        for path in staging.rglob("*"):
            assert not path.stat().st_mode & 0o022, path
        Path(argv[-1]).write_bytes(b"isolated package fixture")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(builder.subprocess, "run", fake_build)
    before = os.umask(0o002)
    try:
        output = builder.build(wheels, tmp_path / "out", "amd64", 14, "1.1.0")
    finally:
        os.umask(before)
    assert output.with_suffix(".deb.sha256").is_file()


def test_purge_preserves_all_data_without_commands(monkeypatch):
    package = module("qsuite_package_lifecycle", "package.py")
    monkeypatch.setattr(package.sys, "argv", ["package.py", "preserve", "purge"])
    monkeypatch.setattr(
        package.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("purge must preserve data")),
    )
    package.main()


def test_package_unknown_action_fails_before_mutation(monkeypatch):
    import pytest

    package = module("qsuite_package_lifecycle_invalid", "package.py")
    monkeypatch.setattr(package.sys, "argv", ["package.py", "unexpected"])
    with pytest.raises(ValueError, match="lifecycle"):
        package.main()


def test_builder_refuses_unrelated_payload_and_old_version(tmp_path):
    import pytest
    from qsuite import __version__

    builder = module("release_builder", "build-deb.py")
    assert builder.source_version(Path(__file__).parents[1]) == __version__
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / f"qsuite-{__version__}-py3-none-any.whl").write_bytes(b"fixture")
    (wheels / "unrelated.txt").write_text("must never be bundled")
    with pytest.raises(ValueError, match="only regular wheel"):
        builder.build(wheels, tmp_path / "out", "amd64", 14, __version__)
    with pytest.raises(ValueError, match="version"):
        builder.build(wheels, tmp_path / "out", "amd64", 14, "0.0.0")


def test_postrm_is_self_contained_after_payload_removal(tmp_path, monkeypatch):
    from qsuite import __version__

    builder = module("release_removal_builder", "build-deb.py")
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / f"qsuite-{__version__}-py3-none-any.whl").write_bytes(b"fixture")

    def inspect(argv, **kwargs):
        text = (Path(argv[-2]) / "DEBIAN/postrm").read_text()
        assert "/usr/lib/qsuite" not in text
        assert "exit 0" in text
        Path(argv[-1]).write_bytes(b"fixture")

    monkeypatch.setattr(builder.subprocess, "run", inspect)
    builder.build(wheels, tmp_path / "out", "amd64", 14, __version__)


def test_record_only_allowlisted_active_units(monkeypatch):
    package = module("release_service_resume", "package.py")
    seen = []

    def run(argv, **kwargs):
        seen.append(argv)
        return SimpleNamespace(returncode=0 if argv[-1] == "qsuite-helper.service" else 3)

    monkeypatch.setattr(package.subprocess, "run", run)
    assert package.active_units() == ["qsuite-helper.service"]
    assert len(seen) == len(package.UNITS)
    assert all(argv[-1] in package.UNITS for argv in seen)


def test_install_refuses_unsupported_host_before_payload_access(monkeypatch):
    import pytest

    package = module("release_host_guard", "package.py")
    monkeypatch.setattr(package.sys, "argv", ["package.py", "install", "configure"])
    monkeypatch.setattr(package.platform, "freedesktop_os_release", lambda: {"ID": "unsupported"})
    with pytest.raises(ValueError, match="Debian or Ubuntu"):
        package.main()


def test_upgrade_resumes_and_verifies_each_saved_unit(tmp_path, monkeypatch):
    import json

    package = module("release_resume_verify", "package.py")
    state = tmp_path / "package-services.json"
    state.write_text(json.dumps(["qsuite-helper.service", "qsuite-agent.service"]))
    calls = []
    monkeypatch.setattr(package.subprocess, "run", lambda argv, **kw: calls.append(argv))
    package.resume_units(tmp_path)
    assert calls == [
        ["/usr/bin/systemctl", "start", "qsuite-helper.service"],
        ["/usr/bin/systemctl", "is-active", "--quiet", "qsuite-helper.service"],
        ["/usr/bin/systemctl", "start", "qsuite-agent.service"],
        ["/usr/bin/systemctl", "is-active", "--quiet", "qsuite-agent.service"],
    ]
    assert not state.exists()


def test_failed_resume_preserves_recovery_state(tmp_path, monkeypatch):
    import json
    import subprocess
    import pytest

    package = module("release_resume_failure", "package.py")
    state = tmp_path / "package-services.json"
    state.write_text(json.dumps(["qsuite-agent.service"]))

    def fail(argv, **kw):
        raise subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(package.subprocess, "run", fail)
    with pytest.raises(ValueError, match="recovery incomplete"):
        package.resume_units(tmp_path)
    assert state.exists()
    state.write_text(json.dumps(["ssh.service"]))
    with pytest.raises(ValueError, match="resume state"):
        package.resume_units(tmp_path)


def test_vm_qualification_refuses_non_hosted_environment_before_commands(tmp_path, monkeypatch):
    import pytest

    qualification = module("release_vm_qualification", "qualify-deb.py")
    monkeypatch.setattr(qualification.os, "geteuid", lambda: 0)
    monkeypatch.setenv("RUNNER_ENVIRONMENT", "self-hosted")
    monkeypatch.setenv("QSUITE_DISPOSABLE_QUALIFICATION", "yes")
    monkeypatch.setattr(qualification, "run", lambda *a: (_ for _ in ()).throw(AssertionError("no mutation")))
    with pytest.raises(RuntimeError, match="disposable VM"):
        qualification.qualify(tmp_path / "unused.deb", tmp_path / "report.json")


def test_runtime_trust_rejects_writable_or_unowned_ancestors():
    import pytest
    from qsuite.config import check_root_file

    for uid, mode in [(0, 0o775), (1000, 0o755)]:
        parent = SimpleNamespace(stat=lambda uid=uid, mode=mode: SimpleNamespace(st_uid=uid, st_mode=mode))
        leaf = SimpleNamespace(is_symlink=lambda: False, parents=[parent],
                               stat=lambda: SimpleNamespace(st_uid=0, st_mode=0o644))
        with pytest.raises(ValueError, match="root-owned"):
            check_root_file(leaf)
    parent.stat = lambda: SimpleNamespace(st_uid=0, st_mode=0o755)
    check_root_file(leaf)


def test_package_checks_existing_runtime_before_executing_it():
    import pytest

    package = module("release_runtime_preflight", "package.py")
    parent = SimpleNamespace(is_symlink=lambda: False, exists=lambda: True,
                             stat=lambda: SimpleNamespace(st_uid=0, st_mode=0o40777))
    leaf = SimpleNamespace(parents=[parent], is_symlink=lambda: False, exists=lambda: True,
                           stat=lambda: SimpleNamespace(st_uid=0, st_mode=0o100644))
    with pytest.raises(ValueError, match="untrusted runtime path"):
        package.trusted_runtime_path(leaf)
    parent.stat = lambda: SimpleNamespace(st_uid=1000, st_mode=0o40755)
    with pytest.raises(ValueError, match="untrusted runtime path"):
        package.trusted_runtime_path(leaf)
    parent.stat = lambda: SimpleNamespace(st_uid=0, st_mode=0o40755)
    package.trusted_runtime_path(leaf)


def test_package_rejects_unowned_interpreter_symlink():
    import pytest

    package = module("release_runtime_symlink", "package.py")
    link = SimpleNamespace(parents=[], is_symlink=lambda: True,
                           lstat=lambda: SimpleNamespace(st_uid=1000))
    with pytest.raises(ValueError, match="symlink must be root-owned"):
        package.trusted_runtime_path(link)


def test_owned_runtime_symlink_requires_trusted_target_ancestors():
    import pytest

    package = module("release_runtime_symlink_target", "package.py")
    parent = SimpleNamespace(stat=lambda: SimpleNamespace(st_uid=0, st_mode=0o40777))
    target = SimpleNamespace(parents=[parent], stat=lambda: SimpleNamespace(st_uid=0, st_mode=0o100755))
    link = SimpleNamespace(parents=[], is_symlink=lambda: True,
                           lstat=lambda: SimpleNamespace(st_uid=0), resolve=lambda **kw: target)
    with pytest.raises(ValueError, match="untrusted runtime path"):
        package.trusted_runtime_path(link)
    parent.stat = lambda: SimpleNamespace(st_uid=0, st_mode=0o40755)
    package.trusted_runtime_path(link)


def test_wheel_record_exception_cannot_allow_writable_code():
    inspector = module("release_wheel_mode_inspection", "inspect-artifacts.py")

    def archive(name, mode):
        entry = SimpleNamespace(filename=name, external_attr=mode << 16)
        return SimpleNamespace(infolist=lambda: [entry])

    assert not inspector.unsafe_wheel_modes(archive("qsuite-1.1.0.dist-info/RECORD", 0o100664), "1.1.0")
    assert not inspector.unsafe_wheel_modes(archive("qsuite/api.py", 0o100644), "1.1.0")
    assert inspector.unsafe_wheel_modes(archive("qsuite-1.1.0.dist-info/RECORD", 0o100666), "1.1.0")
    assert inspector.unsafe_wheel_modes(archive("qsuite/api.py", 0o100664), "1.1.0")
    assert inspector.unsafe_wheel_modes(archive("qsuite-0.0.0.dist-info/RECORD", 0o100664), "1.1.0")


def test_new_runtime_clears_inherited_acl_before_becoming_readable(tmp_path, monkeypatch):
    import errno
    import struct
    import pytest

    package = module("release_inherited_acl", "package.py")
    # Deliberately open default ACL on an OWNED isolated test directory.
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, 7, 0xffffffff) for tag in (1, 4, 32))
    try:
        os.setxattr(tmp_path, "system.posix_acl_default", acl)
    except OSError as exc:
        if exc.errno == errno.ENOTSUP:
            pytest.skip("filesystem does not implement POSIX ACLs")
        raise
    monkeypatch.setattr(package, "trusted_runtime_path", lambda p: None)  # isolate ACL behavior from test UID
    path = tmp_path / "runtime"
    before = os.umask(0o022)
    try:
        package.runtime_directory(path)
        assert path.stat().st_mode & 0o777 == 0o755
        with pytest.raises(OSError) as missing:
            os.getxattr(path, "system.posix_acl_default")
        assert missing.value.errno == errno.ENODATA
        file = path / "code.py"
        file.write_text("isolated fixture")
        assert file.stat().st_mode & 0o777 == 0o644
        # An existing inheritable ACL must be reviewed, never silently blessed.
        os.setxattr(path, "system.posix_acl_default", acl)
        with pytest.raises(ValueError, match="inheritable ACL"):
            package.runtime_directory(path)
        assert os.getxattr(path, "system.posix_acl_default") == acl
    finally:
        os.umask(before)


def test_abort_paths_restore_saved_services_without_payload(tmp_path, monkeypatch):
    import json
    import subprocess
    import pytest
    from qsuite import __version__

    builder = module("abort_builder", "build-deb.py")
    package = module("abort_package", "package.py")
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / f"qsuite-{__version__}-py3-none-any.whl").write_bytes(b"fixture")
    script = tmp_path / "postrm"
    real_run = subprocess.run

    def build(argv, **kwargs):
        script.write_text((Path(argv[-2]) / "DEBIAN/postrm").read_text()
                          .replace("/var/lib/qsuite-watchdog", str(tmp_path))
                          .replace("/usr/bin/systemctl", str(tmp_path / "systemctl")))
        Path(argv[-1]).write_bytes(b"fixture")

    monkeypatch.setattr(builder.subprocess, "run", build)
    builder.build(wheels, tmp_path / "out", "amd64", 14, __version__)
    stub = tmp_path / "systemctl"
    log = tmp_path / "calls"
    stub.write_text(f'#!/bin/sh\necho "$*" >> {log}\n[ "$2" != qsuite-agent.service ]\n')
    stub.chmod(0o755)
    resume = tmp_path / "package-services.json"
    enabled = tmp_path / "package-enabled.json"
    maintenance = tmp_path / "maintenance.json"
    units = ["qsuite-agent.service", "qsuite-helper.service"]
    for action in ("abort-upgrade", "abort-install"):
        resume.write_text(json.dumps(units))
        maintenance.write_text('{}')
        result = real_run(["sh", str(script), action], capture_output=True, text=True)
        assert result.returncode == 0
        assert "failed to start qsuite-agent.service" in result.stderr
        assert "start qsuite-helper.service" in log.read_text()
        assert resume.exists() and maintenance.exists()
        stub.write_text(f'#!/bin/sh\necho "$*" >> {log}\nexit 0\n')
        enabled.write_text(json.dumps([units[1]]))
        assert real_run(["sh", str(script), action], check=False).returncode == 0
        assert "enable qsuite-helper.service" in log.read_text()
        assert not resume.exists() and not enabled.exists() and not maintenance.exists()
        assert real_run(["sh", str(script), action], check=False).returncode == 0
        stub.write_text(f'#!/bin/sh\necho "$*" >> {log}\n[ "$2" != qsuite-agent.service ]\n')
    resume.write_text('["ssh.service"]')
    before = log.read_text()
    assert real_run(["sh", str(script), "abort-upgrade"], check=False).returncode == 0
    assert log.read_text() == before and resume.exists()
    calls = []
    monkeypatch.setattr(package, "STATE", tmp_path)
    monkeypatch.setattr(package.subprocess, "run", lambda argv, **kw: calls.append(argv))
    for action in ("abort-upgrade", "abort-remove", "abort-deconfigure"):
        resume.write_text(json.dumps(units))
        enabled.write_text(json.dumps([units[1]]))
        monkeypatch.setattr(package.sys, "argv", ["package.py", "install", action])
        package.main()
        assert not resume.exists() and not enabled.exists()
    assert calls.count(["/usr/bin/systemctl", "enable", units[1]]) == 3
    resume.write_text('["ssh.service"]')
    with pytest.raises(ValueError, match="invalid service resume state"):
        package.resume_units(tmp_path)
    resume.unlink()
    monkeypatch.setattr(package, "remove_network_guard", lambda: None)
    monkeypatch.setattr(package, "Path", lambda path: tmp_path if path == "/run/systemd/system" else Path(path))
    monkeypatch.setattr(package.subprocess, "run", lambda argv, **kw: SimpleNamespace(
        returncode=0 if argv[-1] == units[1] else 3))
    resume.write_text(json.dumps([units[0]]))
    enabled.write_text(json.dumps([units[0]]))
    monkeypatch.setattr(package.sys, "argv", ["package.py", "stop", "remove"])
    package.main()
    assert json.loads(resume.read_text()) == [units[0]]
    assert json.loads(enabled.read_text()) == [units[0]]
    calls.clear()
    monkeypatch.setattr(package.subprocess, "run", lambda argv, **kw: calls.append(argv))
    monkeypatch.setattr(package.sys, "argv", ["package.py", "install", "abort-remove"])
    package.main()
    assert ["/usr/bin/systemctl", "enable", units[0]] in calls
    assert ["/usr/bin/systemctl", "start", units[0]] in calls
    assert not resume.exists() and not enabled.exists()


def test_package_verifies_old_code_then_approves_only_wheel_hashes(tmp_path, monkeypatch, capsys, settings):
    import hashlib
    import io
    import json
    import zipfile
    import pytest
    import httpx
    from qsuite import watchdog, watchdog_news
    from tests.test_watchdog import prepare

    package = module("verified_package", "package.py")
    runtime = tmp_path / "runtime"
    root = runtime / "venv/lib/python3.13/site-packages/qsuite"
    root.mkdir(parents=True)
    code = {"security.py": b"# approved\n", "watchdog.py": b'MODULES = ("security.py", "watchdog.py")\n'}
    expected = {}
    for name, content in code.items():
        path = root / name
        path.write_bytes(content)
        path.chmod(0o644)
        expected[name] = {"sha256": hashlib.sha256(content).hexdigest(), "uid": 0, "mode": 0o644}
    real_stat = Path.stat
    def owned_stat(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if path.parent.name == "qsuite" and path.name in code:
            values = list(info)
            values[4] = 0
            return os.stat_result(values)
        return info
    monkeypatch.setattr(Path, "stat", owned_stat)
    state = tmp_path / "state"
    state.mkdir()
    (state / "baseline.json").write_text(json.dumps(expected))
    journals = []
    monkeypatch.setattr(package.subprocess, "run", lambda argv, **kw: journals.append(kw["input"]))
    package.report_old_code(runtime, state)
    assert capsys.readouterr().out == ""
    (root / "security.py").write_bytes(b"raise RuntimeError('must never import old code')\n")
    package.report_old_code(runtime, state)
    output = capsys.readouterr().out
    qualifier = module("integrity_qualification", "qualify-upgrade.py")
    assert any("security.py" in line for line in qualifier.mismatches(output))
    assert "security.py" in journals[-1]
    report = state / "package-integrity.json"
    assert json.loads(report.read_text())["modules"] == ["security.py"]
    (root / "security.py").write_bytes(code["security.py"])
    package.report_old_code(runtime, state)  # failed-configure retry preserves evidence
    assert capsys.readouterr().out == ""
    assert json.loads(report.read_text())["pending"] is True
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in code.items():
            archive.writestr("qsuite/" + name, content)
    approved = package.verified_baseline(stream.getvalue(), runtime)
    assert approved == expected
    (root / "security.py").write_bytes(b"# changed after comparison\n")
    package.write_baseline(state, approved)
    assert json.loads((state / "baseline.json").read_text()) == expected
    with pytest.raises(ValueError, match="differs from verified wheel: security.py"):
        package.verified_baseline(stream.getvalue(), runtime)
    (state / "baseline.json").write_text('{"../secret": {}}')
    package.report_old_code(runtime, state)
    assert "old baseline unreadable" in capsys.readouterr().out
    (state / "baseline.json").unlink()
    package.report_old_code(runtime, state)
    assert "old baseline missing" in capsys.readouterr().out
    directory = prepare(settings, tmp_path, monkeypatch)
    (directory / "package-integrity.json").write_bytes(report.read_bytes())
    url = "https://discord.com/api/webhooks/123456789012345678/fixture-secret"
    monkeypatch.setattr(watchdog_news, "channel", lambda s: (url, SimpleNamespace(l3_plus_mentions_everyone=False)))
    statuses, client_class = [], httpx.Client
    def respond(request):
        assert "security.py" in request.content.decode()
        assert "fixture-secret" not in request.content.decode()
        statuses.append(503 if not statuses else 200)
        return httpx.Response(statuses[-1])
    monkeypatch.setattr(watchdog.httpx, "Client", lambda **kw: client_class(**kw, transport=httpx.MockTransport(respond)))
    assert not watchdog.check(settings, state_dir=directory)["delivered"]
    saved = json.loads((directory / "state.json").read_text())
    watchdog.atomic(directory / "state.json", saved | {"next_attempt": 0})
    assert watchdog.check(settings, state_dir=directory)["delivered"]
    assert json.loads((directory / "package-integrity.json").read_text())["pending"] is False
    assert json.loads((directory / "package-integrity.json").read_text())["modules"] == ["security.py"]
    watchdog.atomic(directory / "package-integrity.json", json.loads(report.read_text()) | {"pending": True})
    assert watchdog.check(settings, state_dir=directory)["delivered"]
    assert statuses == [503, 200, 200]
    from qsuite import __version__

    lifecycle_state = tmp_path / "install-state"
    lifecycle_state.mkdir()
    (lifecycle_state / "baseline.json").write_text(json.dumps(expected))
    opt = tmp_path / "opt"
    opt.mkdir()
    (opt / "current").symlink_to(runtime)
    payload = tmp_path / "payload"
    (payload / "wheelhouse").mkdir(parents=True)
    wheel_name = f"qsuite-{__version__}-py3-none-any.whl"
    (payload / "VERSION").write_text(__version__)
    (payload / "wheelhouse" / wheel_name).write_bytes(stream.getvalue())
    (payload / "wheels.json").write_text(json.dumps({wheel_name: hashlib.sha256(stream.getvalue()).hexdigest()}))
    mapping = {"/opt/qsuite": opt, "/opt/qsuite/current": opt / "current",
               "/usr/lib/qsuite": payload, "/run/systemd/system": tmp_path}
    monkeypatch.setattr(package, "Path", lambda path: mapping.get(str(path), Path(path)))
    monkeypatch.setattr(package, "STATE", lifecycle_state)
    monkeypatch.setattr(package.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu"})
    monkeypatch.setattr(package, "trusted_runtime_path", lambda p: None)
    monkeypatch.setattr(package, "runtime_directory", lambda p: p.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(package.sys, "argv", ["package.py", "install", "configure"])
    installed = opt / __version__ / "venv/lib/python3.13/site-packages/qsuite"
    def provision(argv, **kwargs):
        if "venv" in argv:
            python = opt / __version__ / "venv/bin/python"
            python.parent.mkdir(parents=True)
            python.write_text("fixture")
        if "pip" in argv:
            assert (opt / "current").resolve() == runtime
            assert json.loads((lifecycle_state / "package-integrity.json").read_text())["modules"] == ["security.py"]
            installed.mkdir(parents=True, exist_ok=True)
            for name, content in code.items():
                (installed / name).write_bytes(content)
                (installed / name).chmod(0o644)
        assert "--baseline-update" not in argv
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(package.subprocess, "run", provision)
    before = os.umask(0o022)
    try:
        package.main()
    finally:
        os.umask(before)
    assert (opt / "current").resolve() == opt / __version__
    assert json.loads((lifecycle_state / "baseline.json").read_text()) == expected


def test_removal_without_markers_needs_no_runtime_or_config(tmp_path, monkeypatch, capsys):
    import pytest
    import subprocess

    package = module("marker_removal", "package.py")
    mapping = {"/run/systemd/system": tmp_path, "/etc/ufw": tmp_path / "ufw",
               "/opt/qsuite/current/venv": tmp_path / "missing-venv"}
    mapping["/etc/ufw"].mkdir()
    monkeypatch.setattr(package, "Path", lambda path: mapping.get(str(path), Path(path)))
    monkeypatch.setattr(package, "STATE", tmp_path / "state")
    monkeypatch.setattr(package.sys, "argv", ["package.py", "stop", "remove"])
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[0] != "/usr/bin/systemctl":
            raise FileNotFoundError("missing venv")
        if "stop" in argv and kwargs.get("check"):
            raise subprocess.CalledProcessError(5, argv)
        return SimpleNamespace(returncode=5)

    monkeypatch.setattr(package.subprocess, "run", run)
    package.main()
    assert all(a[0] == "/usr/bin/systemctl" for a in calls)
    for name in ("before.rules", "before6.rules", "before.init"):
        marker = mapping["/etc/ufw"] / name
        marker.write_text("# BEGIN QSUITE VPN PROTECTION\n")
        with pytest.raises((OSError, ValueError)):
            package.main()
        message = capsys.readouterr().err
        assert "QSuite VPN" in message and "remain" in message and "repair" in message
        marker.unlink()


def test_configure_retry_after_install_failure_keeps_verified_baseline(tmp_path, monkeypatch):
    import hashlib
    import io
    import json
    import subprocess
    import zipfile
    import pytest
    from qsuite import __version__

    package = module("retry_baseline", "package.py")
    opt, payload, state = (tmp_path / name for name in ("opt", "payload", "state"))
    root = opt / __version__ / "venv/lib/python3.13/site-packages/qsuite"
    root.mkdir(parents=True)
    (root / "security.py").write_bytes(b"new code")
    (payload / "wheelhouse").mkdir(parents=True)
    (payload / "VERSION").write_text(__version__)
    wheel = f"qsuite-{__version__}-py3-none-any.whl"
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("qsuite/watchdog.py", 'MODULES = ("security.py",)')
    content = stream.getvalue()
    (payload / "wheelhouse" / wheel).write_bytes(content)
    (payload / "wheels.json").write_text(json.dumps({wheel: hashlib.sha256(content).hexdigest()}))
    info = (root / "security.py").stat()
    expected = {"security.py": {"sha256": hashlib.sha256(b"new code").hexdigest(), "uid": info.st_uid, "mode": info.st_mode & 0o777}}
    package.write_baseline(state, {"security.py": expected["security.py"] | {"sha256": "0" * 64}})
    mapping = {"/opt/qsuite": opt, "/opt/qsuite/current": opt / "current",
               "/usr/lib/qsuite": payload, "/run/systemd/system": tmp_path}
    monkeypatch.setattr(package, "Path", lambda path: mapping.get(str(path), Path(path)))
    monkeypatch.setattr(package, "STATE", state)
    monkeypatch.setattr(package.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu"})
    monkeypatch.setattr(package, "trusted_runtime_path", lambda p: None)
    monkeypatch.setattr(package, "no_default_acl", lambda p: None)
    monkeypatch.setattr(package, "runtime_directory", lambda p: p.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(package, "verified_baseline", lambda *a: expected)
    monkeypatch.setattr(package.sys, "argv", ["package.py", "install", "configure"])
    attempts = []

    def run(argv, **kwargs):
        if argv[-1] == "install":
            attempts.append(argv)
            if len(attempts) == 1:
                raise subprocess.CalledProcessError(1, argv)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(package.subprocess, "run", run)
    before = os.umask(0o022)
    try:
        with pytest.raises(subprocess.CalledProcessError):
            package.main()
        assert (opt / "current").resolve() == opt / __version__
        assert json.loads((state / "baseline.json").read_text()) == expected
        package.main()
    finally:
        os.umask(before)
    assert len(attempts) == 2
    assert not (state / "package-integrity.json").exists()


def test_removal_without_systemd_warns_only_for_owned_markers(tmp_path, monkeypatch, capsys):
    package = module("offline_removal", "package.py")
    mapping = {"/run/systemd/system": tmp_path / "absent", "/etc/ufw": tmp_path}
    monkeypatch.setattr(package, "Path", lambda path: mapping.get(str(path), Path(path)))
    monkeypatch.setattr(package.sys, "argv", ["package.py", "stop", "remove"])
    monkeypatch.setattr(package.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no systemctl or cleanup without systemd")))
    package.main()
    assert capsys.readouterr().err == ""
    for name in ("before.rules", "before6.rules", "before.init"):
        marker = tmp_path / name
        marker.write_text("# BEGIN QSUITE VPN PROTECTION\n")
        package.main()
        message = capsys.readouterr().err
        assert "QSuite VPN" in message and "remain" in message and "systemd" in message
        marker.unlink()


def test_deeply_nested_baseline_is_reported_as_unreadable(tmp_path, monkeypatch, capsys):
    import json

    package = module("nested_baseline", "package.py")
    current, state = tmp_path / "current", tmp_path / "state"
    current.mkdir()
    state.mkdir()
    (state / "baseline.json").write_text("[" * 10000 + "0" + "]" * 10000)
    monkeypatch.setattr(package.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    package.report_old_code(current, state)
    assert "old baseline unreadable" in capsys.readouterr().out
    report = json.loads((state / "package-integrity.json").read_text())
    assert report["baseline_status"] == "unreadable" and report["pending"] is True


def test_update_installs_verified_copy_after_source_changes(tmp_path, monkeypatch, settings):
    import hashlib
    import subprocess

    import pytest

    from qsuite import installer

    original = b"verified package fixture"
    package = tmp_path / "download.deb"
    staging = tmp_path / "staging"
    staging.mkdir()
    paths = {
        "/var/lib": staging,
        "/var/backups/qsuite": tmp_path / "backups",
        "/var/lib/qsuite-watchdog/maintenance.json": tmp_path / "watchdog/maintenance.json",
    }
    monkeypatch.setattr(installer, "Path", lambda path: paths.get(str(path), Path(path)))
    monkeypatch.setattr(installer.os, "geteuid", lambda: 0)
    monkeypatch.setattr(installer, "check_root_file", lambda path: None)
    monkeypatch.setattr(installer, "Database", lambda _: SimpleNamespace(snapshot=lambda _: None))
    monkeypatch.setattr(installer.shutil, "copyfile", lambda source, target: target.write_text("fixture"))
    inspected, installed, modes = [], [], []
    fail_install = False

    def run(argv, **kwargs):
        if argv[0] == "/usr/bin/dpkg-deb":
            assert kwargs["timeout"] > 0
            path = Path(argv[2])
            inspected.append(path)
            modes.append(path.parent.stat().st_mode & 0o777)
            moved = package.rename(tmp_path / "moved.deb")
            moved.write_bytes(b"mutated original fixture")
            package.write_bytes(b"replacement fixture")
            return SimpleNamespace(stdout="qsuite\n")
        assert argv[:2] == ["/usr/bin/dpkg", "--install"]
        assert kwargs.get("timeout") is None
        path = Path(argv[2])
        assert path == inspected[-1]
        installed.append(path.read_bytes())
        if fail_install:
            raise subprocess.CalledProcessError(1, argv)
        return SimpleNamespace()

    monkeypatch.setattr(installer.subprocess, "run", run)
    checksum = hashlib.sha256(original).hexdigest()
    package.write_bytes(original)
    assert installer.update(settings, package, checksum)["package"] == package.name
    assert installed == [original]
    assert modes == [0o700]
    assert inspected[0].parent.parent == staging and not inspected[0].parent.exists()
    fail_install = True
    package.write_bytes(original)
    with pytest.raises(subprocess.CalledProcessError):
        installer.update(settings, package, checksum)
    assert installed == [original, original]
    assert not list(staging.iterdir())
    assert not paths["/var/lib/qsuite-watchdog/maintenance.json"].exists()
