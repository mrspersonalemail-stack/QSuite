from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from qsuite.config import Settings
from qsuite.db import Database, redact
from qsuite.helper import Broker, OperationError, decode_request, run
from qsuite.permissions import ROLES, permitted
from .conftest import login


@pytest.mark.parametrize(
    "fields",
    [b'{"command":"id"}', b'{"operation":"status","extra":1}', b'{"operation":1}', b"[]", b'"status"'],
)
def test_helper_closed_schema(fields):
    with pytest.raises((OperationError, ValueError)):
        decode_request(fields)


@pytest.mark.parametrize(
    "operation,target",
    [
        ("execute", "id"),
        ("service.restart", "../../ssh"),
        ("service.start", "ssh.service;id"),
        ("history", "365d"),
        ("status", "unexpected"),
        ("restore_verify", "../../etc/shadow"),
        ("terminal.close", "123;id"),
    ],
)
def test_helper_rejects_unlisted_operations(settings, operation, target):
    with pytest.raises(OperationError):
        Broker(settings).execute(operation, target)


def test_no_critical_service_control(settings):
    settings = settings.model_copy(update={"services": {"ssh": "ssh.service"}})
    with pytest.raises(OperationError, match="critical"):
        Broker(settings).execute("service.stop", "ssh")


def test_bounded_process_timeout():
    with pytest.raises(OperationError, match="timed out"):
        run(["/usr/bin/sleep", "5"], timeout=0.1)


def test_bounded_process_output():
    with pytest.raises(OperationError, match="output limit"):
        run(["/usr/bin/yes"], timeout=2)


def test_command_arguments_are_not_shell_evaluated():
    result = run(["/usr/bin/printf", "%s", "$(id); touch /tmp/qsuite-never-created"])
    assert result["output"] == "$(id); touch /tmp/qsuite-never-created"
    assert not Path("/tmp/qsuite-never-created").exists()


@pytest.mark.parametrize(
    "change",
    [
        {"bind": "0.0.0.0"},
        {"mode": "production", "origin": "http://example.test"},
        {"access": "wan"},
        {"services": {"bad": "ssh.service;id"}},
        {"security": {"trusted_cidrs": ["192.0.2.9/24"]}},
        {"terminal_user": "qsuite"},
    ],
)
def test_config_rejects_unsafe_defaults(change):
    with pytest.raises(ValueError):
        Settings.model_validate(change)


def test_public_defaults_do_not_assume_minecraft():
    s = Settings()
    assert s.access == "lan" and s.bind == "127.0.0.1"
    assert s.integration.minecraft_root is None
    assert not s.security.trusted_countries
    assert not s.security.enforce


def test_redaction_and_log_injection():
    raw = "password=secret-value\nAuthorization: Bearer abcdef\nhttps://discord.com/api/webhooks/123/fake-value\n\x1bInjected\x00"
    result = redact(raw)
    for value in ("secret-value", "abcdef", "fake-value", "\x1b", "\x00"):
        assert value not in result


def test_schema_snapshot_and_version_guard(tmp_path):
    db = Database(tmp_path / "state.db")
    db.initialize()
    db.audit("operator", "LOCAL", "test", "success")
    db.snapshot(tmp_path / "copy.db")
    assert Database(tmp_path / "copy.db").rows("SELECT * FROM audit")[0]["action"] == "test"
    with db.connect() as c:
        c.execute("PRAGMA user_version=999")
    with pytest.raises(ValueError, match="newer"):
        db.initialize()


def test_roles_are_monotonic():
    assert ROLES["viewer"] <= ROLES["operator"] <= ROLES["administrator"] <= ROLES["owner"]
    assert not permitted("invented", "terminal.open")
    assert not permitted("operator", "users.manage")


def test_api_service_target_validation(client, app):
    h = login(client)
    assert client.post("/api/v1/services/restart", json={"target": "ssh;id"}, headers=h).status_code == 422


def test_job_owner_visibility(client, app):
    h = login(client)
    result = client.post("/api/v1/backups/validate", json={}, headers=h)
    assert result.status_code == 202
    job = result.json()["job"]
    assert client.get("/api/v1/jobs/" + job).status_code == 200
    app.state.auth.create_user("viewer", "test-only-correct-password-2026", "viewer")
    with TestClient(app) as other:
        login(other, "viewer")
        assert other.get("/api/v1/jobs/" + job).status_code == 404


def test_asset_path_traversal(client):
    assert client.get("/assets/..%2f..%2fetc%2fshadow").status_code in {400, 404}
    assert client.get("/assets/config.toml").status_code == 404
    assert client.get("/assets/app.js").status_code == 200


def test_websocket_origin_and_anonymous_rejection(client):
    from starlette.websockets import WebSocketDisconnect

    for origin in ("http://testserver", "https://evil.example"):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/api/v1/terminal", headers={"Origin": origin}):
                pass


def test_websocket_viewer_rejection(client, app):
    from starlette.websockets import WebSocketDisconnect

    app.state.auth.create_user("viewer", "test-only-correct-password-2026", "viewer")
    login(client, "viewer")
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/v1/terminal", headers={"Origin": "http://testserver"}):
            pass


def test_job_submission_write_lock_keeps_loop_responsive(app, monkeypatch):
    import asyncio
    import threading
    from starlette.requests import Request
    from qsuite.api import Operation
    from .conftest import PASSWORD

    async def fixture_broker(func, *args, **kwargs):
        return func(*args, **kwargs)
    monkeypatch.setattr("qsuite.api.run_in_threadpool", fixture_broker)
    token, _ = app.state.auth.login("owner", PASSWORD, None, "LOCAL")
    actor = app.state.auth.session(token)
    handler = next(r.endpoint for r in app.routes if getattr(r, "path", None) == "/api/v1/backups/validate")
    request = Request({"type": "http", "client": ("LOCAL", 1), "headers": []})
    locked, release = threading.Event(), threading.Event()
    def locker():
        with app.state.db.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            locked.set()
            release.wait(2)
    thread = threading.Thread(target=locker)
    thread.start()
    assert locked.wait(1)
    async def scenario():
        # Poll also when sandboxed cross-thread loop wakeups are unavailable.
        loop = asyncio.get_running_loop()
        def poll():
            loop.call_later(0.01, poll)
        poll()
        submission = asyncio.create_task(handler(Operation(), request, actor))
        try:
            await asyncio.sleep(0.05)
            assert not submission.done(), "SQLite write blocked the event loop"
        finally:
            release.set()
            await submission
            # Let the retained job task finish before closing the loop.
            pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            if pending:
                await asyncio.gather(*pending)
    try:
        asyncio.run(scenario())
    finally:
        release.set()
        thread.join()


def test_legacy_adapter_executes_checked_path_with_configured_argv(settings, tmp_path, monkeypatch):
    import qsuite.helper as helper

    checked = tmp_path / "checked"
    checked.write_text("unused")
    configured = tmp_path / "multicall"
    configured.symlink_to(checked)
    settings = settings.model_copy(update={"integration": settings.integration.model_copy(update={"legacy_commands": {"doctor": str(configured)}})})
    seen = []
    monkeypatch.setattr(helper, "check_root_file", lambda path: seen.append(path))
    def launch(argv, **kwargs):
        assert argv[0] == str(configured)
        assert kwargs["executable"] == str(checked)
        raise OperationError("launch intercepted")
    monkeypatch.setattr(helper.subprocess, "Popen", launch)
    with pytest.raises(OperationError, match="intercepted"):
        Broker(settings).execute("doctor")
    assert seen == [checked]


def test_terminal_launcher_excludes_writable_home_from_imports(settings, tmp_path, monkeypatch):
    import os
    import subprocess
    from types import SimpleNamespace
    import qsuite.helper as helper

    settings = settings.model_copy(update={"terminal_enabled": True})
    user = SimpleNamespace(pw_uid=12345, pw_gid=12345, pw_name="terminal", pw_dir=str(tmp_path))
    monkeypatch.setattr(helper.pwd, "getpwnam", lambda name: user)
    monkeypatch.setattr(helper.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=27))
    monkeypatch.setattr(helper.os, "getgrouplist", lambda *args: [12345])
    real_popen = subprocess.Popen
    def launch(argv, **kwargs):
        assert argv[1:4] == ["-P", "-s", "-m"]
        assert kwargs["env"] == {"HOME": str(tmp_path), "USER": "terminal", "PATH": "/usr/bin:/bin", "TERM": "xterm-256color", "LANG": "C.UTF-8"}
        # Probe the same interpreter and environment without starting a terminal.
        with real_popen([argv[0], *argv[1:-2], "-c", "import sys, os, site; assert sys.flags.safe_path; assert sys.flags.no_user_site; assert not site.ENABLE_USER_SITE; assert os.getcwd() not in sys.path"], cwd=kwargs["cwd"], env=kwargs["env"]) as child:
            assert child.wait(timeout=5) == 0
        return SimpleNamespace()
    monkeypatch.setattr(helper.subprocess, "Popen", launch)
    broker = Broker(settings)
    identifier, master = broker.open_terminal()
    os.close(master)
    assert identifier in broker.terminals


def test_helper_client_authenticates_server_before_sending(settings, monkeypatch):
    import socket
    import struct
    import qsuite.helper as helper

    class Peer:
        uid = 1000
        sent = False
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def settimeout(self, value):
            pass
        def connect(self, path):
            assert path == settings.helper_socket
        def getsockopt(self, level, option, size):
            assert (level, option, size) == (socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            return struct.pack("3i", 123, self.uid, 1000)
        def sendall(self, value):
            self.sent = True
        def recv(self, size):
            return b'{"data":{"forged":true}}\n'
    peer = Peer()
    monkeypatch.setattr(helper.socket, "socket", lambda *args: peer)
    with pytest.raises(OperationError, match="peer"):
        helper.request(settings, "status")
    assert not peer.sent
    peer.uid = 0
    assert helper.request(settings, "status") == {"forged": True}
    assert peer.sent


def test_offsite_status_rejects_oversized_and_unsafe_content(settings, tmp_path):
    import os
    from qsuite.helper import backups

    status = tmp_path / "offsite"
    settings = settings.model_copy(update={"integration": settings.integration.model_copy(update={"backup_root": str(tmp_path), "offsite_status": str(status)})})
    status.write_bytes(b"now\tPASS" + b" " * 10000)
    assert backups(settings)["offsite"] == {"state": "unknown"}
    for content in (b"now\tPASS", b"now\tFAIL", b"now\tRUNNING"):
        status.write_bytes(content)
        assert backups(settings)["offsite"]["state"] == content.decode().split("\t")[1]
    for content in (b"\xff", b"bad", b"\tPASS"):
        status.write_bytes(content)
        assert backups(settings)["offsite"] == {"state": "unknown"}
    status.unlink()
    valid = tmp_path / "valid-status"
    valid.write_bytes(b"now\tPASS")
    status.symlink_to(valid)
    assert backups(settings)["offsite"] == {"state": "unknown"}
    status.unlink()
    os.mkfifo(status)
    assert backups(settings)["offsite"] == {"state": "unknown"}


def test_offsite_directory_does_not_leak_descriptors(settings, tmp_path):
    import os
    from qsuite.helper import backups

    settings = settings.model_copy(update={"integration": settings.integration.model_copy(update={"backup_root": str(tmp_path), "offsite_status": str(tmp_path)})})
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        assert backups(settings)["offsite"] == {"state": "unknown"}
    assert len(os.listdir("/proc/self/fd")) == before
