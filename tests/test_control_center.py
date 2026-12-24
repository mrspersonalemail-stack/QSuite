import asyncio
import fcntl
import json
import os
import sqlite3
import struct
import threading
import time
import tty
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from qsuite.db import Database
from qsuite.packages import inventory
from .conftest import PASSWORD, login


PRIVATE = [
    "status",
    "services",
    "security",
    "security/events",
    "security/protocols",
    "backups",
    "incidents",
    "audit",
    "users",
    "roles",
    "performance/1h",
    "news/admin",
    "news-routing",
    "packages/qsecurity",
    "packages/qbackup",
    "logs/qsecurity",
    "logs/fail2ban",
]


@pytest.mark.parametrize("role", ["mod", "helper", "log_viewer"])
def test_player_presets_deny_private_apis(client, app, role):
    app.state.auth.create_user(role, PASSWORD, role)
    login(client, role)
    # A fake broker traps any forbidden data collection, not just hidden HTML.
    for path in PRIVATE:
        result = client.get("/api/v1/" + path)
        assert result.status_code in {403, 404}, (path, result.text)
        assert "isolated-test-fixture" not in result.text
    assert client.get("/api/v1/settings").json() == {"version": "1.1.0"}


@pytest.mark.parametrize("role", ["owner", "admin", "mod", "helper", "log_viewer"])
def test_role_permissions_return_only_catalogue_not_hashes(client, app, role):
    if role != "owner":
        app.state.auth.create_user(role, PASSWORD, role)
    login(client, role)
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 200
    assert "$argon2" not in response.text and PASSWORD not in response.text
    values = response.json()["permissions"]
    if role in {"mod", "helper", "log_viewer"}:
        assert not {
            "security.view",
            "admin_news.view",
            "terminal.open",
            "users.manage",
            "logs.system.read",
        } & set(values)


def test_custom_role_sessions_and_permissions(client, app):
    headers = login(client)
    body = {
        "name": "senior_mod",
        "label": "Senior Moderator",
        "permissions": ["minecraft.view", "logs.minecraft.read"],
    }
    assert client.put("/api/v1/roles/senior_mod", json=body, headers=headers).status_code == 200
    app.state.auth.create_user("senior", PASSWORD, "senior_mod")
    with TestClient(app) as other:
        login(other, "senior")
        assert other.get("/api/v1/minecraft").status_code == 200
        assert other.get("/api/v1/security").status_code == 403
        assert other.get("/api/v1/log-sources").json()["sources"] == [
            {"id": "minecraft", "label": "Minecraft · player activity", "permission": "logs.minecraft.read"}
        ]
        body["permissions"] = []
        assert client.put("/api/v1/roles/senior_mod", json=body, headers=headers).status_code == 200
        assert other.get("/api/v1/auth/me").status_code == 401


def test_admin_cannot_manage_owner_or_create_escalating_role(client, app):
    app.state.auth.create_user("admin", PASSWORD, "admin")
    h = login(client, "admin")
    owner = app.state.db.rows("SELECT id FROM users WHERE username='owner'")[0]["id"]
    assert (
        client.post(f"/api/v1/users/{owner}/password", json={"password": PASSWORD}, headers=h).status_code
        == 403
    )
    assert client.patch(f"/api/v1/users/{owner}", json={"enabled": False}, headers=h).status_code == 403
    assert (
        client.post(
            "/api/v1/users", json={"username": "escalate", "password": PASSWORD, "role": "owner"}, headers=h
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/v1/roles/rootlike",
            json={"name": "rootlike", "label": "Bad", "permissions": ["roles.manage"]},
            headers=h,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/users", json={"username": "newhelper", "password": PASSWORD, "role": "helper"}, headers=h
        ).status_code
        == 200
    )


def test_builtin_role_cannot_be_replaced(client):
    h = login(client)
    assert (
        client.put(
            "/api/v1/roles/helper",
            json={"name": "helper", "label": "Evil", "permissions": ["security.view"]},
            headers=h,
        ).status_code
        == 409
    )


def test_final_owner_expiration_protected(client, app):
    h = login(client)
    identifier = app.state.db.rows("SELECT id FROM users WHERE username='owner'")[0]["id"]
    assert (
        client.patch(
            f"/api/v1/users/{identifier}", json={"expires": int(time.time()) - 1}, headers=h
        ).status_code
        == 409
    )
    assert (
        client.patch(
            f"/api/v1/users/{identifier}", json={"expires": int(time.time()) + 86400}, headers=h
        ).status_code
        == 409
    )


def test_password_reset_requires_change_and_revokes_all_sessions(client, app):
    h = login(client)
    app.state.auth.create_user("member", PASSWORD, "helper")
    identifier = app.state.db.rows("SELECT id FROM users WHERE username='member'")[0]["id"]
    with TestClient(app) as other:
        login(other, "member")
        assert (
            client.post(
                f"/api/v1/users/{identifier}/password",
                json={"password": "a-new-private-password-2026"},
                headers=h,
            ).status_code
            == 200
        )
        assert other.get("/api/v1/auth/me").status_code == 401
        headers = login(other, "member", "a-new-private-password-2026")
        assert other.get("/api/v1/auth/me").json()["must_change"]
        assert other.get("/api/v1/minecraft").status_code == 403
        assert (
            other.post(
                "/api/v1/auth/password",
                json={"current_password": "wrong", "new_password": PASSWORD},
                headers=headers,
            ).status_code
            == 401
        )
        assert (
            other.post(
                "/api/v1/auth/password",
                json={"current_password": "a-new-private-password-2026", "new_password": PASSWORD},
                headers=headers,
            ).status_code
            == 200
        )
        assert other.get("/api/v1/auth/me").status_code == 401
        login(other, "member")
        assert not other.get("/api/v1/auth/me").json()["must_change"]
        assert other.get("/api/v1/minecraft").status_code == 200
    audit = client.get("/api/v1/audit").text
    assert PASSWORD not in audit and "a-new-private-password-2026" not in audit


def test_expired_accounts_cannot_login(client, app):
    app.state.auth.create_user("expired", PASSWORD, "helper", expires=int(time.time()) - 1)
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "expired", "password": PASSWORD},
        headers={"Origin": "http://testserver"},
    )
    assert response.status_code == 401


def test_privileged_mfa_policy_enforces_setup_without_lockout(client, app):
    h = login(client)
    assert (
        client.put(
            "/api/v1/authentication-policy", json={"require_privileged_mfa": True}, headers=h
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me").json()["mfa_required"]
    assert client.get("/api/v1/status").status_code == 403
    assert client.get("/api/v1/settings").status_code == 200
    assert client.post("/api/v1/auth/totp/enroll", json={}, headers=h).status_code == 200
    app.state.auth.create_user("helper", PASSWORD, "helper")
    login(client, "helper")
    assert not client.get("/api/v1/auth/me").json()["mfa_required"]


def test_individual_session_revocation_is_account_scoped(client, app):
    h = login(client)
    identifier = client.get("/api/v1/auth/sessions").json()["sessions"][0]["identifier"]
    app.state.auth.create_user("helper", PASSWORD, "helper")
    with TestClient(app) as other:
        oh = login(other, "helper")
        assert (
            other.post(f"/api/v1/auth/sessions/{identifier}/revoke", json={}, headers=oh).status_code == 404
        )
    assert client.post(f"/api/v1/auth/sessions/{identifier}/revoke", json={}, headers=h).status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_new_validation_errors_never_echo_credentials(client):
    h = login(client)
    secret = "private-value-that-must-not-be-echoed"
    r = client.post(
        "/api/v1/users",
        json={"username": "bad name", "password": secret, "role": "owner", "extra": secret},
        headers=h,
    )
    assert r.status_code == 422 and secret not in r.text


def test_news_classifications_api_and_secret_projection(client, app):
    h = login(client)
    secret = "https://discord.com/api/webhooks/123456789012345678/" + "test-secret-" * 5
    assert (
        client.put("/api/v1/news/admin/configuration", json={"webhook": secret}, headers=h).status_code == 200
    )
    assert (
        client.put(
            "/api/v1/news-routing",
            json={"routes": {"security.event": {"member": True, "admin": True}}},
            headers=h,
        ).status_code
        == 422
    )
    app.state.news.emit(
        "security.event", "SSH alert", "Private source 192.0.2.4 /etc/ssh", level=2, package="qsecurity"
    )
    assert secret not in client.get("/api/v1/news/admin").text
    app.state.auth.create_user("mod", PASSWORD, "mod")
    mh = login(client, "mod")
    assert client.get("/api/v1/news/admin").status_code == 403
    assert "192.0.2.4" not in client.get("/api/v1/news/member").text
    assert (
        client.post(
            "/api/v1/news/member",
            json={"title": "Event", "message": "Let's build!", "evidence": "SSH"},
            headers=mh,
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/news/member",
            json={"title": "Event", "message": "Let's build!", "style": "EVENT"},
            headers=mh,
        ).status_code
        == 200
    )
    assert (
        client.put("/api/v1/news/admin/configuration", json={"webhook": secret}, headers=mh).status_code
        == 403
    )
    assert secret not in json.dumps(app.state.db.rows("SELECT * FROM configuration"))


def test_package_actions_and_settings_require_capability_permissions(settings, tmp_path):
    from cryptography.fernet import Fernet
    from qsuite.api import create_app

    calls = []
    configured = settings.model_copy(update={"services": {"qsecurity": "qsecurity.service"}})

    def broker(s, operation, target="", **kw):
        calls.append((operation, target))
        if operation == "packages.inventory":
            return {"packages": inventory(s)}
        return {"events": [], "configured": False, "operation": operation, "output": ""}

    application = create_app(configured, Fernet.generate_key(), broker=broker)
    for name in ("owner", "mod", "helper"):
        application.state.auth.create_user(name, PASSWORD, name)
    with TestClient(application) as c:
        h = login(c, "mod")
        names = [p["name"] for p in c.get("/api/v1/packages").json()["packages"]]
        assert "qsecurity" not in names
        assert c.get("/api/v1/packages/qsecurity").status_code == 403
        assert c.post("/api/v1/packages/qsecurity/actions/scan_quick", json={}, headers=h).status_code == 403
        calls.clear()
        response = c.get("/api/v1/dashboard")
        assert response.status_code == 200
        assert set(response.json()["widgets"]) == {"minecraft", "crafty", "member_news"}
        assert not {"status", "security.status", "backups", "services"} & {o for o, t in calls}
        h = login(c)
        with application.state.db.connect() as db:
            db.execute("UPDATE sessions SET fresh_until=0")
        assert (
            c.post(
                "/api/v1/packages/qsecurity/configuration/apply", json={"values": {}}, headers=h
            ).status_code
            == 403
        )
        assert c.post("/api/v1/packages/qsecurity/actions/baseline", json={}, headers=h).status_code == 403


def test_control_permission_does_not_grant_private_job_output(client, app):
    h = login(client)
    app.state.auth.create_user("trigger", PASSWORD, "helper")
    assert (
        client.put(
            "/api/v1/roles/trigger",
            json={"name": "trigger", "label": "Trigger", "permissions": ["backup.run"]},
            headers=h,
        ).status_code
        == 200
    )
    identifier = app.state.db.rows("SELECT id FROM users WHERE username='trigger'")[0]["id"]
    assert client.patch(f"/api/v1/users/{identifier}", json={"role": "trigger"}, headers=h).status_code == 200
    login(client, "trigger")
    with app.state.db.connect() as c:
        c.execute(
            "INSERT INTO jobs(id,user_id,operation,status,created,result,permission) VALUES('private-result',?,'backup_validate','succeeded',?,?, 'backup.run')",
            (
                identifier,
                int(time.time()),
                json.dumps({"exit_code": 0, "output": "/srv/private/backup", "secret": "private"}),
            ),
        )
    r = client.get("/api/v1/jobs/private-result")
    assert r.status_code == 200 and "/srv/private" not in r.text and '"secret"' not in r.text


def test_account_setup_blocks_preexisting_terminal_ticket(settings):
    from cryptography.fernet import Fernet
    from qsuite.api import create_app
    from starlette.websockets import WebSocketDisconnect

    app = create_app(
        settings.model_copy(update={"terminal_enabled": True}),
        Fernet.generate_key(),
        broker=lambda *a, **k: {},
    )
    app.state.auth.create_user("owner", PASSWORD, "owner")
    with TestClient(app) as c:
        h = login(c)
        assert c.post("/api/v1/terminal/ticket", json={}, headers=h).status_code == 200
        assert (
            c.put(
                "/api/v1/authentication-policy", json={"require_privileged_mfa": True}, headers=h
            ).status_code
            == 200
        )
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/api/v1/terminal", headers={"Origin": "http://testserver"}):
                pass


def test_saving_webhook_skips_stale_backlog_but_allows_manual_retry(client, app):
    h = login(client)
    news = app.state.news
    old = news.emit("security.event", "Old", "Backlog", level=3)
    recent = news.emit("security.event", "Recent", "Backlog", level=3)
    with news.db.connect() as c:
        c.execute("UPDATE news_delivery SET state='unconfigured'")
        c.execute("UPDATE news_events SET ts=ts-90000 WHERE id=?", (old,))
        c.execute("UPDATE news_events SET ts=ts-80000 WHERE id=?", (recent,))
    secret = "https://discord.com/api/webhooks/123456789012345678/" + "test-secret-" * 5

    def states():
        return dict(tuple(r.values()) for r in news.db.rows("SELECT event_id,state FROM news_delivery"))

    for _ in range(2):  # First save, then replacement.
        response = client.put("/api/v1/news/admin/configuration", json={"webhook": secret}, headers=h)
        assert response.status_code == 200
        assert states() == {old: "skipped", recent: "queued"}
        assert response.json()["health"] == "healthy"
        with news.db.connect() as c:
            c.execute("UPDATE news_delivery SET state='unconfigured' WHERE event_id=?", (recent,))
    skipped = client.get("/api/v1/news/admin?delivery=skipped").json()["events"]
    assert [event["id"] for event in skipped] == [old]
    assert client.post(f"/api/v1/news/admin/{old}/retry", json={}, headers=h).status_code == 200
    assert states()[old] == "queued"


def test_allowed_package_action_queues_exactly_one_job(client, app, settings):
    settings.services["qsecurity"] = "qsecurity.service"
    headers = login(client)
    response = client.post("/api/v1/packages/qsecurity/actions/scan_quick", json={}, headers=headers)
    assert response.status_code == 200, response.text
    rows = app.state.db.rows("SELECT id,operation FROM jobs")
    assert rows == [{"id": response.json()["job"], "operation": "security.scan"}]


@pytest.fixture
def pty_terminal(settings):
    """The real terminal handler on a real PTY pair, driven as ASGI so the test controls backpressure."""
    from cryptography.fernet import Fernet
    from qsuite.api import create_app

    master, slave = os.openpty()
    tty.setraw(slave)

    def broker(settings, operation, target="", **kwargs):
        return ({"id": "f" * 32}, master) if operation == "terminal.open" else {}

    app = create_app(settings.model_copy(update={"terminal_enabled": True}), Fernet.generate_key(), broker=broker)
    app.state.auth.create_user("owner", PASSWORD, "owner")
    token, _ = app.state.auth.login("owner", PASSWORD, None, "LOCAL")
    issue = next(r.endpoint for r in app.routes if getattr(r, "path", None) == "/api/v1/terminal/ticket")
    ticket = issue(actor=app.state.auth.session(token))["ticket"]
    scope = {
        "type": "websocket", "path": "/api/v1/terminal", "root_path": "", "query_string": b"",
        "scheme": "ws", "client": ("LOCAL", 1), "server": ("testserver", 80), "subprotocols": [],
        "headers": [(b"host", b"testserver"), (b"origin", b"http://testserver"),
                    (b"cookie", f"qsuite-dev={token}".encode())],
    }

    async def serve(send, *messages):
        inbox = asyncio.Queue()
        for message in ({"type": "websocket.connect"}, {"type": "websocket.receive", "text": ticket}, *messages):
            inbox.put_nowait(message)
        await asyncio.wait_for(app(scope, inbox.get, send), 20)

    terminal = SimpleNamespace(master=master, slave=slave, serve=serve)
    yield terminal
    if terminal.slave is not None:
        os.close(terminal.slave)


def test_terminal_output_survives_a_slow_consumer(pty_terminal, monkeypatch):
    payload = b"".join(b"%07d\n" % i for i in range(40_000))  # Far more than 16 queued reads.
    real_read, interrupted, sent = os.read, [], []

    def read(fd, size):
        if fd == pty_terminal.master and not interrupted:
            interrupted.append(True)
            raise BlockingIOError  # A spurious wakeup must not end the session.
        return real_read(fd, size)

    def child(slave):
        view = memoryview(payload)
        try:
            while view:
                view = view[os.write(slave, view) :]
        finally:
            os.close(slave)  # Real end of file, while the queue is still full.

    async def send(message):
        if message["type"] == "websocket.send" and not any("bytes" in m for m in sent):
            await asyncio.sleep(0.5)  # Stall until the queue and the PTY buffer are full.
        sent.append(message)

    monkeypatch.setattr("qsuite.api.os.read", read)
    slave, pty_terminal.slave = pty_terminal.slave, None
    thread = threading.Thread(target=child, args=(slave,), daemon=True)
    thread.start()
    asyncio.run(pty_terminal.serve(send))
    thread.join(5)
    assert interrupted
    assert b"".join(m.get("bytes", b"") for m in sent) == payload
    assert sent[-1]["type"] == "websocket.close" and sent[-1]["code"] == 1000


def paste_messages(payload):
    return [{"type": "websocket.receive", "bytes": payload[i : i + 4096]} for i in range(0, len(payload), 4096)]


def test_terminal_paste_reaches_a_slow_child_intact(pty_terminal):
    payload = b"".join(b"%07d\n" % i for i in range(12_800))  # 100 KiB
    received = bytearray()

    def child(slave):
        time.sleep(0.3)  # Not reading yet, so the PTY buffer fills.
        try:
            while len(received) < len(payload) and (chunk := os.read(slave, 1024)):
                received.extend(chunk)
        except OSError:
            pass  # The session ended early and closed the master.
        finally:
            os.close(slave)

    async def send(message):
        pass

    slave, pty_terminal.slave = pty_terminal.slave, None
    thread = threading.Thread(target=child, args=(slave,), daemon=True)
    thread.start()
    asyncio.run(pty_terminal.serve(send, *paste_messages(payload)))
    thread.join(5)
    assert bytes(received) == payload


def watch_descriptor(monkeypatch, master, events):
    """Record when the handler registers, unregisters and closes the PTY master."""
    loop, real_close = asyncio.get_running_loop(), os.close

    def record(name, real):
        def call(fd, *args):
            if fd == master:
                events.append(name)
            return real(fd, *args)

        return call

    for name in ("add_writer", "remove_writer", "remove_reader"):
        monkeypatch.setattr(loop, name, record(name, getattr(loop, name)))
    monkeypatch.setattr("qsuite.api.os.close", record("close", real_close))


def test_terminal_limits_end_a_session_whose_child_never_reads(pty_terminal, monkeypatch):
    events, offset, sent = [], [0], []
    real_sleep, real_monotonic = asyncio.sleep, time.monotonic

    async def send(message):
        sent.append(message)

    async def scenario():
        watch_descriptor(monkeypatch, pty_terminal.master, events)
        monkeypatch.setattr("qsuite.api.asyncio.sleep", lambda d: real_sleep(0.01 if d == 5 else d))
        monkeypatch.setattr(
            "qsuite.api.time", SimpleNamespace(time=time.time, monotonic=lambda: real_monotonic() + offset[0])
        )
        # Expire the idle limit only after the input write has had time to stall.
        asyncio.get_running_loop().call_later(0.3, offset.__setitem__, 0, 301)
        await pty_terminal.serve(send, *paste_messages(b"x\n" * 50_000))

    asyncio.run(scenario())
    assert sent[-1]["type"] == "websocket.close" and sent[-1]["code"] == 1000
    assert offset == [301]  # Ended by the idle limit, short of the lifetime, not by a failed write.
    assert 1 <= events.count("add_writer") < 10  # Waiting, not spinning.
    assert events[-3:] == ["remove_writer", "remove_reader", "close"]


def test_terminal_failure_after_reader_registration_unregisters_before_close(pty_terminal, monkeypatch):
    events = []
    real_audit = Database.audit

    def audit(self, actor, source, action, *args):
        if action == "terminal.open":
            raise sqlite3.OperationalError("database is locked")
        return real_audit(self, actor, source, action, *args)

    async def send(message):
        pass

    async def scenario():
        watch_descriptor(monkeypatch, pty_terminal.master, events)
        await pty_terminal.serve(send)

    monkeypatch.setattr(Database, "audit", audit)
    with pytest.raises(sqlite3.OperationalError):
        asyncio.run(scenario())
    assert events == ["remove_reader", "close"]


def test_terminal_child_exit_with_input_pending_keeps_output(pty_terminal, monkeypatch):
    events, sent = [], []

    def child(slave):
        time.sleep(0.1)
        for i in range(20):  # More separate reads than the queue holds.
            os.write(slave, b"%07d\n" % i)
            time.sleep(0.01)
        os.close(slave)  # Exits without ever reading its input.

    async def send(message):
        if message["type"] == "websocket.send" and not any("bytes" in m for m in sent):
            await asyncio.sleep(0.6)  # Still stalled when the child exits.
        sent.append(message)

    async def scenario():
        watch_descriptor(monkeypatch, pty_terminal.master, events)
        slave, pty_terminal.slave = pty_terminal.slave, None
        threading.Thread(target=child, args=(slave,), daemon=True).start()
        await pty_terminal.serve(send, *paste_messages(b"x\n" * 50_000))

    asyncio.run(scenario())
    assert b"".join(m.get("bytes", b"") for m in sent) == b"".join(b"%07d\n" % i for i in range(20))
    assert events.count("add_writer") < 10


def test_terminal_input_that_looks_like_a_control_stays_input(pty_terminal, monkeypatch):
    typed = b'{"resize":[10,20]} is pasted text'
    written, sizes = [], []
    real_write, real_ioctl = os.write, fcntl.ioctl

    def write(fd, data):
        if fd == pty_terminal.master:
            written.append(bytes(data))
        return real_write(fd, data)

    def ioctl(fd, request, argument):
        sizes.append(struct.unpack("HHHH", argument)[:2])
        return real_ioctl(fd, request, argument)

    async def send(message):
        pass

    monkeypatch.setattr("qsuite.api.os.write", write)
    monkeypatch.setattr("qsuite.api.fcntl.ioctl", ioctl)
    asyncio.run(
        pty_terminal.serve(
            send,
            {"type": "websocket.receive", "bytes": typed},
            {"type": "websocket.receive", "text": '{"resize":[30,100]}'},
            # A tab still running the 1.1.0 page sends keystrokes as text: close, never run them.
            {"type": "websocket.receive", "text": "id\n"},
            {"type": "websocket.receive", "bytes": b"after close"},
        )
    )
    assert written == [typed]
    assert sizes == [(30, 100)]
