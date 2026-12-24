import json
import time

from cryptography.fernet import Fernet
import httpx
import pytest

from qsuite.db import Database
from qsuite.news import EVENTS, NewsStore


@pytest.fixture
def news(tmp_path):
    db = Database(tmp_path / "app.db")
    db.initialize()
    return NewsStore(db, Fernet(Fernet.generate_key()))


@pytest.mark.parametrize(
    "level,target,content,mentions",
    [
        (0, None, "", []),
        (1, None, "", []),
        (2, "123456789012345678", "<@123456789012345678>", []),
        (3, None, "@everyone", ["everyone"]),
        (4, None, "@everyone", ["everyone"]),
        (5, None, "@everyone", ["everyone"]),
    ],
)
def test_exact_central_mention_policy(news, level, target, content, mentions):
    news.configure("admin", policy={"level_2_admin_user_id": target})
    identifier = news.emit(
        "security.event", "Alert @everyone", "<@987654321098765432> @everyone @here", level=level
    )
    row = news.db.rows("SELECT * FROM news_events WHERE id=?", (identifier,))[0]
    payload = news.payload(row, "admin")
    assert payload["content"] == content
    assert payload["allowed_mentions"]["parse"] == mentions
    if level == 2:
        assert payload["allowed_mentions"]["users"] == [target]
    assert "@everyone" not in payload["embeds"][0]["description"]
    if level == 0:
        assert not news.db.rows("SELECT * FROM news_delivery")


def test_snowflake_not_raw_mention_and_separate_secrets(news):
    with pytest.raises(ValueError):
        news.configure("admin", policy={"level_2_admin_user_id": "@everyone"})
    with pytest.raises(ValueError):
        news.configure("member", secret="http://127.0.0.1/admin")  # noqa: S106 -- deliberately invalid non-credential URL
    secret = "https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    news.configure("admin", secret=secret)
    with pytest.raises(ValueError):
        news.configure("member", secret=secret)
    with pytest.raises(ValueError):
        news.configure("member", secret=secret.replace("/api/", "/api/v10/"))
    assert secret not in json.dumps(news.health("admin"))


@pytest.mark.parametrize(
    "message",
    [
        "SSH login successful",
        "Source 192.0.2.4",
        "Read /etc/ssh/sshd_config",
        "SMART is failing",
        "CVE-2026-12345",
        "User connected from 2001:db8::1",
    ],
)
def test_composer_rejects_recognizable_private_operational_information(news, message):
    with pytest.raises(ValueError):
        news.emit("community.announcement", "Notice", message, package="qwebhook")


@pytest.mark.parametrize("event", [name for name, e in EVENTS.items() if e.classification != "PUBLIC_SAFE"])
def test_hard_classification_survives_corrupted_route_row(news, event):
    with news.db.connect() as c:
        c.execute("UPDATE news_routes SET member=1 WHERE event=?", (event,))
    news.emit(event, "Private", "192.0.2.1 /etc/ssh username", level=3)
    assert news.history("member") == []
    assert not news.db.rows("SELECT * FROM news_delivery WHERE channel='member'")


def test_public_crash_projection_cannot_include_private_diagnostic(news):
    news.set_routes({"minecraft.crash": {"member": True, "admin": True}})
    identifier = news.emit("minecraft.crash", "Secret title", "IP 192.0.2.1 private /srv/path", level=2, package="qmc")
    row = news.db.rows("SELECT * FROM news_events WHERE id=?", (identifier,))[0]
    public = json.dumps(news.payload(row, "member"))
    assert "192.0.2.1" not in public and "/srv/path" not in public and "Secret title" not in public
    assert news.payload(row, "member")["allowed_mentions"]["parse"] == []


def test_discord_outage_preserves_event_and_bounded_retries(news):
    secret = "https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    news.configure("admin", secret=secret)
    identifier = news.emit("security.event", "Important", "Security remains independent", level=3)

    def unavailable(request):
        raise httpx.ConnectError("private URL " + secret, request=request)

    transport = httpx.MockTransport(unavailable)
    now = news.db.rows("SELECT next_attempt FROM news_delivery")[0]["next_attempt"]
    for _ in range(5):
        news.deliver(transport=transport, now=now)
        state = news.db.rows("SELECT * FROM news_delivery")[0]
        assert secret not in state["error"]
        now = state["next_attempt"]
    assert state["state"] == "failed" and state["attempts"] == 5
    assert news.db.rows("SELECT id FROM news_events")[0]["id"] == identifier
    assert news.health("admin")["health"] == "degraded"


def test_rate_limit_and_success_delivery(news):
    news.configure(
        "admin", secret="https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    )
    news.emit("security.event", "TEST", "Bounded rate limiting", level=2, test=True)
    transport = httpx.MockTransport(lambda r: httpx.Response(429, headers={"Retry-After": "999999"}))
    now = news.db.rows("SELECT next_attempt FROM news_delivery")[0]["next_attempt"]
    news.deliver(transport=transport, now=now)
    assert news.db.rows("SELECT next_attempt FROM news_delivery")[0]["next_attempt"] == now + 3600
    seen = []

    def delivered(request):
        seen.append(json.loads(request.content))
        assert request.url.params.get("wait") == "true"
        return httpx.Response(200, json={"id": "fixture"})

    news.deliver(transport=httpx.MockTransport(delivered), now=now + 3600)
    assert "🧪 TEST" in seen[0]["embeds"][0]["title"]
    assert news.db.rows("SELECT state FROM news_delivery")[0]["state"] == "delivered"


def test_foreign_redirect_not_followed(news):
    news.configure(
        "admin", secret="https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    )
    news.emit("admin.test", "Test", "No SSRF", test=True)
    seen = []

    def redirect(request):
        seen.append(str(request.url.host))
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/root"})

    news.deliver(transport=httpx.MockTransport(redirect))
    assert seen == ["discord.com"]


def test_unconfigured_event_later_delivers_and_deduplicates(news):
    news.emit("security.event", "Important", "Retain evidence", identifier="source-1")
    news.emit("security.event", "Important", "Retain evidence", identifier="source-1")
    news.deliver()
    assert news.db.rows("SELECT state FROM news_delivery")[0]["state"] == "unconfigured"
    assert len(news.db.rows("SELECT * FROM news_events")) == 1
    news.configure(
        "admin", secret="https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    )
    news.deliver(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    assert news.db.rows("SELECT state FROM news_delivery")[0]["state"] == "delivered"


def test_private_package_cannot_relabel_its_events_as_community(news):
    with pytest.raises(ValueError, match="producer"):
        news.emit("community.announcement", "Generic heading", "Private internal account activity", package="qsecurity")


def test_rate_limit_costs_no_attempt_and_critical_alerts_go_first(news):
    base = "https://discord.com/api/webhooks/123456789012345678/"
    news.configure("member", secret=base + "member-secret--" * 5)
    news.configure("admin", secret=base + "fixture-secret-" * 5)
    for number in range(6):
        news.emit("security.event", f"low {number}", "Routine", level=1)
    news.emit("security.event", "critical", "Act now", level=4)
    news.emit("community.announcement", "Notice", "Hello", package="qwebhook")
    now = int(time.time()) + 1
    seen, headers = [], {"Retry-After": "nan"}

    def respond(request):
        payload = json.loads(request.content)
        seen.append(payload["username"].rsplit(" ", 2)[-2] + " " + payload["embeds"][0]["title"].rsplit(" ", 1)[-1])
        return httpx.Response(429, headers=headers) if "Admin" in payload["username"] else httpx.Response(200)

    transport = httpx.MockTransport(respond)
    for _ in range(8):
        news.deliver(transport=transport, now=now)
        now += 600
    critical = news.db.rows(
        "SELECT d.* FROM news_delivery d JOIN news_events e ON e.id=d.event_id WHERE e.title='critical'"
    )[0]
    assert (critical["state"], critical["attempts"]) == ("retry", 0)
    # One admin request per rate limit window, the critical one first.
    assert [title for title in seen if title.startswith("Admin")] == ["Admin critical"] * 8
    assert seen.count("Member Notice") == 1

    # Low rows eventually outrank newer severe ones.
    with news.db.connect() as c:
        c.execute("UPDATE news_events SET ts=ts-18001 WHERE title='low 0'")
    seen.clear()
    news.deliver(transport=transport, now=now)
    assert seen == ["Admin 0"]

    # A global limit holds the other channel too.
    news.emit("community.announcement", "Second", "Hello", package="qwebhook")
    headers = {"Retry-After": "-5", "X-RateLimit-Global": "true"}
    seen.clear()
    news.deliver(transport=transport, now=now + 600)
    assert seen == ["Admin 0"]
    news.deliver(transport=transport, now=now + 601)
    assert seen == ["Admin 0"]


def test_rate_limit_hold_covers_later_and_retried_rows(news):
    base = "https://discord.com/api/webhooks/123456789012345678/"
    news.configure("member", secret=base + "member-secret--" * 5)
    news.configure("admin", secret=base + "fixture-secret-" * 5)
    old = news.emit("security.event", "Old", "Failed earlier", level=1)
    with news.db.connect() as c:
        c.execute("UPDATE news_delivery SET state='failed',attempts=5")
    news.emit("security.event", "First", "Limited", level=1)
    now = int(time.time()) + 1
    seen, status = [], 429

    def respond(request):
        seen.append(json.loads(request.content)["username"])
        return httpx.Response(status, headers={"Retry-After": "300"})

    transport = httpx.MockTransport(respond)
    news.deliver(transport=transport, now=now)
    assert len(seen) == 1
    later = news.emit("security.event", "Later", "New during hold", level=4)
    with news.db.connect() as c:  # What the manual retry endpoint does.
        c.execute("UPDATE news_delivery SET state='queued',attempts=0,next_attempt=? WHERE event_id=?", (now, old))
    news.emit("community.announcement", "Other", "Member News continues", package="qwebhook")
    status = 200
    seen.clear()
    news.deliver(transport=transport, now=now + 299)
    assert seen == ["QSuite · Member News"]
    states = news.db.rows("SELECT state FROM news_delivery WHERE event_id IN (?,?)", (old, later))
    assert [row["state"] for row in states] == ["queued", "queued"]
    seen.clear()
    news.deliver(transport=transport, now=now + 300)
    assert seen == ["QSuite · Admin News"] * 3

    # A shorter limit keeps a live hold; an absurd or damaged one silences nothing.
    def hold(value=None):
        if value is not None:
            with news.db.connect() as c:
                c.execute("UPDATE configuration SET value=? WHERE key='news.hold.admin'", (value,))
        return news.db.rows("SELECT value FROM configuration WHERE key='news.hold.admin'")

    for value in (str(now + 99999), "soon", "inf"):
        hold(value)
        news.emit("security.event", "Again", "Still delivered", level=1)
        seen.clear()
        news.deliver(transport=transport, now=now + 1000)
        assert seen == ["QSuite · Admin News"]
    hold(str(now + 99999))
    status = 429
    news.emit("security.event", "Limit", "Replaces the damaged hold", level=1)
    news.deliver(transport=transport, now=now + 1000)
    assert hold()[0]["value"] == str(now + 1300)
    news.configure("admin", secret=base + "replaced-secret" * 5)
    assert not hold()


@pytest.mark.parametrize(
    "value,expected",
    [
        ("20.2", 21),
        ("1200", 1200),
        ("1e300", 3600),
        (None, 15),
        ("soon", 15),
        ("-5", 15),
        ("nan", 15),
        ("inf", 15),
        ("-inf", 15),
        ("Wed, 21 Oct 2026 07:28:00 GMT", 15),
    ],
)
def test_retry_after_values(news, value, expected):
    news.configure(
        "admin", secret="https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    )
    news.emit("security.event", "Limited", "Retry-After handling", level=1)
    headers = {} if value is None else {"Retry-After": value}
    now = int(time.time()) + 1
    news.deliver(transport=httpx.MockTransport(lambda r: httpx.Response(429, headers=headers)), now=now)
    assert news.db.rows("SELECT next_attempt FROM news_delivery")[0]["next_attempt"] == now + expected


def test_first_webhook_skips_stale_unprocessed_rows_but_replacement_keeps_them(news):
    secret = "https://discord.com/api/webhooks/123456789012345678/" + "fixture-secret-" * 5
    news.emit("security.event", "Stale", "Never processed", level=3)
    with news.db.connect() as c:
        c.execute("UPDATE news_events SET ts=ts-90000")
    news.configure("admin", secret=secret)
    seen = []

    def delivered(request):
        seen.append(request)
        return httpx.Response(200)

    news.deliver(transport=httpx.MockTransport(delivered))
    assert not seen
    assert news.db.rows("SELECT state FROM news_delivery")[0]["state"] == "skipped"
    for state in ("queued", "retry"):
        with news.db.connect() as c:
            c.execute("UPDATE news_delivery SET state=?", (state,))
        news.configure("admin", secret=secret)
        assert news.db.rows("SELECT state FROM news_delivery")[0]["state"] == state
