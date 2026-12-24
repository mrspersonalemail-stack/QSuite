"""RFC 6238 vectors and full authenticator enrollment/state regressions."""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import logging

import pyotp
import pytest
from cryptography.fernet import Fernet

from qsuite.auth import Auth, AuthError
from qsuite.totp import authenticator, debug, fingerprint, matching_counter, normalize_secret
from .conftest import login, PASSWORD

# RFC 6238 Appendix B: public reference keys, 8-digit outputs, Unix seconds.
# The SHA-256/512 keys have 32/64 bytes (RFC errata 2866).
VECTORS = [
    (59, '94287082', '46119246', '90693936'),
    (1111111109, '07081804', '68084774', '25091201'),
    (1111111111, '14050471', '67062674', '99943326'),
    (1234567890, '89005924', '91819424', '93441116'),
    (2000000000, '69279037', '90698825', '38618901'),
    (20000000000, '65353130', '77737706', '47863826'),
]
REFERENCE = b'12345678901234567890'
REFERENCE_SECRET = base64.b32encode(REFERENCE).decode()
NOW = 1792200010


@pytest.fixture
def clock(monkeypatch):
    state = [NOW]
    monkeypatch.setattr('qsuite.auth.time.time', lambda: state[0])
    return state


@pytest.mark.parametrize('timestamp,sha1,sha256,sha512', VECTORS)
@pytest.mark.parametrize('algorithm,length,column', [('sha1', 20, 0), ('sha256', 32, 1), ('sha512', 64, 2)])
def test_rfc6238_vectors(timestamp, sha1, sha256, sha512, algorithm, length, column):
    key = (REFERENCE * 4)[:length]
    totp = pyotp.TOTP(base64.b32encode(key).decode(), digits=8, interval=30, digest=getattr(hashlib, algorithm))
    code = (sha1, sha256, sha512)[column]
    correct = totp.at(timestamp) == code
    assert correct
    assert matching_counter(totp, code, timestamp, window=0) == timestamp // 30


@pytest.mark.parametrize('timestamp,sha1,sha256,sha512', VECTORS)
def test_production_six_digits_and_leading_zeroes(timestamp, sha1, sha256, sha512):
    totp = authenticator(REFERENCE_SECRET)
    code = sha1[-6:]
    correct = totp.at(timestamp) == code
    assert correct
    assert totp.digits == 6 and totp.interval == 30 and totp.digest == hashlib.sha1
    assert matching_counter(totp, code, timestamp) == timestamp // 30


def test_base32_normalization_and_secret_fingerprints():
    padded = base64.b32encode(REFERENCE + b'1').decode()
    display = ' \n'.join(padded.lower()[i:i + 4] for i in range(0, len(padded), 4))
    same = normalize_secret(display) == padded.rstrip('=')
    assert same
    same_fp = fingerprint(display) == fingerprint(padded.rstrip('='))
    assert same_fp
    same_code = authenticator(display).at(NOW) == authenticator(padded).at(NOW)
    assert same_code
    with pytest.raises(ValueError, match='^invalid authenticator secret$'):
        authenticator(authenticator(REFERENCE_SECRET).provisioning_uri('fixture', issuer_name='QSuite'))
    for value in ('', 'ABC!23', 'A', 'AB=CDEF', '1' * 32):
        with pytest.raises(ValueError, match='^invalid authenticator secret$'):
            normalize_secret(value)


@pytest.mark.parametrize('bad', [123456, None, '１２３４５６', '12345', '1234567', ' 123456', 'ABCDEF'])
def test_otp_is_exact_ascii_string(bad):
    assert matching_counter(authenticator(REFERENCE_SECRET), bad, NOW) is None


@pytest.mark.parametrize('offset', [-2, -1, 0, 1, 2])
def test_verification_window_is_exactly_one_step(offset):
    totp = authenticator(REFERENCE_SECRET)
    matched = matching_counter(totp, totp.at(NOW + offset * 30), NOW)
    assert matched == (NOW // 30 + offset if abs(offset) <= 1 else None)


def pending(app):
    with app.state.db.connect() as c:
        return dict(c.execute("SELECT * FROM users WHERE username='owner'").fetchone())


def test_reopening_enrollment_keeps_the_issued_secret(client, app, clock):
    key = Fernet.generate_key()
    app.state.auth.cipher = Fernet(key)
    headers = login(client)
    first = client.post('/api/v1/auth/totp/enroll', json={}, headers=headers)
    before = pending(app)
    cipher = app.state.auth.cipher
    second = client.post('/api/v1/auth/totp/enroll', json={}, headers=headers)
    after = pending(app)
    assert first.status_code == second.status_code == 200
    same = first.json()['uri'] == second.json()['uri']
    assert same, 'setup replaced its pending secret'
    # Another worker/restarted Auth must recover the same pending enrollment.
    restarted = Auth(app.state.db, app.state.auth.settings, key)
    session = restarted.session(client.cookies['qsuite-dev'])
    same = restarted.enroll(session) == first.json()['uri']
    assert same
    same_blob = before['totp_pending'] == after['totp_pending']
    assert same_blob and not after['totp']
    totp = pyotp.parse_uri(first.json()['uri'])
    db_secret = cipher.decrypt(after['totp_pending'].encode()).decode()
    same_key = fingerprint(totp.secret) == fingerprint(db_secret)
    assert same_key
    assert totp.digits == 6 and totp.interval == 30 and totp.digest == hashlib.sha1
    assert client.post('/api/v1/auth/totp/confirm', json={'otp': totp.at(clock[0])}, headers=headers).status_code == 200
    enabled = pending(app)
    same_blob = enabled['totp'] == before['totp_pending']
    assert same_blob and enabled['totp_pending'] is None


def test_concurrent_enrollment_and_stale_actor_cannot_replace_active_secret(client, app, clock):
    login(client)
    auth = app.state.auth
    session = auth.session(client.cookies['qsuite-dev'])
    with ThreadPoolExecutor(max_workers=4) as pool:
        uris = list(pool.map(lambda _: auth.enroll(session), range(4)))
    same = len(set(uris)) == 1
    assert same
    totp = pyotp.parse_uri(uris[0])
    auth.confirm_enrollment(session, totp.at(clock[0]))
    before = pending(app)
    with pytest.raises(AuthError, match='2FA already enabled'):
        auth.enroll(session)  # actor.mfa is stale/False, DB must win.
    after = pending(app)
    unchanged = before['totp'] == after['totp'] and after['totp_pending'] is None
    assert unchanged
    with pytest.raises(AuthError, match='no pending enrollment'):
        auth.confirm_enrollment(session, totp.at(clock[0]))
    with app.state.db.connect() as c:
        assert c.execute('SELECT COUNT(*) FROM recovery').fetchone()[0] == 10


@pytest.mark.parametrize('offset', [-2, -1, 0, 1, 2])
def test_enrollment_window_and_exact_replay_counter(client, app, clock, offset):
    headers = login(client)
    result = client.post('/api/v1/auth/totp/enroll', json={}, headers=headers)
    totp = pyotp.parse_uri(result.json()['uri'])
    value = totp.at(clock[0] + offset * 30)
    before = pending(app)
    response = client.post('/api/v1/auth/totp/confirm', json={'otp': value}, headers=headers)
    user = pending(app)
    if abs(offset) > 1:
        assert response.status_code == 403
        unchanged = before['totp_pending'] == user['totp_pending'] and user['totp'] is None
        assert unchanged and user['totp_last'] == -1
        with app.state.db.connect() as c:
            assert c.execute('SELECT COUNT(*) FROM recovery').fetchone()[0] == 0
    else:
        assert response.status_code == 200
        assert user['totp_last'] == clock[0] // 30 + offset
        assert not app.state.auth._second_factor(user, value)
        if offset == -1:
            assert app.state.auth._second_factor(user, totp.at(clock[0]))
        elif offset == 1:
            assert not app.state.auth._second_factor(user, totp.at(clock[0]))


def test_pending_enrollment_is_used_and_leading_zero_code_survives_api(client, app, clock):
    # RFC SHA-1 at this second has six-digit code 005924.
    clock[0] = 1234567890
    headers = login(client)
    encrypted = app.state.auth.cipher.encrypt(REFERENCE_SECRET.lower().encode()).decode()
    with app.state.db.connect() as c:
        c.execute('UPDATE users SET totp=NULL,totp_pending=?,totp_last=-1', (encrypted,))
    for code in (5924, '5924', '００５９２４'):
        response = client.post('/api/v1/auth/totp/confirm', json={'otp': code}, headers=headers)
        assert response.status_code == 422
    response = client.post('/api/v1/auth/totp/confirm', json={'otp': '005924'}, headers=headers)
    assert response.status_code == 200
    user = pending(app)
    same = user['totp'] == encrypted and user['totp_pending'] is None
    assert same


def test_enrollment_to_login_reauthentication_and_recovery(client, app, clock):
    headers = login(client)
    result = client.post('/api/v1/auth/totp/enroll', json={}, headers=headers)
    totp = pyotp.parse_uri(result.json()['uri'])
    response = client.post('/api/v1/auth/totp/confirm', json={'otp': totp.at(clock[0])}, headers=headers)
    assert response.status_code == 200
    recovery = response.json()['recovery_codes'][0]
    client.post('/api/v1/auth/logout', json={}, headers=headers)
    def sign_in(otp):
        return client.post('/api/v1/auth/login', json={'username': 'owner', 'password': PASSWORD, 'otp': otp},
                           headers={'Origin': 'http://testserver'})
    assert sign_in(None).status_code == 401
    assert sign_in(totp.at(clock[0])).status_code == 401
    clock[0] += 30
    assert sign_in(totp.at(clock[0])).status_code == 200
    assert sign_in(totp.at(clock[0])).status_code == 401
    headers = {'Origin': 'http://testserver', 'X-CSRF-Token': client.cookies['qsuite-dev-csrf']}
    clock[0] += 30
    body = {'password': PASSWORD, 'otp': totp.at(clock[0])}
    assert client.post('/api/v1/auth/reauthenticate', json=body, headers=headers).status_code == 200
    assert client.post('/api/v1/auth/reauthenticate', json=body, headers=headers).status_code == 401
    assert sign_in(recovery).status_code == 200
    assert sign_in(recovery).status_code == 401


def test_enrollment_confirmation_attempts_are_bounded(client, clock):
    headers = login(client)
    result = client.post('/api/v1/auth/totp/enroll', json={}, headers=headers)
    totp = pyotp.parse_uri(result.json()['uri'])
    valid = {totp.at(clock[0] + offset * 30) for offset in (-1, 0, 1)}
    wrong = next(f'{i:06d}' for i in range(4) if f'{i:06d}' not in valid)
    for _ in range(10):
        assert client.post('/api/v1/auth/totp/confirm', json={'otp': wrong}, headers=headers).status_code == 403
    assert client.post('/api/v1/auth/totp/confirm', json={'otp': totp.at(clock[0])}, headers=headers).status_code == 429
    clock[0] += 301
    reauth = client.post('/api/v1/auth/reauthenticate', json={'password': PASSWORD}, headers=headers)
    assert reauth.status_code == 200
    assert client.post('/api/v1/auth/totp/confirm', json={'otp': totp.at(clock[0])}, headers=headers).status_code == 200


def test_debug_metadata_matches_without_logging_secrets(client, app, clock, caplog):
    caplog.set_level(logging.DEBUG, logger='qsuite.totp')
    headers = login(client)
    token = client.cookies['qsuite-dev']
    result = client.post('/api/v1/auth/totp/enroll', json={}, headers=headers)
    uri = result.json()['uri']
    totp = pyotp.parse_uri(uri)
    otp = totp.at(clock[0])
    response = client.post('/api/v1/auth/totp/confirm', json={'otp': otp}, headers=headers)
    assert response.status_code == 200
    app.state.auth._second_factor(pending(app), otp)
    records = [r.message for r in caplog.records if r.name == 'qsuite.totp']
    assert len(records) == 3
    for message in records:
        assert f'unix_timestamp={clock[0]}' in message
        assert f'counter={clock[0] // 30}' in message
        assert 'algorithm=SHA1 digits=6 period=30' in message
        assert 'fingerprints_match=True' in message
        assert 'enrollment_fp=' + fingerprint(totp.secret) in message
        assert 'verification_fp=' + fingerprint(totp.secret) in message
    forbidden = [uri, totp.secret, otp, PASSWORD, token, headers['X-CSRF-Token'], *response.json()['recovery_codes']]
    leaks = any(value in caplog.text for value in forbidden)
    assert not leaks, 'diagnostics exposed authentication material'


def test_debug_can_identify_a_secret_mismatch(caplog):
    caplog.set_level(logging.DEBUG, logger='qsuite.totp')
    other = base64.b32encode(REFERENCE + b'1').decode()
    debug('fixture', authenticator(other), NOW, REFERENCE_SECRET, 'rejected')
    assert 'fingerprints_match=False' in caplog.text


def test_seconds_not_milliseconds():
    totp = authenticator(REFERENCE_SECRET)
    code = totp.at(59)
    assert matching_counter(totp, code, 59) == 1
    assert matching_counter(totp, code, 59 * 1000) is None


def test_enabling_mfa_during_password_verification_cannot_open_unprotected_session(app, clock, monkeypatch):
    auth = app.state.auth
    original = auth.verify
    def concurrently_enable(*args):
        user = original(*args)
        encrypted = auth.cipher.encrypt(REFERENCE_SECRET.encode()).decode()
        with app.state.db.connect() as c:
            c.execute('UPDATE users SET totp=? WHERE id=?', (encrypted, user['id']))
        return user
    monkeypatch.setattr(auth, 'verify', concurrently_enable)
    with pytest.raises(AuthError, match='credentials changed; sign in again'):
        auth.login('owner', PASSWORD, None, 'concurrent-fixture')
    with app.state.db.connect() as c:
        assert c.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 0


def test_old_secret_snapshot_cannot_consume_new_active_factor(app, clock):
    auth = app.state.auth
    encrypted = auth.cipher.encrypt(REFERENCE_SECRET.encode()).decode()
    with app.state.db.connect() as c:
        c.execute('UPDATE users SET totp=?,totp_last=-1', (encrypted,))
    old = pending(app)
    replacement = auth.cipher.encrypt(base64.b32encode(REFERENCE + b'1')).decode()
    with app.state.db.connect() as c:
        c.execute('UPDATE users SET totp=?', (replacement,))
    assert not auth._second_factor(old, authenticator(REFERENCE_SECRET).at(clock[0]))
    assert pending(app)['totp_last'] == -1


def test_temporary_password_mfa_order_and_owner_reset(app):
    from fastapi import HTTPException
    from starlette.requests import Request
    from qsuite.accounts import PasswordReset
    from qsuite.auth import AuthError

    auth, db = app.state.auth, app.state.db
    request = Request({"type": "http", "client": ("LOCAL", 1), "headers": []})
    def endpoint(path):
        return next(r.endpoint for r in app.routes if getattr(r, "path", None) == path)
    auth.create_user("temporary", PASSWORD, "helper", must_change=True, mfa_required=True)
    token, _ = auth.login("temporary", PASSWORD, None, "LOCAL")
    actor = auth.session(token)
    for action in (lambda: auth.enroll(actor), lambda: auth.confirm_enrollment(actor, "000000")):
        with pytest.raises(AuthError, match="change password"):
            action()
    auth.password_change(actor, PASSWORD, PASSWORD + "new", None, "LOCAL")
    token, _ = auth.login("temporary", PASSWORD + "new", None, "LOCAL")
    actor = auth.session(token)
    assert actor["mfa_required"] and not actor["must_change"]
    uri = auth.enroll(actor)
    owner_token, _ = auth.login("owner", PASSWORD, None, "OWNER")
    owner = auth.session(owner_token)
    reset = endpoint("/api/v1/users/{identifier}/password")
    reset(actor["user_id"], PasswordReset(password=PASSWORD), request, owner)
    user = db.rows("SELECT * FROM users WHERE id=?", (actor["user_id"],))[0]
    assert user["totp_pending"] is None
    # A reset must preserve confirmed MFA, while the separate owner action clears it.
    encrypted = auth.cipher.encrypt(pyotp.parse_uri(uri).secret.encode()).decode()
    with db.connect() as c:
        c.execute("UPDATE users SET totp=?,must_change=0 WHERE id=?", (encrypted, actor["user_id"]))
        c.execute("INSERT INTO recovery(user_id,code_hash) VALUES(?, 'test-code')", (actor["user_id"],))
    reset(actor["user_id"], PasswordReset(password=PASSWORD), request, owner)
    assert db.rows("SELECT totp FROM users WHERE id=?", (actor["user_id"],))[0]["totp"] == encrypted
    mfa_reset = endpoint("/api/v1/users/{identifier}/mfa/reset")
    for denied in (owner | {"role": "admin"}, owner | {"fresh_until": 0}):
        with pytest.raises((AuthError, HTTPException)):
            mfa_reset(actor["user_id"], request, denied)
    with pytest.raises(HTTPException):
        mfa_reset(owner["user_id"], request, owner)
    live_token, _ = auth.login("temporary", PASSWORD, pyotp.parse_uri(uri).now(), "TEMPORARY")
    assert auth.session(live_token)["mfa"]
    before = db.rows("SELECT password FROM users WHERE id=?", (actor["user_id"],))[0]
    mfa_reset(actor["user_id"], request, owner)
    user = db.rows("SELECT * FROM users WHERE id=?", (actor["user_id"],))[0]
    assert user["password"] == before["password"] and user["must_change"]
    assert user["totp"] is None and user["totp_pending"] is None and user["totp_last"] == -1
    assert not db.rows("SELECT * FROM recovery WHERE user_id=?", (actor["user_id"],))
    assert not db.rows("SELECT * FROM sessions WHERE user_id=?", (actor["user_id"],))
    assert db.rows("SELECT object FROM audit WHERE action='mfa.reset'")[0]["object"] == "temporary"
    from pathlib import Path
    ui = (Path(__file__).parents[1] / "backend/qsuite/web/center.js").read_text()
    assert "Reset 2FA" not in ui.split("pages.packages=", 1)[1].split("pages.users=", 1)[0]
    assert "if(!actor.must_change&&!actor.mfa)totpEnrollment(n);" in ui


@pytest.mark.parametrize("replacement", ["change", "reset"])
def test_password_replacement_rotates_pending_and_preserves_confirmed_totp(app, clock, replacement):
    from starlette.requests import Request
    from qsuite.accounts import PasswordReset

    auth, db = app.state.auth, app.state.db
    auth.create_user("enrolling", PASSWORD, "helper")
    token, _ = auth.login("enrolling", PASSWORD, None, "LOCAL")
    actor = auth.session(token)
    owner_token, _ = auth.login("owner", PASSWORD, None, "OWNER")
    owner = auth.session(owner_token)
    reset = next(r.endpoint for r in app.routes if getattr(r, "path", None) == "/api/v1/users/{identifier}/password")
    request = Request({"type": "http", "client": ("LOCAL", 1), "headers": []})

    def replace(current, new, otp=None):
        if replacement == "change":
            auth.password_change(actor, current, new, otp, "LOCAL")
        else:
            reset(actor["user_id"], PasswordReset(password=new, must_change=False), request, owner)

    first = pyotp.parse_uri(auth.enroll(actor))
    replace(PASSWORD, PASSWORD + "new")
    token, _ = auth.login("enrolling", PASSWORD + "new", None, "LOCAL")
    actor = auth.session(token)
    second = pyotp.parse_uri(auth.enroll(actor))
    assert second.secret != first.secret
    auth.confirm_enrollment(actor, second.at(clock[0]))
    confirmed = db.rows("SELECT totp FROM users WHERE id=?", (actor["user_id"],))[0]["totp"]
    clock[0] += 30
    replace(PASSWORD + "new", PASSWORD + "newer", second.at(clock[0]))
    user = db.rows("SELECT totp,totp_pending FROM users WHERE id=?", (actor["user_id"],))[0]
    assert user["totp"] == confirmed and user["totp_pending"] is None
    clock[0] += 30
    token, _ = auth.login("enrolling", PASSWORD + "newer", second.at(clock[0]), "LOCAL")
    assert auth.session(token)["mfa"]


@pytest.mark.parametrize("revocation", ["password", "revoke_all", "disable", "disabled_row", "wrong_user"])
@pytest.mark.parametrize("method", ["enroll", "confirm_enrollment"])
def test_revoked_session_snapshot_cannot_enroll(app, clock, revocation, method):
    from starlette.requests import Request
    from qsuite.accounts import AccountChange

    auth, db = app.state.auth, app.state.db
    auth.create_user("enrolling", PASSWORD, "helper")
    token, _ = auth.login("enrolling", PASSWORD, None, "LOCAL")
    stale = auth.session(token)
    totp = pyotp.parse_uri(auth.enroll(stale))
    owner_token, _ = auth.login("owner", PASSWORD, None, "OWNER")
    owner = auth.session(owner_token)
    request = Request({"type": "http", "client": ("LOCAL", 1), "headers": []})
    def endpoint(path):
        return next(r.endpoint for r in app.routes if getattr(r, "path", None) == path)
    if revocation == "password":
        auth.password_change(stale, PASSWORD, PASSWORD + "new", None, "LOCAL")
    elif revocation == "revoke_all":
        endpoint("/api/v1/users/{identifier}/sessions/revoke")(stale["user_id"], request, owner)
    elif revocation == "disable":
        endpoint("/api/v1/users/{identifier}")(stale["user_id"], AccountChange(enabled=False), request, owner)
    elif revocation == "disabled_row":
        with db.connect() as c:
            c.execute("UPDATE users SET enabled=0 WHERE id=?", (stale["user_id"],))
    else:
        stale = stale | {"token_hash": owner["token_hash"]}
    before = db.rows("SELECT totp,totp_pending,totp_last FROM users WHERE id=?", (stale["user_id"],))
    with pytest.raises(AuthError, match="^session expired$"):
        if method == "enroll":
            auth.enroll(stale)
        else:
            auth.confirm_enrollment(stale, totp.at(clock[0]))
    assert db.rows("SELECT totp,totp_pending,totp_last FROM users WHERE id=?", (stale["user_id"],)) == before
    assert not db.rows("SELECT * FROM recovery WHERE user_id=?", (stale["user_id"],))


def test_upgrade_discards_legacy_pending_only_once(app, clock):
    from qsuite.db import Database

    auth, db = app.state.auth, app.state.db
    token, _ = auth.login("owner", PASSWORD, None, "LOCAL")
    actor = auth.session(token)
    auth.enroll(actor)
    auth.create_user("confirmed", PASSWORD, "helper")
    token, _ = auth.login("confirmed", PASSWORD, None, "LOCAL")
    confirmed_actor = auth.session(token)
    totp = pyotp.parse_uri(auth.enroll(confirmed_actor))
    auth.confirm_enrollment(confirmed_actor, totp.at(clock[0]))
    confirmed = db.rows("SELECT * FROM users WHERE username='confirmed'")
    recovery = db.rows("SELECT * FROM recovery ORDER BY code_hash")
    with db.connect() as c:
        # A 1.1.0 database has schema version 3 and no repair marker.
        c.execute("DROP TABLE IF EXISTS data_repairs")
        assert c.execute("PRAGMA user_version").fetchone()[0] == 3
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: Database(db.path).initialize(), range(2)))
    assert pending(app)["totp_pending"] is None
    assert db.rows("SELECT * FROM users WHERE username='confirmed'") == confirmed
    assert db.rows("SELECT * FROM recovery ORDER BY code_hash") == recovery
    uri = auth.enroll(actor)
    blob = pending(app)["totp_pending"]
    for _ in range(2):
        Database(db.path).initialize()
        assert pending(app)["totp_pending"] == blob
        assert auth.enroll(actor) == uri
    with db.connect() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 3
        assert [r[0] for r in c.execute("SELECT version FROM migrations ORDER BY version")] == [1, 2, 3]


def test_revoke_all_discards_pending_enrollment(app, clock):
    from starlette.requests import Request

    auth, db = app.state.auth, app.state.db
    auth.create_user("enrolling", PASSWORD, "helper")
    token, _ = auth.login("enrolling", PASSWORD, None, "LOCAL")
    actor = auth.session(token)
    first = pyotp.parse_uri(auth.enroll(actor))
    owner_token, _ = auth.login("owner", PASSWORD, None, "OWNER")
    owner = auth.session(owner_token)
    revoke = next(r.endpoint for r in app.routes if getattr(r, "path", None) == "/api/v1/users/{identifier}/sessions/revoke")
    request = Request({"type": "http", "client": ("LOCAL", 1), "headers": []})
    revoke(actor["user_id"], request, owner)
    assert not db.rows("SELECT * FROM sessions WHERE user_id=?", (actor["user_id"],))
    token, _ = auth.login("enrolling", PASSWORD, None, "LOCAL")
    second = pyotp.parse_uri(auth.enroll(auth.session(token)))
    assert second.secret != first.secret
