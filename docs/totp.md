# TOTP enrollment and troubleshooting

QSuite uses TOTP with **HMAC-SHA-1, six ASCII digits, a 30-second period and a
±1-step window**, using Unix seconds. The same explicit authenticator constructor
is used for provisioning, confirmation, login and reauthentication. Equivalent
Base32 case, whitespace and padding normalize to the same decoded key. An otpauth
URI is never accepted as a verifier secret. OTP inputs remain strings, including
leading zeroes.

## Enrollment state

Fresh authentication and the normal session/CSRF/origin checks are required.
Enrollment locks the user row transactionally, checks the database for existing
2FA, and creates an encrypted pending secret only if one does not already exist.
Retries, multiple tabs, page refreshes and process restarts reuse that pending
secret. Confirmation reads the pending secret, verifies the code, promotes the
same encrypted value to the active secret, clears pending state, records the
**matched** counter and creates ten hashed, one-use recovery codes in one
transaction. It revokes the account's other sessions. Confirmation attempts are
limited to ten per five minutes per authenticated account; fresh authentication
is still required after the waiting period.

Login and reauthentication check the active secret. A database compare-and-set
consumes the matched counter only once and binds it to that active secret. Older
counters are rejected even if still in the clock window. Login also rechecks that
2FA/password state did not change concurrently before creating a session.

After confirmation, wait for the next authenticator code before signing in or
reauthenticating; reusing the confirmation code is intentionally rejected. Save
recovery codes privately outside the server.

## Reproduced defects fixed

The previous enrollment endpoint generated and overwrote the pending secret on
**every** request. Reopening setup could leave an imported authenticator entry
pointing at a discarded key; the UI could also display multiple setup cards.
Confirmation additionally used `valid_window=0`, while login already allowed ±1
step. A code submitted across a step boundary therefore failed during setup even
with correct system time. Regression tests reproduce both defects against the
previous implementation.

The previous flow did read the pending database column, used PyOTP's SHA-1/6/30
defaults, passed a Base32 key rather than a URI, preserved strings, and used
seconds. Those were inspected rather than assumed to be the cause. Historical
client/server secret mismatch cannot be established without an issuance record;
never collect a user's setup URI or secret to investigate it.

If an authenticator entry was imported before this fix and still fails, reopen
setup and replace that QSuite entry using the URI currently shown. On the first 1.2.0 startup, legacy pending enrollments are discarded; users who
were enrolling during the upgrade must scan a new code. Confirmed MFA and recovery
codes are preserved, and new pending enrollments survive restarts.

## Safe DEBUG diagnostics

Diagnostics are off by default. For a short, authorized investigation, add
`Environment=QSUITE_TOTP_DEBUG=1` in a `qsuite-agent.service` systemd drop-in,
reload systemd and restart **only** that service. Read the `qsuite.totp` DEBUG
lines in its journal. Remove that diagnostic setting and restart the service
when finished. This enables only the narrow TOTP logger, not framework/request
DEBUG logging.

Each line contains phase, Unix timestamp (seconds), current counter, algorithm,
digits, period, result and two 12-character SHA-256 fingerprints of decoded key
bytes. On issuance, the persisted enrollment key is compared to the key parsed
from the actual generated URI. On confirmation/authentication, the stored
pending/active enrollment key is compared to the verifier key. The
`fingerprints_match` field reports that comparison; matching issuance and
confirmation fingerprints also establish continuity across requests. These hashes
are correlation metadata, not authentication inputs. Restrict journal access.

Diagnostics never contain keys, otpauth URIs, recovery codes, passwords, session
or CSRF tokens, or OTP values. Do not enable request-body/exception-local capture
or attach secret-bearing screenshots, database dumps or browser exports.

## Automated checks

`tests/test_totp.py` covers all 18 public [RFC 6238 Appendix B vectors](https://www.rfc-editor.org/rfc/rfc6238#appendix-B)
(SHA-1/256/512, eight digits), the production six-digit SHA-1 outputs, normalization,
leading zeroes, time windows, pending-to-active identity, retries/restarts,
concurrent setup, stale actors, counter replay, login/reauthentication/recovery,
confirmation rate limits and redacted diagnostic output. The production policy
is fixed; the RFC tests do not expose alternative algorithms through the API.

[PyOTP documentation](https://pyauth.github.io/pyotp/) · [Security](security.md)

Accounts with a temporary password must change it before enrolling 2FA, including
when 2FA is required. Password resets discard pending enrollment and preserve
confirmed 2FA. A recently authenticated Owner can reset another account's 2FA
from Accounts & access. This clears recovery codes and revokes sessions without
changing the password; Owners cannot reset their own 2FA this way.
