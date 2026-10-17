"""Explicit authenticator parameters, counter matching and secret-safe diagnostics."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import os
import re

import pyotp

PERIOD = 30
DIGITS = 6
WINDOW = 1
LOGGER = logging.getLogger("qsuite.totp")


def normalize_secret(value: str) -> str:
    """Canonical Base32, accepting display whitespace/case/padding, never a URI."""
    encoded = "".join(value.split()).upper().rstrip("=")
    if not re.fullmatch(r"[A-Z2-7]+", encoded):
        raise ValueError("invalid authenticator secret")
    try:
        raw = base64.b32decode(encoded + "=" * (-len(encoded) % 8))
    except binascii.Error:
        raise ValueError("invalid authenticator secret") from None
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def authenticator(secret: str) -> pyotp.TOTP:
    return pyotp.TOTP(normalize_secret(secret), digits=DIGITS, interval=PERIOD, digest=hashlib.sha1)


def fingerprint(secret: str) -> str:
    encoded = normalize_secret(secret)
    raw = base64.b32decode(encoded + "=" * (-len(encoded) % 8))
    return hashlib.sha256(raw).hexdigest()[:12]


def matching_counter(totp: pyotp.TOTP, code: str, timestamp: int, *, window: int = WINDOW) -> int | None:
    """Unix *seconds* in, exact accepted counter out (also used for replay guards)."""
    if not isinstance(code, str) or not re.fullmatch(rf"[0-9]{{{totp.digits}}}", code):
        return None
    current = timestamp // totp.interval
    matches = [
        counter for counter in range(max(0, current - window), current + window + 1)
        if hmac.compare_digest(totp.at(counter * totp.interval), code)
    ]
    # If adjacent steps happen to collide, consume the latest matching step.
    return max(matches) if matches else None


def debug(phase: str, totp: pyotp.TOTP, timestamp: int, enrollment_secret: str, result: str):
    """Only fixed metadata and short hashes: no codes, URI, credentials or tokens."""
    if not LOGGER.isEnabledFor(logging.DEBUG):
        return
    enrolled, verifying = fingerprint(enrollment_secret), fingerprint(totp.secret)
    LOGGER.debug(
        "TOTP phase=%s unix_timestamp=%d counter=%d algorithm=%s digits=%d period=%d "
        "enrollment_fp=%s verification_fp=%s fingerprints_match=%s result=%s",
        phase, timestamp, timestamp // totp.interval, totp.digest().name.upper(), totp.digits,
        totp.interval, enrolled, verifying, hmac.compare_digest(enrolled, verifying), result,
    )


def configure_debug():
    """Opt in to this narrow logger without enabling framework/request DEBUG logs."""
    if os.environ.get("QSUITE_TOTP_DEBUG") == "1":
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        LOGGER.addHandler(handler)
        LOGGER.setLevel(logging.DEBUG)
        LOGGER.propagate = False
