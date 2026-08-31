"""Tests for the stateless OAuth 2.1 primitives.

These cover the security-critical core: HMAC-signed artifacts keyed off the
consent secret, PKCE verification, redirect-URI rules, and the constant-time
consent check.
"""

import base64
import hashlib
import time

import pytest

from huckleberry_mcp.oauth import (
    ArtifactError,
    check_consent_password,
    derive_key,
    is_valid_redirect_uri,
    sign_artifact,
    verify_artifact,
    verify_pkce,
)


SEED = "test-seed-with-plenty-of-entropy-0123456789abcdef"


# --- key derivation ----------------------------------------------------------


def test_derive_key_is_deterministic():
    assert derive_key(SEED, "access") == derive_key(SEED, "access")


def test_derive_key_separates_purposes():
    """An access-token key must not equal a refresh-token key."""
    assert derive_key(SEED, "access") != derive_key(SEED, "refresh")


def test_derive_key_changes_with_seed():
    assert derive_key(SEED, "access") != derive_key(SEED + "x", "access")


# --- artifact signing / verification -----------------------------------------


def test_signed_artifact_roundtrips():
    key = derive_key(SEED, "access")
    token = sign_artifact({"sub": "brennen"}, key, ttl_seconds=60)

    payload = verify_artifact(token, key)

    assert payload["sub"] == "brennen"


def test_verify_rejects_tampered_payload():
    key = derive_key(SEED, "access")
    token = sign_artifact({"scope": "read"}, key, ttl_seconds=60)

    body, sig = token.split(".")
    decoded = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode()
    forged = decoded.replace('"read"', '"write"')
    tampered = (
        base64.urlsafe_b64encode(forged.encode()).decode().rstrip("=") + "." + sig
    )

    with pytest.raises(ArtifactError):
        verify_artifact(tampered, key)


def test_verify_rejects_bad_signature():
    key = derive_key(SEED, "access")
    token = sign_artifact({"sub": "x"}, key, ttl_seconds=60)
    body, _ = token.split(".")

    with pytest.raises(ArtifactError):
        verify_artifact(body + ".not-a-real-signature", key)


def test_verify_rejects_expired_artifact():
    key = derive_key(SEED, "access")
    token = sign_artifact({"sub": "x"}, key, ttl_seconds=-1)

    with pytest.raises(ArtifactError):
        verify_artifact(token, key)


def test_verify_rejects_artifact_from_a_different_seed():
    """Rotating the consent secret must invalidate every existing token."""
    token = sign_artifact({"sub": "x"}, derive_key(SEED, "access"), ttl_seconds=60)

    with pytest.raises(ArtifactError):
        verify_artifact(token, derive_key("a-completely-different-seed", "access"))


def test_verify_rejects_artifact_from_a_different_purpose():
    """A refresh token must not be usable as an access token."""
    refresh = sign_artifact({"sub": "x"}, derive_key(SEED, "refresh"), ttl_seconds=60)

    with pytest.raises(ArtifactError):
        verify_artifact(refresh, derive_key(SEED, "access"))


def test_verify_rejects_malformed_token():
    with pytest.raises(ArtifactError):
        verify_artifact("no-dot-separator", derive_key(SEED, "access"))


# --- PKCE --------------------------------------------------------------------


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def test_pkce_accepts_matching_s256_verifier():
    verifier = "a" * 64
    assert verify_pkce(_s256(verifier), verifier, "S256") is True


def test_pkce_rejects_wrong_verifier():
    assert verify_pkce(_s256("a" * 64), "b" * 64, "S256") is False


def test_pkce_rejects_plain_method():
    """S256 is mandatory; `plain` must never be accepted."""
    verifier = "a" * 64
    assert verify_pkce(verifier, verifier, "plain") is False


def test_pkce_rejects_missing_verifier():
    assert verify_pkce(_s256("a" * 64), "", "S256") is False


# --- redirect URI validation -------------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "https://claude.ai/api/mcp/auth_callback",
        "https://example.com/cb",
        "http://127.0.0.1:8976/callback",
        "http://localhost:3000/callback",
        "http://[::1]:9000/callback",
    ],
)
def test_valid_redirect_uris(uri):
    assert is_valid_redirect_uri(uri) is True


@pytest.mark.parametrize(
    "uri",
    [
        "http://evil.com/callback",  # plaintext, non-loopback
        "javascript:alert(1)",
        "data:text/html,x",
        "",
        "not-a-url",
        "ftp://example.com/cb",
    ],
)
def test_invalid_redirect_uris(uri):
    assert is_valid_redirect_uri(uri) is False


# --- consent password --------------------------------------------------------


def test_consent_password_accepts_exact_match():
    assert check_consent_password("hunter2-with-entropy", "hunter2-with-entropy") is True


def test_consent_password_rejects_mismatch():
    assert check_consent_password("wrong", "hunter2-with-entropy") is False


def test_consent_password_rejects_empty_expected():
    """An unset secret must never authorise anyone."""
    assert check_consent_password("", "") is False
