"""Stateless OAuth 2.1 primitives.

Every artifact the server issues — client registrations, authorization codes,
access and refresh tokens — is an HMAC-signed blob derived from a single
consent secret. Nothing is stored server-side, which means Cloud Run can scale
to zero or run many instances without logging anyone out, and rotating the
secret instantly revokes every outstanding token.
"""

import base64
import hashlib
import hmac
import json
import time
from urllib.parse import urlparse


class ArtifactError(Exception):
    """A signed artifact was malformed, forged, or expired."""


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_HASH = hashlib.sha256
_KEY_LENGTH = 32


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64u_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def derive_key(seed: str, purpose: str) -> bytes:
    """HKDF-SHA256 (RFC 5869) with an empty salt.

    `purpose` provides domain separation, so a refresh token can never be
    replayed as an access token.
    """
    prk = hmac.new(bytes(_HASH().digest_size), seed.encode(), _HASH).digest()

    okm = b""
    block = b""
    counter = 1
    while len(okm) < _KEY_LENGTH:
        block = hmac.new(prk, block + purpose.encode() + bytes([counter]), _HASH).digest()
        okm += block
        counter += 1
    return okm[:_KEY_LENGTH]


def sign_artifact(payload: dict, key: bytes, ttl_seconds: int) -> str:
    """Serialise `payload` with an expiry and append an HMAC tag."""
    body = dict(payload)
    body["exp"] = int(time.time()) + ttl_seconds
    encoded = _b64u_encode(
        json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    )
    tag = _b64u_encode(hmac.new(key, encoded.encode(), _HASH).digest())
    return f"{encoded}.{tag}"


def verify_artifact(token: str, key: bytes) -> dict:
    """Return the payload, or raise ArtifactError.

    The signature is checked before the payload is parsed, so malformed input
    never reaches the JSON decoder with an attacker-chosen shape.
    """
    if not token or "." not in token:
        raise ArtifactError("malformed artifact")

    encoded, _, tag = token.partition(".")
    expected = _b64u_encode(hmac.new(key, encoded.encode(), _HASH).digest())
    if not hmac.compare_digest(tag, expected):
        raise ArtifactError("bad signature")

    try:
        body = json.loads(_b64u_decode(encoded))
    except Exception as exc:  # noqa: BLE001 - any decode failure is a rejection
        raise ArtifactError("undecodable payload") from exc

    if not isinstance(body, dict) or "exp" not in body:
        raise ArtifactError("missing expiry")
    if int(body["exp"]) < time.time():
        raise ArtifactError("expired")

    return body


def verify_pkce(challenge: str, verifier: str, method: str = "S256") -> bool:
    """S256 only. `plain` is never accepted, whatever the client asks for."""
    if method != "S256" or not challenge or not verifier:
        return False
    digest = _HASH(verifier.encode()).digest()
    return hmac.compare_digest(_b64u_encode(digest), challenge)


def is_valid_redirect_uri(uri: str) -> bool:
    """Allow https anywhere, and plaintext http only on loopback for local dev."""
    if not uri:
        return False
    try:
        parsed = urlparse(uri)
    except ValueError:
        return False

    if parsed.scheme == "https":
        return bool(parsed.netloc)
    if parsed.scheme == "http":
        return parsed.hostname in _LOOPBACK_HOSTS
    return False


def check_consent_password(supplied: str, expected: str) -> bool:
    """Constant-time comparison. An unset secret authorises nobody."""
    if not expected:
        return False
    return hmac.compare_digest(supplied.encode(), expected.encode())
