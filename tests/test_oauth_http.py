"""Tests for the OAuth HTTP surface: discovery, DCR, consent, and token exchange.

These drive a real Starlette app through the full authorization-code dance,
so they exercise the same code path Claude follows when adding the connector.
"""

import base64
import hashlib
import re
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from huckleberry_mcp.oauth_http import build_auth_middleware, build_oauth_routes


BASE = "https://huckleberry.example.com"
SECRET = "consent-secret-with-plenty-of-entropy-0123456789"
REDIRECT = "https://claude.ai/api/mcp/auth_callback"
VERIFIER = "x" * 64


def _challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


@pytest.fixture
def client():
    async def protected(request):
        return JSONResponse({"ok": True})

    app = Starlette(
        routes=build_oauth_routes(BASE, SECRET) + [Route("/mcp", protected, methods=["POST"])],
        middleware=build_auth_middleware(BASE, SECRET),
    )
    return TestClient(app)


def _register(client, redirect_uri=REDIRECT):
    return client.post(
        "/register",
        json={"client_name": "probe", "redirect_uris": [redirect_uri]},
    )


def _authorize(client, client_id, redirect_uri=REDIRECT, challenge=None, state="st"):
    return client.get(
        "/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "code_challenge": challenge if challenge is not None else _challenge(VERIFIER),
            "code_challenge_method": "S256",
            "state": state,
        },
    )


def _consent_context(html: str) -> str:
    match = re.search(r'name="auth_request"\s+value="([^"]+)"', html)
    assert match, "consent page must carry the signed auth request"
    return match.group(1)


def _get_code(client, client_id, redirect_uri=REDIRECT, challenge=None):
    page = _authorize(client, client_id, redirect_uri, challenge)
    context = _consent_context(page.text)
    resp = client.post(
        "/consent",
        data={"auth_request": context, "password": SECRET},
        follow_redirects=False,
    )
    location = resp.headers["location"]
    return parse_qs(urlparse(location).query)["code"][0]


# --- discovery ---------------------------------------------------------------


def test_protected_resource_metadata_is_public(client):
    resp = client.get("/.well-known/oauth-protected-resource")

    assert resp.status_code == 200
    assert resp.json()["authorization_servers"] == [BASE]


def test_protected_resource_metadata_is_public_at_mcp_suffix(client):
    assert client.get("/.well-known/oauth-protected-resource/mcp").status_code == 200


def test_authorization_server_metadata_advertises_registration(client):
    body = client.get("/.well-known/oauth-authorization-server").json()

    assert body["registration_endpoint"] == f"{BASE}/register"
    assert body["code_challenge_methods_supported"] == ["S256"]


def test_unauthenticated_mcp_returns_401_with_resource_metadata_pointer(client):
    resp = client.post("/mcp", json={})

    assert resp.status_code == 401
    assert "oauth-protected-resource" in resp.headers.get("www-authenticate", "")


# --- dynamic client registration ---------------------------------------------


def test_registration_issues_a_client_id(client):
    resp = _register(client)

    assert resp.status_code == 201
    assert resp.json()["client_id"]


def test_registration_rejects_plaintext_remote_redirect(client):
    assert _register(client, "http://evil.com/cb").status_code == 400


def test_registration_requires_a_redirect_uri(client):
    assert client.post("/register", json={"client_name": "x"}).status_code == 400


# --- authorize ---------------------------------------------------------------


def test_authorize_renders_a_consent_form(client):
    client_id = _register(client).json()["client_id"]

    resp = _authorize(client, client_id)

    assert resp.status_code == 200
    assert "password" in resp.text


def test_authorize_rejects_a_forged_client_id(client):
    assert _authorize(client, "not-a-real-client").status_code == 400


def test_authorize_rejects_unregistered_redirect_uri(client):
    """The open-redirect guard: only URIs from the registration are honoured."""
    client_id = _register(client).json()["client_id"]

    resp = _authorize(client, client_id, redirect_uri="https://evil.com/steal")

    assert resp.status_code == 400


def test_authorize_requires_pkce(client):
    client_id = _register(client).json()["client_id"]

    assert _authorize(client, client_id, challenge="").status_code == 400


# --- consent -----------------------------------------------------------------


def test_wrong_password_does_not_issue_a_code(client):
    client_id = _register(client).json()["client_id"]
    context = _consent_context(_authorize(client, client_id).text)

    resp = client.post(
        "/consent",
        data={"auth_request": context, "password": "wrong"},
        follow_redirects=False,
    )

    assert resp.status_code in (401, 403)
    assert "location" not in resp.headers


def test_correct_password_redirects_with_code_and_state(client):
    client_id = _register(client).json()["client_id"]
    context = _consent_context(_authorize(client, client_id).text)

    resp = client.post(
        "/consent",
        data={"auth_request": context, "password": SECRET},
        follow_redirects=False,
    )

    assert resp.status_code in (302, 303)
    query = parse_qs(urlparse(resp.headers["location"]).query)
    assert query["code"][0]
    assert query["state"][0] == "st"


# --- token exchange ----------------------------------------------------------


def test_code_exchange_returns_tokens(client):
    client_id = _register(client).json()["client_id"]
    code = _get_code(client, client_id)

    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    )

    assert resp.status_code == 200
    assert resp.json()["access_token"]
    assert resp.json()["refresh_token"]


def test_code_exchange_rejects_wrong_verifier(client):
    client_id = _register(client).json()["client_id"]
    code = _get_code(client, client_id)

    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": "wrong" * 13,
        },
    )

    assert resp.status_code == 400


def test_code_cannot_be_redeemed_by_a_different_client(client):
    victim = _register(client).json()["client_id"]
    attacker = _register(client).json()["client_id"]
    code = _get_code(client, victim)

    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": attacker,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    )

    assert resp.status_code == 400


def test_access_token_unlocks_the_protected_endpoint(client):
    client_id = _register(client).json()["client_id"]
    code = _get_code(client, client_id)
    tokens = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    ).json()

    resp = client.post(
        "/mcp",
        json={},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )

    assert resp.status_code == 200


def test_refresh_token_is_not_accepted_as_an_access_token(client):
    client_id = _register(client).json()["client_id"]
    code = _get_code(client, client_id)
    tokens = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    ).json()

    resp = client.post(
        "/mcp",
        json={},
        headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
    )

    assert resp.status_code == 401


def test_refresh_grant_issues_a_new_access_token(client):
    client_id = _register(client).json()["client_id"]
    code = _get_code(client, client_id)
    tokens = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
        },
    ).json()

    resp = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
        },
    )

    assert resp.status_code == 200
    assert resp.json()["access_token"]


def test_unsupported_grant_type_is_rejected(client):
    """`client_credentials` was a bypass in the old implementation."""
    client_id = _register(client).json()["client_id"]

    resp = client.post(
        "/token",
        data={"grant_type": "client_credentials", "client_id": client_id},
    )

    assert resp.status_code == 400
