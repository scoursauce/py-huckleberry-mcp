"""Integration tests for the assembled HTTP app.

test_oauth_http.py exercises the OAuth routes against a stand-in endpoint;
these check the wiring against the real FastMCP app, so a mounting mistake
(discovery accidentally behind auth, or /mcp accidentally public) is caught.
"""

import base64
import hashlib
import re
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from huckleberry_mcp.server import build_http_app


BASE = "https://huckleberry.example.com"
SECRET = "consent-secret-with-plenty-of-entropy-0123456789"


@pytest.fixture
def client():
    # Context-managed so the FastMCP lifespan starts its session manager,
    # exactly as uvicorn does in production.
    with TestClient(build_http_app(BASE, SECRET)) as test_client:
        yield test_client


def test_protected_resource_metadata_is_reachable_without_auth(client):
    resp = client.get("/.well-known/oauth-protected-resource")

    assert resp.status_code == 200
    assert resp.json()["authorization_servers"] == [BASE]


def test_authorization_server_metadata_is_reachable_without_auth(client):
    resp = client.get("/.well-known/oauth-authorization-server")

    assert resp.status_code == 200
    assert resp.json()["registration_endpoint"] == f"{BASE}/register"


def test_health_is_reachable_without_auth(client):
    assert client.get("/health").status_code == 200


def test_mcp_endpoint_requires_auth(client):
    resp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})

    assert resp.status_code == 401
    assert "oauth-protected-resource" in resp.headers.get("www-authenticate", "")


def test_registration_is_reachable_without_auth(client):
    resp = client.post(
        "/register",
        json={"client_name": "probe", "redirect_uris": ["https://claude.ai/cb"]},
    )

    assert resp.status_code == 201


def test_build_http_app_rejects_a_weak_consent_secret():
    with pytest.raises(ValueError):
        build_http_app(BASE, "too-short")


def test_full_oauth_dance_reaches_a_real_mcp_initialize(client):
    """End-to-end: register, consent, exchange, then speak MCP for real.

    This is the path Claude follows when adding the connector.
    """
    verifier = "z" * 64
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    redirect = "https://claude.ai/api/mcp/auth_callback"

    client_id = client.post(
        "/register", json={"client_name": "probe", "redirect_uris": [redirect]}
    ).json()["client_id"]

    page = client.get(
        "/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": redirect,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "xyz",
        },
    )
    auth_request = re.search(r'name="auth_request"\s+value="([^"]+)"', page.text).group(1)

    granted = client.post(
        "/consent",
        data={"auth_request": auth_request, "password": SECRET},
        follow_redirects=False,
    )
    code = parse_qs(urlparse(granted.headers["location"]).query)["code"][0]

    access_token = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": redirect,
            "code_verifier": verifier,
        },
    ).json()["access_token"]

    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "probe", "version": "1"},
            },
        },
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json, text/event-stream",
        },
    )

    assert resp.status_code == 200
    assert "huckleberry-mcp" in resp.text
