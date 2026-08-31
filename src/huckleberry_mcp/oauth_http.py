"""OAuth 2.1 HTTP surface: discovery, dynamic client registration, consent, tokens.

Implements the minimal spec surface a claude.ai custom connector needs:

  * RFC 8414 authorization-server metadata
  * RFC 9728 protected-resource metadata (public, and pointed at from the 401)
  * RFC 7591 dynamic client registration
  * authorization-code grant with mandatory S256 PKCE
  * refresh-token grant, rotated on every use

Access is gated by a single shared consent secret, which doubles as the HKDF
seed for every signing key. Rotating it revokes everything at once.

Known limitation: authorization codes are single-use only by virtue of their
120-second lifetime and PKCE binding — there is no cross-instance replay store,
so a code intercepted *and* accompanied by its verifier could in principle be
replayed inside that window. PKCE makes that require compromising the client.
"""

import html
import json
import secrets
from urllib.parse import urlencode

from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

from huckleberry_mcp.oauth import (
    ArtifactError,
    check_consent_password,
    derive_key,
    is_valid_redirect_uri,
    sign_artifact,
    verify_artifact,
    verify_pkce,
)

CLIENT_TTL = 365 * 24 * 3600
AUTH_REQUEST_TTL = 30 * 60
CODE_TTL = 120
ACCESS_TTL = 3600
REFRESH_TTL = 90 * 24 * 3600

_PROTECTED_RESOURCE_PATH = "/.well-known/oauth-protected-resource"

OPEN_PATHS = {
    "/health",
    _PROTECTED_RESOURCE_PATH,
    _PROTECTED_RESOURCE_PATH + "/mcp",
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-authorization-server/mcp",
    "/register",
    "/authorize",
    "/consent",
    "/token",
}

_CONSENT_PAGE = """<!doctype html>
<title>Authorize Huckleberry MCP</title>
<style>
 body {{ font-family: system-ui, sans-serif; max-width: 26rem; margin: 4rem auto; padding: 0 1rem; }}
 input {{ width: 100%; padding: .6rem; font-size: 1rem; box-sizing: border-box; }}
 button {{ margin-top: 1rem; padding: .6rem 1.2rem; font-size: 1rem; }}
 .err {{ color: #b00; }}
</style>
<h1>Authorize access</h1>
<p>Grant <strong>{client_name}</strong> access to your Huckleberry data?</p>
{error}
<form method="post" action="/consent">
 <input type="hidden" name="auth_request" value="{auth_request}">
 <label>Consent secret<br><input type="password" name="password" autofocus></label>
 <button type="submit">Authorize</button>
</form>
"""


def _bad_request(description: str, error: str = "invalid_request", status: int = 400):
    return JSONResponse({"error": error, "error_description": description}, status_code=status)


def _keys(secret: str) -> dict:
    return {
        purpose: derive_key(secret, purpose)
        for purpose in ("client", "authreq", "code", "access", "refresh")
    }


def build_oauth_routes(base_url: str, consent_secret: str) -> list:
    base = base_url.rstrip("/")
    keys = _keys(consent_secret)

    async def protected_resource_metadata(request):
        return JSONResponse(
            {
                "resource": base,
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
            }
        )

    async def authorization_server_metadata(request):
        return JSONResponse(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token",
                "registration_endpoint": f"{base}/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none"],
                "code_challenge_methods_supported": ["S256"],
            }
        )

    async def register(request):
        try:
            body = await request.json()
        except (json.JSONDecodeError, ValueError):
            return _bad_request("body must be JSON")

        redirect_uris = body.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return _bad_request("redirect_uris is required")
        for uri in redirect_uris:
            if not isinstance(uri, str) or not is_valid_redirect_uri(uri):
                return _bad_request(f"unsupported redirect_uri: {uri!r}")

        client_name = str(body.get("client_name") or "Unnamed client")[:100]
        client_id = sign_artifact(
            # `nonce` keeps two clients registering identical metadata in the
            # same second from collapsing into one identity.
            {
                "redirect_uris": redirect_uris,
                "name": client_name,
                "nonce": secrets.token_urlsafe(9),
            },
            keys["client"],
            CLIENT_TTL,
        )
        return JSONResponse(
            {
                "client_id": client_id,
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
            status_code=201,
        )

    async def authorize(request):
        params = request.query_params
        client_id = params.get("client_id", "")

        try:
            client = verify_artifact(client_id, keys["client"])
        except ArtifactError:
            return _bad_request("unknown or expired client_id", "invalid_client")

        redirect_uri = params.get("redirect_uri", "")
        if redirect_uri not in client.get("redirect_uris", []):
            # Never redirect to an unregistered URI - that is the open-redirect hole.
            return _bad_request("redirect_uri does not match registration")

        if params.get("response_type") != "code":
            return _bad_request("only response_type=code is supported", "unsupported_response_type")

        code_challenge = params.get("code_challenge", "")
        if not code_challenge or params.get("code_challenge_method") != "S256":
            return _bad_request("S256 PKCE is required")

        auth_request = sign_artifact(
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "state": params.get("state", ""),
                "code_challenge": code_challenge,
            },
            keys["authreq"],
            AUTH_REQUEST_TTL,
        )
        return HTMLResponse(
            _CONSENT_PAGE.format(
                client_name=html.escape(client.get("name", "this client")),
                auth_request=html.escape(auth_request, quote=True),
                error="",
            )
        )

    async def consent(request):
        form = await request.form()

        try:
            auth_request = verify_artifact(str(form.get("auth_request", "")), keys["authreq"])
        except ArtifactError:
            return _bad_request("the authorization request expired - start again")

        if not check_consent_password(str(form.get("password", "")), consent_secret):
            return HTMLResponse(
                _CONSENT_PAGE.format(
                    client_name="this client",
                    auth_request=html.escape(str(form.get("auth_request", "")), quote=True),
                    error='<p class="err">Incorrect secret.</p>',
                ),
                status_code=401,
            )

        code = sign_artifact(
            {
                "client_id": auth_request["client_id"],
                "redirect_uri": auth_request["redirect_uri"],
                "code_challenge": auth_request["code_challenge"],
            },
            keys["code"],
            CODE_TTL,
        )
        query = {"code": code}
        if auth_request.get("state"):
            query["state"] = auth_request["state"]
        separator = "&" if "?" in auth_request["redirect_uri"] else "?"
        return RedirectResponse(
            f"{auth_request['redirect_uri']}{separator}{urlencode(query)}",
            status_code=302,
        )

    async def token(request):
        form = await request.form()
        grant_type = form.get("grant_type", "")
        client_id = str(form.get("client_id", ""))

        if grant_type == "authorization_code":
            try:
                code = verify_artifact(str(form.get("code", "")), keys["code"])
            except ArtifactError:
                return _bad_request("invalid or expired code", "invalid_grant")

            if code["client_id"] != client_id:
                return _bad_request("code was not issued to this client", "invalid_grant")
            if code["redirect_uri"] != str(form.get("redirect_uri", "")):
                return _bad_request("redirect_uri mismatch", "invalid_grant")
            if not verify_pkce(code["code_challenge"], str(form.get("code_verifier", "")), "S256"):
                return _bad_request("PKCE verification failed", "invalid_grant")

        elif grant_type == "refresh_token":
            try:
                refresh = verify_artifact(str(form.get("refresh_token", "")), keys["refresh"])
            except ArtifactError:
                return _bad_request("invalid or expired refresh token", "invalid_grant")
            if refresh["client_id"] != client_id:
                return _bad_request("refresh token was not issued to this client", "invalid_grant")

        else:
            return _bad_request(f"unsupported grant_type: {grant_type!r}", "unsupported_grant_type")

        return JSONResponse(
            {
                "access_token": sign_artifact({"client_id": client_id}, keys["access"], ACCESS_TTL),
                "token_type": "Bearer",
                "expires_in": ACCESS_TTL,
                "refresh_token": sign_artifact(
                    {"client_id": client_id}, keys["refresh"], REFRESH_TTL
                ),
            }
        )

    async def health(request):
        return JSONResponse({"status": "ok"})

    return [
        Route(_PROTECTED_RESOURCE_PATH, protected_resource_metadata, methods=["GET"]),
        Route(_PROTECTED_RESOURCE_PATH + "/mcp", protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", authorization_server_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server/mcp", authorization_server_metadata, methods=["GET"]),
        Route("/register", register, methods=["POST"]),
        Route("/authorize", authorize, methods=["GET"]),
        Route("/consent", consent, methods=["POST"]),
        Route("/token", token, methods=["POST"]),
        Route("/health", health, methods=["GET"]),
    ]


def build_auth_middleware(base_url: str, consent_secret: str) -> list:
    """Bearer auth for everything outside OPEN_PATHS.

    The 401 carries `WWW-Authenticate` pointing at the protected-resource
    metadata, which is how an MCP client discovers where to authenticate.
    """
    base = base_url.rstrip("/")
    access_key = derive_key(consent_secret, "access")
    challenge = f'Bearer resource_metadata="{base}{_PROTECTED_RESOURCE_PATH}"'

    class BearerAuthMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if request.url.path in OPEN_PATHS:
                return await call_next(request)

            header = request.headers.get("authorization", "")
            if header.startswith("Bearer "):
                try:
                    verify_artifact(header[7:], access_key)
                except ArtifactError:
                    pass
                else:
                    return await call_next(request)

            return JSONResponse(
                {"error": "unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": challenge},
            )

    return [Middleware(BearerAuthMiddleware)]
