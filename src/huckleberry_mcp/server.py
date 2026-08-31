"""Main MCP server entry point for Huckleberry baby tracking."""

import asyncio
import os
import sys

from fastmcp import FastMCP

from huckleberry_mcp.oauth_http import build_auth_middleware, build_oauth_routes
from huckleberry_mcp.tools.children import register_children_tools
from huckleberry_mcp.tools.sleep import register_sleep_tools
from huckleberry_mcp.tools.feeding import register_feeding_tools
from huckleberry_mcp.tools.diaper import register_diaper_tools
from huckleberry_mcp.tools.growth import register_growth_tools


mcp = FastMCP("huckleberry-mcp")

register_children_tools(mcp)
register_sleep_tools(mcp)
register_feeding_tools(mcp)
register_diaper_tools(mcp)
register_growth_tools(mcp)


MIN_SECRET_LENGTH = 32
MCP_PATH = "/mcp"


def _get_server_url() -> str:
    """The public URL this server advertises as its OAuth issuer."""
    url = os.environ.get("SERVER_URL", "")
    if url:
        return url.rstrip("/")
    return f"http://localhost:{os.environ.get('PORT', '8080')}"


def build_http_app(base_url: str, consent_secret: str):
    """Assemble the FastMCP app with the OAuth surface mounted in front of it.

    `consent_secret` is both the password shown at the consent screen and the
    HKDF seed for every signing key, so rotating it revokes all outstanding
    tokens at once.
    """
    if len(consent_secret) < MIN_SECRET_LENGTH:
        raise ValueError(
            f"consent secret must be at least {MIN_SECRET_LENGTH} characters; "
            "generate one with `openssl rand -base64 48`"
        )

    base = base_url.rstrip("/")
    app = mcp.http_app(
        path=MCP_PATH,
        transport="streamable-http",
        stateless_http=True,
        middleware=build_auth_middleware(base, consent_secret),
    )

    # Prepend so the OAuth routes win over the MCP app's own routing.
    for route in reversed(build_oauth_routes(base, consent_secret)):
        app.router.routes.insert(0, route)

    return app


async def main():
    try:
        print("Initializing Huckleberry MCP server...", file=sys.stderr)

        if os.environ.get("MCP_HTTP_MODE"):
            consent_secret = os.environ.get("MCP_AUTH_TOKEN", "")
            if not consent_secret:
                print(
                    "MCP_AUTH_TOKEN is required in HTTP mode. It is the consent "
                    "secret and the token-signing seed. Generate one with "
                    "`openssl rand -base64 48`.",
                    file=sys.stderr,
                )
                sys.exit(1)

            try:
                app = build_http_app(_get_server_url(), consent_secret)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                sys.exit(1)

            import uvicorn

            config = uvicorn.Config(
                app,
                host="0.0.0.0",
                port=int(os.environ.get("PORT", "8080")),
                log_level="info",
            )
            await uvicorn.Server(config).serve()
        else:
            await mcp.run_async()

    except Exception as e:
        print(f"Server error: {e}", file=sys.stderr)
        sys.exit(1)


def run():
    asyncio.run(main())


if __name__ == "__main__":
    run()
