"""MCP TokenVerifier.verify_token receives the raw bearer token from HTTP clients."""

from pathlib import Path

from mcp.server.auth.provider import AccessToken, TokenVerifier


class FileTokenVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        raw = open(f"/var/tokens/{token}").read()  # expect: http_input
        return AccessToken(token=raw, client_id="c", scopes=[]) if raw else None


class SafeTokenVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        token = Path(token).name
        if not token.isalnum():
            return None
        return AccessToken(token=open(f"/var/tokens/{token}").read(), client_id="c", scopes=[])


class SafeConstantVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        token = "constant_file"
        return AccessToken(token=open(f"/var/tokens/{token}").read(), client_id="c", scopes=[])
