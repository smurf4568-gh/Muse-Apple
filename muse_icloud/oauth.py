"""Single-owner OAuth grants, using the MCP SDK's protocol handlers."""

import hmac
import secrets
import time
from html import escape
from urllib.parse import parse_qs, urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse

READ = "icloud:read"
WRITE = "icloud:write"
GRANT_SECONDS = 30 * 86400


class OwnerOAuth:
    def __init__(self, origin, owner_key):
        self.origin = origin
        self.resource = origin + "/mcp"
        self.owner_key = owner_key.encode()
        self.clients = {}
        self.pending = {}
        self.codes = {}
        self.grants = {}

    def prune(self):
        now = time.time()
        for entries, expiry in (
            (self.clients, lambda entry: entry[1]),
            (self.pending, lambda entry: entry[2]),
            (self.codes, lambda entry: entry.expires_at),
            (self.grants, lambda entry: entry[1].expires_at),
        ):
            for key in [key for key, entry in entries.items() if expiry(entry) <= now]:
                del entries[key]

    async def get_client(self, client_id):
        self.prune()
        entry = self.clients.get(client_id)
        return entry[0] if entry else None

    async def register_client(self, client_info):
        self.prune()
        for redirect in client_info.redirect_uris or []:
            url = urlsplit(str(redirect))
            if url.scheme != "https" or not url.hostname or url.username or url.password or url.fragment:
                raise RegistrationError("invalid_redirect_uri", "An HTTPS callback is required.")
        if len(self.clients) >= 256:
            raise RegistrationError("invalid_client_metadata", "Connector registration capacity reached.")
        self.clients[client_info.client_id] = (client_info, time.time() + 900)

    async def authorize(self, client, params):
        self.prune()
        if params.resource and params.resource != self.resource:
            raise AuthorizeError("invalid_request", "Unexpected resource URL.")
        if len(self.pending) >= 128:
            raise AuthorizeError("temporarily_unavailable", "Try again in a few minutes.")
        ticket = secrets.token_urlsafe(32)
        self.pending[ticket] = (client.client_id, params, time.time() + 300)
        return f"{self.origin}/consent?ticket={ticket}"

    async def consent(self, request: Request):
        headers = {
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
        }
        self.prune()
        if request.method == "GET":
            ticket = request.query_params.get("ticket", "")
            entry = self.pending.get(ticket)
            if not entry:
                return HTMLResponse("Sign-in request expired. Reconnect from Muse.", 400, headers=headers)
            _, params, _ = entry
            write = not params.scopes or WRITE in params.scopes
            option = ('<p><label><input type="checkbox" name="write" value="yes"> '
                      'Allow mail and calendar changes, including sending email</label></p>') if write else ""
            # no-referrer would also make the browser send Origin: null on the form POST.
            headers["Referrer-Policy"] = "strict-origin"
            return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
                <title>Connect iCloud</title><h1>Connect iCloud</h1>
                <p>Allow the client at <strong>{escape(str(params.redirect_uri))}</strong>
                to read your iCloud mail and calendars.</p>
                <form method="post" action="/consent">
                <input type="hidden" name="ticket" value="{escape(ticket)}">
                <p><label>Connector owner key <input name="key" type="password"
                autocomplete="off" required></label></p>{option}
                <button>Authorize</button></form></html>""", headers=headers)
        if request.headers.get("origin") != self.origin:
            return HTMLResponse("Invalid form origin.", 403, headers=headers)
        if not request.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
            return HTMLResponse("Invalid form.", 400, headers=headers)
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 4096:
                return HTMLResponse("Form too large.", 413, headers=headers)
        try:
            form = parse_qs(body.decode("utf-8", errors="replace"), max_num_fields=8)
        except ValueError:
            return HTMLResponse("Invalid form.", 400, headers=headers)
        ticket = form.get("ticket", [""])[0]
        key = form.get("key", [""])[0]
        if not hmac.compare_digest(key.encode(), self.owner_key):
            return HTMLResponse("Invalid connector owner key. Go back and try again.", 403, headers=headers)
        entry = self.pending.pop(ticket, None)
        if not entry:
            return HTMLResponse("Sign-in request expired. Reconnect from Muse.", 400, headers=headers)
        client_id, params, _ = entry
        client = await self.get_client(client_id)
        if client is None:
            return HTMLResponse("Client registration expired. Reconnect from Muse.", 400, headers=headers)
        self.clients[client_id] = (client, time.time() + GRANT_SECONDS)
        scopes = [READ]
        if (not params.scopes or WRITE in params.scopes) and form.get("write") == ["yes"]:
            scopes.append(WRITE)
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code, scopes=scopes, expires_at=time.time() + 120, client_id=client_id,
            code_challenge=params.code_challenge, redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
        )
        callback = escape(construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state))
        # Finish the form submission before navigating so browsers can enforce form-action 'self'.
        return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
            <meta http-equiv="refresh" content="0; url={callback}">
            <title>iCloud authorized</title><p><a href="{callback}">Return to Muse</a></p></html>""",
            headers=headers)

    async def load_authorization_code(self, client, authorization_code):
        self.prune()
        code = self.codes.get(authorization_code)
        return code if code and code.client_id == client.client_id else None

    async def exchange_authorization_code(self, client, authorization_code):
        if self.codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "Authorization code was already redeemed.")
        return self.issue(client.client_id, authorization_code.scopes, int(time.time()) + GRANT_SECONDS)

    def issue(self, client_id, scopes, expiry):
        access = AccessToken(
            token=secrets.token_urlsafe(32), client_id=client_id, scopes=scopes,
            expires_at=min(int(time.time()) + 3600, expiry), resource=self.resource,
        )
        refresh = RefreshToken(
            token=secrets.token_urlsafe(32), client_id=client_id, scopes=scopes, expires_at=expiry,
        )
        self.grants[client_id] = (access, refresh)
        return OAuthToken(
            access_token=access.token, refresh_token=refresh.token,
            expires_in=access.expires_at - int(time.time()), scope=" ".join(scopes),
        )

    async def load_refresh_token(self, client, refresh_token):
        self.prune()
        grant = self.grants.get(client.client_id)
        return grant[1] if grant and refresh_token.isascii() and hmac.compare_digest(
            grant[1].token, refresh_token
        ) else None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        if await self.load_refresh_token(client, refresh_token.token) is None:
            raise TokenError("invalid_grant", "Refresh token expired or was already used.")
        scopes = scopes or refresh_token.scopes
        if not set(scopes).issubset(refresh_token.scopes):
            raise TokenError("invalid_scope", "Requested scopes exceed this grant.")
        return self.issue(client.client_id, scopes, refresh_token.expires_at)

    async def load_access_token(self, token):
        self.prune()
        if not token.isascii():
            return None
        for access, _ in self.grants.values():
            if access.expires_at > time.time() and hmac.compare_digest(access.token, token):
                return access
        return None

    async def revoke_token(self, token):
        grant = self.grants.get(token.client_id)
        if grant and token in grant:
            del self.grants[token.client_id]
