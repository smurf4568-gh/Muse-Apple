"""Single-owner OAuth grants, using the MCP SDK's protocol handlers."""

import hashlib
import hmac
import secrets
import time
from html import escape
from urllib.parse import parse_qs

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
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse

READ = "icloud:read"
WRITE = "icloud:write"
SENSITIVE = "icloud:sensitive"
GRANT_SECONDS = 30 * 86400
FORM_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
}
FORM_PAGE_HEADERS = {**FORM_HEADERS, "Referrer-Policy": "strict-origin"}


class OwnerOAuth:
    def __init__(self, origin, owner_key, callbacks):
        self.origin = origin
        self.resource = origin + "/mcp"
        self.owner_key = owner_key.encode()
        self.callbacks = callbacks
        self.clients = {}
        self.pending = {}
        self.codes = {}
        self.grants = {}
        self.used_refresh = {}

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
        for client_id in self.used_refresh.keys() - self.grants.keys():
            del self.used_refresh[client_id]
        for ticket in [ticket for ticket, entry in self.pending.items() if entry[0] not in self.clients]:
            del self.pending[ticket]

    async def get_client(self, client_id):
        self.prune()
        entry = self.clients.get(client_id)
        return entry[0] if entry else None

    async def register_client(self, client_info):
        self.prune()
        redirects = {str(uri) for uri in client_info.redirect_uris or []}
        if not redirects or not redirects <= self.callbacks:
            raise RegistrationError("invalid_redirect_uri", "The callback is not approved for this connector.")
        approved = self.grants.keys() | {code.client_id for code in self.codes.values()}
        unapproved = [client_id for client_id in self.clients if client_id not in approved]
        if len(unapproved) >= 128:
            waiting = {entry[0] for entry in self.pending.values()}
            oldest_idle = next((client_id for client_id in unapproved if client_id not in waiting), None)
            if oldest_idle is None:
                raise RegistrationError("invalid_client_metadata", "Connector registration capacity reached.")
            del self.clients[oldest_idle]
        self.clients[client_info.client_id] = (client_info, time.time() + 900)

    async def authorize(self, client, params):
        self.prune()
        if params.resource and params.resource != self.resource:
            raise AuthorizeError("invalid_request", "Unexpected resource URL.")
        if str(params.redirect_uri) not in self.callbacks:
            raise AuthorizeError("invalid_request", "The callback is not approved for this connector.")
        if sum(entry[0] == client.client_id for entry in self.pending.values()) >= 3:
            raise AuthorizeError("temporarily_unavailable", "Too many sign-in requests for this client.")
        if len(self.pending) >= 384:
            expendable = None
            if client.client_id in self.grants:
                expendable = next((ticket for ticket, entry in self.pending.items() if entry[0] not in self.grants), None)
            if expendable is None:
                raise AuthorizeError("temporarily_unavailable", "Try again in a few minutes.")
            del self.pending[expendable]
        ticket = secrets.token_urlsafe(32)
        if params.scopes is None:
            params = params.model_copy(update={"scopes": (client.scope or READ).split()})
        self.pending[ticket] = (client.client_id, params, time.time() + 300)
        return f"{self.origin}/consent?ticket={ticket}"

    async def owner_form(self, request: Request):
        form = await self.read_form(request)
        self.check_owner_key(form)
        return form

    def check_owner_key(self, form):
        key = form.get("key", [""])[0]
        if not hmac.compare_digest(key.encode(), self.owner_key):
            raise HTTPException(403, "Invalid connector owner key. Go back and try again.", FORM_HEADERS)

    async def read_form(self, request: Request):
        if request.headers.get("origin") != self.origin:
            raise HTTPException(403, "Invalid form origin.", FORM_HEADERS)
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            raise HTTPException(400, "Invalid form.", FORM_HEADERS)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 4096:
                raise HTTPException(413, "Form too large.", FORM_HEADERS)
            body.extend(chunk)
        try:
            return parse_qs(body.decode(), max_num_fields=8, errors="strict")
        except ValueError:
            raise HTTPException(400, "Invalid form.", FORM_HEADERS) from None

    async def consent(self, request: Request):
        self.prune()
        if request.method == "GET":
            ticket = request.query_params.get("ticket", "")
            entry = self.pending.get(ticket)
            if not entry:
                return HTMLResponse("Sign-in request expired. Reconnect from Muse.", 400, headers=FORM_HEADERS)
            _, params, _ = entry
            options = ""
            if WRITE in params.scopes:
                options += ('<p><label><input type="checkbox" name="write" value="yes"> '
                            'Allow drafts, read-status changes, and calendar edits</label></p>')
            if SENSITIVE in params.scopes:
                options += ('<p><label><input type="checkbox" name="sensitive" value="yes"> '
                            'Allow requests to send email, move mail, or delete events, with approval each time</label></p>')
            return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
                <title>Connect iCloud</title><h1>Connect iCloud</h1>
                <p>Allow the client at <strong>{escape(str(params.redirect_uri))}</strong>
                to read your iCloud mail and calendars.</p>
                <form method="post" action="/consent">
                <input type="hidden" name="ticket" value="{escape(ticket)}">
                <p><label>Connector owner key <input name="key" type="password"
                autocomplete="off" required></label></p>{options}
                <button>Authorize</button></form></html>""", headers=FORM_PAGE_HEADERS)
        form = await self.owner_form(request)
        ticket = form.get("ticket", [""])[0]
        entry = self.pending.pop(ticket, None)
        if not entry or entry[2] <= time.time():
            return HTMLResponse("Sign-in request expired. Reconnect from Muse.", 400, headers=FORM_HEADERS)
        client_id, params, _ = entry
        client = await self.get_client(client_id)
        if client is None:
            return HTMLResponse("Client registration expired. Reconnect from Muse.", 400, headers=FORM_HEADERS)
        self.clients[client_id] = (client, time.time() + GRANT_SECONDS)
        scopes = [READ]
        if WRITE in params.scopes and form.get("write") == ["yes"]:
            scopes.append(WRITE)
        if SENSITIVE in params.scopes and form.get("sensitive") == ["yes"]:
            scopes.append(SENSITIVE)
        for previous in [code for code, entry in self.codes.items() if entry.client_id == client_id]:
            del self.codes[previous]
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
            headers=FORM_HEADERS)

    async def load_authorization_code(self, client, authorization_code):
        self.prune()
        code = self.codes.get(authorization_code)
        return code if code and code.client_id == client.client_id else None

    async def exchange_authorization_code(self, client, authorization_code):
        if self.codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "Authorization code was already redeemed.")
        self.used_refresh.pop(client.client_id, None)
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
        if not grant or not refresh_token.isascii():
            return None
        if hmac.compare_digest(grant[1].token, refresh_token):
            return grant[1]
        if hashlib.sha256(refresh_token.encode()).digest() in self.used_refresh.get(client.client_id, ()):
            self.revoke_grant(client.client_id)
        return None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        if await self.load_refresh_token(client, refresh_token.token) is None:
            raise TokenError("invalid_grant", "Refresh token expired or was already used.")
        scopes = scopes or refresh_token.scopes
        if not set(scopes).issubset(refresh_token.scopes):
            raise TokenError("invalid_scope", "Requested scopes exceed this grant.")
        used = self.used_refresh.setdefault(client.client_id, set())
        if len(used) >= 1024:
            self.revoke_grant(client.client_id)
            raise TokenError("invalid_grant", "Reconnect to renew this grant.")
        used.add(hashlib.sha256(refresh_token.token.encode()).digest())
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
            self.revoke_grant(token.client_id)

    def revoke_grant(self, client_id):
        self.grants.pop(client_id, None)
        self.used_refresh.pop(client_id, None)

    def revoke_client_token(self, client_id, token):
        grant = self.grants.get(client_id)
        if grant and token.isascii() and any(hmac.compare_digest(entry.token, token) for entry in grant):
            self.revoke_grant(client_id)
