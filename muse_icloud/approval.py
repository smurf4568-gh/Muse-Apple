"""One-time owner approval for consequential iCloud writes."""

import hmac
import secrets
from dataclasses import dataclass, replace
from html import escape
from time import monotonic
from typing import Callable

from mcp.server.fastmcp.exceptions import ToolError
from starlette.responses import HTMLResponse

from .oauth import FORM_HEADERS, FORM_PAGE_HEADERS, READ, SENSITIVE


@dataclass(frozen=True)
class Approval:
    token: str
    title: str
    details: str
    operation: Callable
    expires: float
    confirmation: str | None = None


class ApprovalQueue:
    def __init__(self, oauth, run_operation):
        self.oauth = oauth
        self.run_operation = run_operation
        self.pending: dict[str, Approval] = {}

    def prune(self):
        now = monotonic()
        for ticket in [ticket for ticket, item in self.pending.items() if item.expires <= now]:
            del self.pending[ticket]

    def request(self, token, title, details, operation):
        self.prune()
        if len(self.pending) >= 16 or sum(item.token == token for item in self.pending.values()) >= 4:
            raise ToolError("Too many pending approvals. Wait for existing requests to expire.")
        ticket = secrets.token_urlsafe(32)
        self.pending[ticket] = Approval(token, title, details, operation, monotonic() + 300)
        return {"status": "approval_required", "approval_url": f"{self.oauth.origin}/approve?ticket={ticket}"}

    async def handle(self, request):
        self.prune()
        if request.method == "POST":
            form = await self.oauth.read_form(request)
            ticket = form.get("ticket", [""])[0]
        else:
            ticket = request.query_params.get("ticket", "")
        item = self.pending.get(ticket)
        if item is None or item.expires <= monotonic():
            return HTMLResponse("This request has expired or was already handled.", 410, headers=FORM_HEADERS)
        token = await self.oauth.load_access_token(item.token)
        if not token or not {READ, SENSITIVE}.issubset(token.scopes):
            self.pending.pop(ticket, None)
            return HTMLResponse("The connection has expired or was revoked.", 410, headers=FORM_HEADERS)
        if request.method == "GET":
            return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
                <title>Review iCloud action</title><h1>Review iCloud action</h1>
                <form method="post" action="/approve">
                <input type="hidden" name="ticket" value="{escape(ticket)}">
                <p><label>Connector owner key <input name="key" type="password"
                autocomplete="off" required></label></p>
                <button>Review request</button></form></html>""", headers=FORM_PAGE_HEADERS)
        if "decision" not in form:
            self.oauth.check_owner_key(form)
            confirmation = secrets.token_urlsafe(32)
            self.pending[ticket] = replace(item, confirmation=confirmation)
            return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
                <title>Approve iCloud action</title><h1>{escape(item.title)}</h1>
                <pre>{escape(item.details)}</pre>
                <form method="post" action="/approve">
                <input type="hidden" name="ticket" value="{escape(ticket)}">
                <input type="hidden" name="confirmation" value="{confirmation}">
                <button name="decision" value="approve">Approve once</button>
                <button name="decision" value="deny">Deny</button></form></html>""", headers=FORM_PAGE_HEADERS)
        confirmation = form.get("confirmation", [""])[0]
        if not item.confirmation or not hmac.compare_digest(confirmation.encode(), item.confirmation.encode()):
            return HTMLResponse("Review this request before deciding.", 403, headers=FORM_HEADERS)
        decision = form.get("decision", [])
        if decision not in (["approve"], ["deny"]):
            return HTMLResponse("Select Approve once or Deny.", 400, headers=FORM_HEADERS)
        if self.pending.pop(ticket, None) is None:
            return HTMLResponse("This request was already handled.", 410, headers=FORM_HEADERS)
        if decision == ["deny"]:
            return HTMLResponse("Action denied.", headers=FORM_HEADERS)
        try:
            result = await self.run_operation(item.operation, write=True)
        except ToolError:
            return HTMLResponse("iCloud did not confirm the action. Check iCloud before retrying.",
                                502, headers=FORM_HEADERS)
        if result.get("refused_recipients"):
            return HTMLResponse("iCloud accepted the email for some recipients. Check iCloud before retrying.",
                                headers=FORM_HEADERS)
        return HTMLResponse("iCloud confirmed the action. You can return to Muse.", headers=FORM_HEADERS)
