import base64
import hashlib
import json
import os
import re
import secrets
import unittest
from html import unescape
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from starlette.testclient import TestClient

from muse_icloud.server import create_server

ORIGIN = "https://connector.example"
CALLBACK = "https://client.example/callback"
KEY = secrets.token_urlsafe(32)


class ConnectorTest(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, {
            "PUBLIC_ORIGIN": ORIGIN, "CONNECTOR_OWNER_KEY": KEY,
            "OAUTH_REDIRECT_URIS": CALLBACK,
            "ICLOUD_MAIL_ADDRESS": "owner@icloud.com", "ICLOUD_APP_PASSWORD": "unused",
        }):
            app = create_server()
        self.http = self.enterContext(TestClient(app, base_url=ORIGIN, follow_redirects=False))

    def test_oauth_read_only_and_write(self):
        http = self.http
        unauthenticated = http.post("/mcp", json={})
        self.assertEqual(unauthenticated.status_code, 401)
        metadata = http.get("/.well-known/oauth-protected-resource/mcp").json()
        self.assertEqual(set(metadata["scopes_supported"]), {"icloud:read", "icloud:write", "icloud:sensitive"})
        auth_metadata = http.get("/.well-known/oauth-authorization-server").json()
        self.assertIn("none", auth_metadata["token_endpoint_auth_methods_supported"])
        self.assertIn("none", auth_metadata["revocation_endpoint_auth_methods_supported"])
        for write in (False, True):
            _, tokens = self.authorize(write=write)
            token = tokens["access_token"]
            with patch("muse_icloud.mail.Mail.set_read", return_value={"read": True}) as change:
                result = self.rpc(http, token, "tools/call", {
                    "name": "mail_set_read",
                    "arguments": {"ref": {"folder": "INBOX", "uidvalidity": 1, "uid": 2}, "read": True},
                })
                self.assertEqual(result.get("isError", False), not write)
                self.assertEqual(change.call_count, int(write))
            result = self.rpc(http, token, "tools/call", {
                "name": "mail_send", "arguments": {"to": ["recipient@example.org"], "subject": "Hi", "body": "Hello"},
            })
            self.assertTrue(result["isError"])
            tools = self.rpc(http, token, "tools/list", {})["tools"]
            self.assertEqual(len(tools), 13)

    def test_registration_requires_exact_callback_and_is_rate_limited(self):
        for n in range(20):
            rejected = self.register(CALLBACK + "?different=true", headers={"X-Forwarded-For": f"203.0.113.{n}"})
            self.assertEqual(rejected.status_code, 400)
            self.assertEqual(rejected.json()["error"], "invalid_redirect_uri")
        throttled = self.register(CALLBACK)
        self.assertEqual(throttled.status_code, 429)
        self.assertIn("retry-after", throttled.headers)

    def test_head_requests_share_the_authorization_limit(self):
        for _ in range(40):
            self.assertEqual(self.http.head("/authorize").status_code, 400)
        self.assertEqual(self.http.get("/authorize").status_code, 429)

    def test_pending_signins_do_not_block_new_registration(self):
        with patch("muse_icloud.oauth.MAX_UNAPPROVED_CLIENTS", 2):
            _, existing = self.authorize()
            pending = []
            for _ in range(2):
                registration = self.register(CALLBACK)
                self.assertIn(registration.status_code, (200, 201), registration.text)
                challenge = base64.urlsafe_b64encode(hashlib.sha256(os.urandom(32)).digest()).decode().rstrip("=")
                response = self.http.get("/authorize", params={
                    "client_id": registration.json()["client_id"], "redirect_uri": CALLBACK,
                    "response_type": "code", "code_challenge": challenge, "code_challenge_method": "S256",
                    "scope": "icloud:read", "resource": f"{ORIGIN}/mcp",
                })
                self.assertIn(response.status_code, (302, 303), response.text)
                pending.append(response.headers["location"])
                self.assertEqual(self.http.get(pending[-1]).status_code, 200)

            self.authorize()
            self.assertEqual(self.http.get(pending[0]).status_code, 400)
            self.assertEqual(self.http.get(pending[1]).status_code, 200)
            self.assertTrue(self.rpc(self.http, existing["access_token"], "tools/list", {})["tools"])

    def test_refresh_reuse_kills_rotated_grant(self):
        client_id, original = self.authorize()
        data = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": original["refresh_token"]}
        response = self.http.post("/token", data=data)
        self.assertEqual(response.status_code, 200)
        rotated = response.json()
        self.assertEqual(self.http.post("/token", data={**data, "refresh_token": "unknown"}).status_code, 400)
        self.assertEqual(self.access_status(rotated["access_token"]), 200)
        self.assertEqual(self.http.post("/token", data=data).status_code, 400)
        self.assertEqual(self.access_status(rotated["access_token"]), 401)
        self.assertEqual(self.http.post("/token", data={**data, "refresh_token": rotated["refresh_token"]}).status_code, 400)

    def test_public_client_revocation(self):
        client_id, grant = self.authorize()
        stranger_id, _ = self.authorize()
        data = {"client_id": client_id, "token": grant["refresh_token"]}
        self.assertEqual(self.http.post("/revoke", data={**data, "client_id": stranger_id}).status_code, 200)
        self.assertEqual(self.access_status(grant["access_token"]), 200)
        self.assertEqual(self.http.post("/revoke", data=data).status_code, 200)
        self.assertEqual(self.access_status(grant["access_token"]), 401)

    def test_send_requires_owner_confirmation_and_cannot_be_replayed(self):
        _, grant = self.authorize(sensitive=True)
        args = {"to": ["recipient@example.org"], "bcc": ["blind@example.org"], "subject": "Exact subject",
                "body": "<script>exact content</script>"}
        with patch("muse_icloud.mail.Mail.send", return_value={}) as send:
            ticket = self.request_send(grant, args)
            public_page = self.http.get("/approve", params={"ticket": ticket})
            self.assertEqual(public_page.status_code, 200)
            self.assertNotIn("Exact subject", public_page.text)
            self.assertEqual(self.approve_form(ticket, decision="approve", key=KEY).status_code, 403)
            self.assertEqual(self.approve_form(ticket, key="wrong").status_code, 403)
            review = self.approve_form(ticket, key=KEY)
            self.assertEqual(review.status_code, 200)
            for expected in ("blind@example.org", "Exact subject", "&lt;script&gt;exact content&lt;/script&gt;"):
                self.assertIn(expected, review.text)
            confirmation = self.confirmation(review)
            send.assert_not_called()
            self.assertEqual(self.approve_form(ticket, decision="approve", confirmation=confirmation,
                                               body="replacement").status_code, 200)
            send.assert_called_once()
            self.assertIn(args["body"], send.call_args.args[0].get_content())
            self.assertEqual(self.approve_form(ticket, decision="approve", confirmation=confirmation).status_code, 410)
            send.assert_called_once()

    def test_deny_and_revocation_prevent_pending_sends(self):
        client_id, grant = self.authorize(sensitive=True)
        args = {"to": ["recipient@example.org"], "subject": "Hi", "body": "Hello"}
        with patch("muse_icloud.mail.Mail.send") as send:
            denied = self.request_send(grant, args)
            confirmation = self.confirmation(self.approve_form(denied, key=KEY))
            self.assertEqual(self.approve_form(denied, decision="deny", confirmation=confirmation).status_code, 200)
            pending = self.request_send(grant, args)
            confirmation = self.confirmation(self.approve_form(pending, key=KEY))
            self.http.post("/revoke", data={"client_id": client_id, "token": grant["access_token"]})
            self.assertEqual(self.approve_form(pending, decision="approve", confirmation=confirmation).status_code, 410)
            send.assert_not_called()

    def test_move_and_delete_use_reviewed_targets(self):
        _, grant = self.authorize(sensitive=True)
        mail_ref = {"folder": "INBOX", "uidvalidity": 1, "uid": 2}
        event_ref = {"calendar_id": "calendar", "event_id": "event", "etag": '"current"'}
        event = {"ref": event_ref, "events": [{"title": "Appointment", "start": "2026-11-28", "end": "2026-11-29"}]}
        cases = (
            ("mail_move", {"ref": mail_ref, "destination": "Trash"}, "Source folder: INBOX",
             "muse_icloud.mail.Mail.read", {"headers": {"Subject": ["Receipt"]}}, "muse_icloud.mail.Mail.move"),
            ("calendar_delete_event", {"ref": event_ref}, "Title: Appointment",
             "muse_icloud.calendar.CalendarStore.get", event, "muse_icloud.calendar.CalendarStore.delete"),
        )
        for name, args, preview, read_path, read_result, write_path in cases:
            with self.subTest(name=name), patch(read_path, return_value=read_result), patch(write_path, return_value={}) as change:
                ticket = self.request_approval(grant, name, args)
                review = self.approve_form(ticket, key=KEY)
                self.assertIn(preview, review.text)
                change.assert_not_called()
                confirmed = self.approve_form(ticket, decision="approve", confirmation=self.confirmation(review))
                self.assertEqual(confirmed.status_code, 200)
                change.assert_called_once()
                self.assertEqual(change.call_args.args[0].model_dump(), args["ref"])

    def request_send(self, grant, args):
        return self.request_approval(grant, "mail_send", args)

    def request_approval(self, grant, name, args):
        result = self.rpc(self.http, grant["access_token"], "tools/call", {"name": name, "arguments": args})
        self.assertFalse(result.get("isError"), result)
        approval = result.get("structuredContent") or json.loads(result["content"][0]["text"])
        self.assertEqual(approval["status"], "approval_required")
        return parse_qs(urlsplit(approval["approval_url"]).query)["ticket"][0]

    def approve_form(self, ticket, **fields):
        return self.http.post("/approve", headers={"Origin": ORIGIN}, data={"ticket": ticket, **fields})

    def confirmation(self, response):
        return re.search(r'name="confirmation" value="([^"]+)"', response.text)[1]

    def access_status(self, token):
        return self.http.post("/mcp", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
        }, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code

    def rpc(self, http, token, method, params):
        response = http.post("/mcp", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        }, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["result"]

    def register(self, callback, **kwargs):
        return self.http.post("/register", json={
            "redirect_uris": [callback],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }, **kwargs)

    def authorize(self, write=False, sensitive=False):
        http = self.http
        registration = self.register(CALLBACK)
        self.assertIn(registration.status_code, (200, 201), registration.text)
        client_id = registration.json()["client_id"]
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        response = http.get("/authorize", params={
            "client_id": client_id, "redirect_uri": CALLBACK, "response_type": "code",
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "test",
            "scope": "icloud:read icloud:write icloud:sensitive", "resource": f"{ORIGIN}/mcp",
        })
        self.assertIn(response.status_code, (302, 303), response.text)
        sign_in = response.headers["location"]
        page = http.get(sign_in)
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers["referrer-policy"], "strict-origin")
        ticket = parse_qs(urlsplit(sign_in).query)["ticket"][0]
        form = {
            "ticket": ticket, "key": KEY, "write": "yes" if write else "",
            "sensitive": "yes" if sensitive else "",
        }
        self.assertEqual(http.post("/consent", headers={"Origin": "null"}, data=form).status_code, 403)
        response = http.post("/consent", headers={"Origin": ORIGIN}, data=form)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["referrer-policy"], "no-referrer")
        self.assertIn("form-action 'self'", response.headers["content-security-policy"])
        refresh = response.text.split('http-equiv="refresh" content="0; url=', 1)[1]
        callback_url = unescape(refresh.split('"', 1)[0])
        self.assertTrue(callback_url.startswith(CALLBACK + "?"))
        callback = parse_qs(urlsplit(callback_url).query)
        self.assertEqual(callback["state"], ["test"])
        data = {
            "client_id": client_id, "grant_type": "authorization_code", "code": callback["code"][0],
            "code_verifier": verifier, "redirect_uri": CALLBACK,
        }
        response = http.post("/token", data=data)
        self.assertEqual(response.status_code, 200, response.text)
        expected = {"icloud:read"}
        if write:
            expected.add("icloud:write")
        if sensitive:
            expected.add("icloud:sensitive")
        self.assertEqual(set(response.json()["scope"].split()), expected)
        self.assertEqual(http.post("/token", data=data).status_code, 400)
        return client_id, response.json()
