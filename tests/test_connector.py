import base64
import hashlib
import os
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
    def test_oauth_read_only_and_write(self):
        with patch.dict(os.environ, {
            "PUBLIC_ORIGIN": ORIGIN, "CONNECTOR_OWNER_KEY": KEY,
            "ICLOUD_MAIL_ADDRESS": "owner@icloud.com", "ICLOUD_APP_PASSWORD": "unused",
        }):
            app = create_server()
        with TestClient(app, base_url=ORIGIN, follow_redirects=False) as http:
            unauthenticated = http.post("/mcp", json={})
            self.assertEqual(unauthenticated.status_code, 401)
            metadata = http.get("/.well-known/oauth-protected-resource/mcp").json()
            self.assertEqual(set(metadata["scopes_supported"]), {"icloud:read", "icloud:write"})
            auth_metadata = http.get("/.well-known/oauth-authorization-server").json()
            self.assertIn("none", auth_metadata["token_endpoint_auth_methods_supported"])
            for write in (False, True):
                token = self.authorize(http, write)
                with patch("muse_icloud.mail.Mail.set_read", return_value={"read": True}) as change:
                    result = self.rpc(http, token, "tools/call", {
                        "name": "mail_set_read",
                        "arguments": {"ref": {"folder": "INBOX", "uidvalidity": 1, "uid": 2}, "read": True},
                    })
                    self.assertEqual(result.get("isError", False), not write)
                    self.assertEqual(change.call_count, int(write))
                tools = self.rpc(http, token, "tools/list", {})["tools"]
                self.assertEqual(len(tools), 13)

    def rpc(self, http, token, method, params):
        response = http.post("/mcp", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        }, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["result"]

    def authorize(self, http, write):
        registration = http.post("/register", json={
            "redirect_uris": [CALLBACK],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })
        self.assertIn(registration.status_code, (200, 201), registration.text)
        client_id = registration.json()["client_id"]
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        response = http.get("/authorize", params={
            "client_id": client_id, "redirect_uri": CALLBACK, "response_type": "code",
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "test",
            "scope": "icloud:read icloud:write", "resource": f"{ORIGIN}/mcp",
        })
        self.assertIn(response.status_code, (302, 303), response.text)
        sign_in = response.headers["location"]
        page = http.get(sign_in)
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers["referrer-policy"], "strict-origin")
        ticket = parse_qs(urlsplit(sign_in).query)["ticket"][0]
        form = {
            "ticket": ticket, "key": KEY, "write": "yes" if write else "",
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
        self.assertEqual(set(response.json()["scope"].split()),
                         {"icloud:read", "icloud:write"} if write else {"icloud:read"})
        self.assertEqual(http.post("/token", data=data).status_code, 400)
        return response.json()["access_token"]
