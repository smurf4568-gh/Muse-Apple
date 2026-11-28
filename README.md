# iCloud Mail and Calendar for Meta Muse

A self-hosted, single-account MCP connector for Meta Muse. It uses iCloud IMAP and SMTP for mail and CalDAV for calendars. Muse connects over HTTPS using OAuth. The Apple app-specific password stays on your connector host.

| Access | Tools |
| --- | --- |
| Read mail | List folders, search mail, and read message bodies and attachment names |
| Write mail | Save drafts, mark messages read or unread, move messages, and send plain-text mail |
| Read calendars | List calendars, find events in a time window, and read individual event resources |
| Write calendars | Create, reschedule, edit, and delete standalone events |

Sending email contacts recipients immediately. Mail moves can send a message to the Trash. Calendar reads include recurring occurrences when expanded by iCloud. Calendar writes support standalone events without attendees, including all-day events. Mail reads include up to 200 KB of the raw message and return attachment metadata. Outgoing mail supports To, Cc and Bcc and sends plain text.

## Configure and run

1. Enable iCloud Mail and Calendar for your Apple Account. Generate an app-specific password with your two-factor-enabled Apple Account. [Apple instructions](https://support.apple.com/en-gb/102654)
2. Copy `.env.example` to `.env` on the host and fill in the values. Generate the owner key with `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. This key is for the connector's sign-in page. Set `ICLOUD_MAIL_ADDRESS` to your primary iCloud mailbox address and `ICLOUD_APP_PASSWORD` to the app-specific password. Set `ICLOUD_CALDAV_USERNAME` to your Apple Account email if it differs from the mailbox address. IMAP defaults to the part before `@`. Apple also documents trying the full mailbox address, which you can set as `ICLOUD_IMAP_USERNAME`. [Apple mail server settings](https://support.apple.com/en-gb/102525)
3. Choose a publicly reachable HTTPS hostname for `PUBLIC_ORIGIN`. Run the connector behind your HTTPS reverse proxy, preserving the public `Host` and forwarding all paths, including `/.well-known/*`. Keep the backend port private. Use one server process because OAuth registrations and grants live in memory.

With Python 3.12 or later:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
chmod 600 .env
set -a
. ./.env
set +a
.venv/bin/uvicorn muse_icloud.server:create_server --factory --host 127.0.0.1 --port 8000 --no-access-log
```

With Docker, run the container on the same host as the HTTPS reverse proxy:

```sh
docker build -t muse-icloud .
docker run --rm --env-file .env -p 127.0.0.1:8000:8000 muse-icloud
```

For example, with Caddy on the same host:

```text
icloud.example.org {
    reverse_proxy 127.0.0.1:8000
}
```

Treat the host and TLS proxy as trusted with access to personal information. Keep request body, Authorization header, and OAuth URL logging disabled. The application stores OAuth grants in memory and discards them on restart. Access tokens expire after one hour and refresh grants after 30 days. Reconnect after a restart or grant expiration. To immediately cut off all access, stop the server. Revoke the Apple app-specific password in your Apple Account when retiring the connector.

## Connect Muse

Ask Muse to create a Custom Connector using the following details. [Meta Help Centre](https://www.meta.com/en-gb/help/superintelligence/1687253048996149/)

```text
Connect to my remote MCP server as a Custom Connector.
Name: iCloud Mail and Calendar
Transport: Streamable HTTP
URL: https://icloud.example.org/mcp
Authentication: OAuth with dynamic client registration
```

Enter the generated owner key on your own connector's HTTPS consent page. Tick the write box if you want Muse to make changes. The default grant is read-only. Muse receives the contents returned by its tool calls. Try listing mail folders and calendars first, then create a draft or a test calendar event to verify writes.

For mail search pagination, pass the returned `next_before_uid` back as `before_uid`. Keep each mail message reference together because folder, UID and UIDVALIDITY jointly identify it. For calendar edits or deletions, call `calendar_get_event` first and pass back its `ref`. The connector uses an ETag to catch concurrent edits. If a write times out, check iCloud before retrying, especially when sending or creating items.

## Verify

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The local test exercises OAuth registration, PKCE, tool discovery, and write permissions with a mocked iCloud operation. After deploying, `GET /health` checks the server and an unauthenticated request to `/mcp` should return HTTP 401 with an OAuth discovery challenge. Live iCloud and Muse verification requires a configured Apple Account and a public HTTPS endpoint.
