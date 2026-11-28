"""iCloud Mail via IMAP and authenticated SMTP."""

import imaplib
import re
import smtplib
import ssl
from contextlib import contextmanager
from datetime import datetime
from email import policy
from email.headerregistry import Address
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate, make_msgid

import certifi
from pydantic import BaseModel, Field

TLS = ssl.create_default_context()
TLS.load_verify_locations(cafile=certifi.where())
MAX_BODY = 200_000


class MailRef(BaseModel):
    folder: str = Field(max_length=512)
    uidvalidity: int = Field(gt=0)
    uid: int = Field(gt=0)


def quoted(value):
    if re.search(r"[\x00-\x1f\x7f]", value):
        raise ValueError("IMAP strings cannot contain control characters.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def checked(result):
    status, data = result
    if status != "OK":
        raise ValueError("iCloud rejected the IMAP operation.")
    return data


class Mail:
    def __init__(self, address, password, imap_username):
        self.address = address
        self.password = password
        self.imap_username = imap_username

    @contextmanager
    def connect(self):
        with imaplib.IMAP4_SSL("imap.mail.me.com", 993, ssl_context=TLS, timeout=20) as client:
            client.login(self.imap_username, self.password)
            yield client

    def folders(self):
        with self.connect() as client:
            return self.list_folders(client)

    def list_folders(self, client):
        folders = []
        for line in checked(client.list()):
            if isinstance(line, tuple):
                metadata, literal_name = line
                line = metadata.rsplit(b" ", 1)[0] + b" " + literal_name
            if not line:
                continue
            match = re.fullmatch(rb'\(([^)]*)\) (?:"(?:\\.|[^"])*"|NIL) (.+)', line)
            if match:
                folders.append({"id": self.folder_name(match[2]), "flags": match[1].decode("ascii").split()})
        return folders

    @staticmethod
    def folder_name(raw):
        if raw.startswith(b'"') and raw.endswith(b'"'):
            raw = re.sub(rb"\\(.)", rb"\1", raw[1:-1])
        return raw.decode("ascii")

    @staticmethod
    def select(client, folder, readonly=True, expected=None):
        checked(client.select(quoted(folder), readonly=readonly))
        _, values = client.response("UIDVALIDITY")
        if not values or values[0] is None:
            raise ValueError("iCloud did not return a mailbox generation.")
        generation = int(values[0])
        if expected is not None and expected != generation:
            raise ValueError("Mailbox changed. Search again to get a fresh message reference.")
        return generation

    @staticmethod
    def parse(raw):
        return BytesParser(policy=policy.default).parsebytes(raw)

    def search(self, folder, text, since, unread, limit, before_uid):
        criteria = []
        if since:
            day = datetime.strptime(since, "%Y-%m-%d")
            month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[day.month - 1]
            criteria.extend(("SINCE", f"{day.day:02d}-{month}-{day.year:04d}"))
        if unread:
            criteria.append("UNSEEN")
        if text:
            criteria.extend(("TEXT", quoted(text).encode()))
        if before_uid is not None:
            if before_uid <= 1:
                return {"messages": [], "next_before_uid": None}
            criteria.extend(("UID", f"1:{before_uid - 1}"))

        with self.connect() as client:
            generation = self.select(client, folder)
            charset = "UTF-8" if text and not text.isascii() else None
            args = ("CHARSET", charset) if charset else ()
            ids = checked(client.uid("SEARCH", *args, *(criteria or ["ALL"])))
            uids = sorted(map(int, ids[0].split()), reverse=True)
            messages = []
            if uids:
                selected = ",".join(map(str, uids[:limit]))
                parts = checked(client.uid(
                    "FETCH", selected, "(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)])"
                ))
                for part in parts:
                    if not isinstance(part, tuple):
                        continue
                    metadata, raw = part
                    match = re.search(rb"\bUID (\d+)\b", metadata)
                    if match:
                        uid = int(match[1])
                        messages.append({
                            "ref": MailRef(folder=folder, uidvalidity=generation, uid=uid).model_dump(),
                            "headers": dict(self.parse(raw).items()),
                            "read": b"\\Seen" in imaplib.ParseFlags(metadata),
                        })
            messages.sort(key=lambda message: message["ref"]["uid"], reverse=True)
            return {"messages": messages, "next_before_uid": uids[limit - 1] if len(uids) > limit else None}

    def read(self, ref):
        with self.connect() as client:
            self.select(client, ref.folder, expected=ref.uidvalidity)
            data = checked(client.uid("FETCH", str(ref.uid), f"(BODY.PEEK[]<0.{MAX_BODY + 1}>)"))
            raw = next((part[1] for part in data if isinstance(part, tuple)), None)
            if raw is None:
                raise ValueError("Message no longer exists in this folder.")
        message = self.parse(raw[:MAX_BODY])
        body = message.get_body(preferencelist=("plain", "html"))
        attachments = [
            {"name": part.get_filename(), "type": part.get_content_type()}
            for part in message.walk() if part.get_filename() or part.is_attachment()
        ]
        content = body.get_content(errors="replace") if body else ""
        return {
            "ref": ref.model_dump(),
            "headers": {key: [str(value) for value in message.get_all(key, [])]
                        for key in ("From", "To", "Cc", "Subject", "Date", "Message-ID", "Reply-To")},
            "body": content,
            "body_type": body.get_content_type() if body else None,
            "attachments": attachments,
            "truncated": len(raw) > MAX_BODY,
        }

    def set_read(self, ref, read):
        with self.connect() as client:
            self.select(client, ref.folder, readonly=False, expected=ref.uidvalidity)
            data = checked(client.uid("STORE", str(ref.uid), "+FLAGS" if read else "-FLAGS", r"(\Seen)"))
            if not any(data):
                raise ValueError("iCloud did not confirm a flag change. Check the message's current state.")
        return {"ref": ref.model_dump(), "read": read}

    def move(self, ref, folder):
        if ref.folder == folder:
            raise ValueError("Choose a different destination folder.")
        with self.connect() as client:
            self.select(client, ref.folder, readonly=False, expected=ref.uidvalidity)
            if "MOVE" not in client.capabilities and b"MOVE" not in checked(client.capability())[0].split():
                raise ValueError("iCloud did not advertise IMAP MOVE.")
            present = checked(client.uid("SEARCH", None, "UID", str(ref.uid)))
            if not present[0]:
                raise ValueError("Message no longer exists in the source folder.")
            checked(client.uid("MOVE", str(ref.uid), quoted(folder)))
        return {"destination": folder}

    def compose(self, to, cc, bcc, subject, body):
        message = EmailMessage(policy=policy.SMTP)
        message["From"] = Address(addr_spec=self.address)
        for header, recipients in (("To", to), ("Cc", cc), ("Bcc", bcc)):
            if recipients:
                addresses = [Address(addr_spec=value) for value in recipients]
                if any(not address.domain or not address.username for address in addresses):
                    raise ValueError("Use complete email addresses.")
                message[header] = addresses
        message["Subject"] = subject
        message["Date"] = formatdate(usegmt=True)
        message["Message-ID"] = make_msgid(domain=self.address.rsplit("@", 1)[1])
        message.set_content(body, cte="quoted-printable")
        return message

    def draft(self, message):
        with self.connect() as client:
            folder = next((entry["id"] for entry in self.list_folders(client)
                           if any(flag.lower() == r"\drafts" for flag in entry["flags"])), "Drafts")
            checked(client.append(quoted(folder), r"(\Draft)", None, message.as_bytes()))
        return {"folder": folder, "message_id": str(message["Message-ID"])}

    def send(self, message):
        client = smtplib.SMTP("smtp.mail.me.com", 587, timeout=20)
        try:
            client.starttls(context=TLS)
            client.login(self.address, self.password)
            refused = client.send_message(message)
        finally:
            client.close()
        return {"message_id": str(message["Message-ID"]), "refused_recipients": list(refused)}
