"""Calendar discovery and conditional CalDAV operations for iCloud."""

import base64
import logging
import re
from datetime import date, datetime, timedelta, timezone
from urllib.parse import unquote, urljoin, urlsplit
from uuid import uuid4
from xml.etree.ElementTree import Element

import httpx
from defusedxml.ElementTree import fromstring
from icalendar import Calendar, Event
from pydantic import BaseModel, Field

DAV = {"d": "DAV:", "c": "urn:ietf:params:xml:ns:caldav"}
ROOT = "https://caldav.icloud.com/"
UTC = timezone.utc
logger = logging.getLogger("uvicorn.error")


class EventRef(BaseModel):
    calendar_id: str = Field(max_length=2048)
    event_id: str = Field(max_length=2048)
    etag: str = Field(max_length=512)


def apple_url(base, href):
    url = urljoin(base, href)
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443)
            or not re.fullmatch(r"(?:p\d+-)?caldav\.icloud\.com", parts.hostname or "")
            or parts.query or parts.fragment):
        raise ValueError("iCloud returned an unexpected calendar URL.")
    return url


def instant(value):
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("Use an ISO 8601 timestamp with a UTC offset.")
    return result.astimezone(UTC)


def event_date(value):
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return date.fromisoformat(value)
    return instant(value)


def event_dates(start, end):
    if type(start) is not type(end) or end <= start:
        raise ValueError("Event end must follow its start and use the same date or timestamp format.")


def field(event, name):
    value = event.get(name)
    return str(value) if value is not None else None


def date_field(event, name):
    value = event.get(name)
    return value.dt.isoformat() if value is not None else None


def summarize(event):
    return {
        "uid": field(event, "UID"),
        "title": field(event, "SUMMARY"),
        "start": date_field(event, "DTSTART"),
        "end": date_field(event, "DTEND"),
        "recurrence_id": date_field(event, "RECURRENCE-ID"),
        "location": field(event, "LOCATION"),
        "description": field(event, "DESCRIPTION"),
        "status": field(event, "STATUS"),
    }


class CalendarStore:
    def __init__(self, username, password):
        auth = base64.b64encode(f"{username}:{password}".encode()).decode()
        self.client = httpx.Client(headers={"Authorization": f"Basic {auth}"}, timeout=20, trust_env=False)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.client.close()

    def request(self, method, url, expected, body=None, headers=None):
        for _ in range(5):
            url = apple_url(ROOT, url)
            with self.client.stream(method, url, content=body, headers=headers) as response:
                logger.info("iCloud Calendar %s returned %s", method, response.status_code)
                if response.status_code in {301, 302, 307, 308} and "location" in response.headers:
                    url = apple_url(url, response.headers["location"])
                    continue
                if response.status_code == 412:
                    raise ValueError("Calendar item changed. Refresh it before retrying.")
                if response.status_code not in expected:
                    raise ValueError(f"iCloud Calendar returned HTTP {response.status_code}.")
                payload = bytearray()
                for chunk in response.iter_bytes():
                    payload.extend(chunk)
                    if len(payload) > 8_000_000:
                        raise ValueError("Calendar response is too large. Use a shorter time range.")
                return url, response.headers, bytes(payload)
        raise ValueError("iCloud Calendar returned too many redirects.")

    def xml_request(self, method, url, document, depth):
        final, _, body = self.request(method, url, {207}, document.encode(), {
            "Depth": str(depth), "Content-Type": "application/xml; charset=utf-8",
        })
        rows = {}
        for row in fromstring(body).findall("d:response", DAV):
            href = row.findtext("d:href", namespaces=DAV)
            if href is None:
                continue
            for result in row.findall("d:propstat", DAV):
                status = result.findtext("d:status", "", DAV).split()
                props = result.find("d:prop", DAV)
                if len(status) >= 2 and status[1] == "200" and props is not None:
                    resource = apple_url(final, href)
                    rows.setdefault(resource, Element("properties")).extend(props)
        return rows.items()

    def propfind(self, url, properties, depth=0):
        return self.xml_request("PROPFIND", url, f"""
            <d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
              <d:prop>{properties}</d:prop>
            </d:propfind>""", depth)

    def discover_href(self, url, prop):
        for resource, props in self.propfind(url, f"<{prop}/>"):
            href = props.findtext(f"{prop}/d:href", namespaces=DAV)
            if href:
                return apple_url(resource, href)
        raise ValueError("iCloud did not return the calendar discovery property.")

    def calendars(self):
        principal = self.discover_href(ROOT, "d:current-user-principal")
        home = self.discover_href(principal, "c:calendar-home-set")
        results = []
        for url, props in self.propfind(
            home, "<d:resourcetype/><d:displayname/><c:supported-calendar-component-set/>", depth=1
        ):
            if props.find("d:resourcetype/c:calendar", DAV) is None:
                continue
            types = props.find("c:supported-calendar-component-set", DAV)
            if types is not None and not any(child.get("name") == "VEVENT" for child in types):
                continue
            results.append({"id": url.rstrip("/") + "/", "name": props.findtext("d:displayname", "", DAV)})
        return results

    def collection(self, calendar_id):
        for calendar in self.calendars():
            if calendar["id"] == calendar_id:
                return calendar_id
        raise ValueError("Calendar was not found. List calendars again.")

    @staticmethod
    def member(collection, event_id):
        url = apple_url(collection, event_id)
        if not url.startswith(collection):
            raise ValueError("Event is outside the selected calendar.")
        child = unquote(url[len(collection):])
        if not child or "/" in child or "\\" in child or "%" in child or child in {".", ".."}:
            raise ValueError("Invalid event resource.")
        return url

    def list_events(self, calendar_id, start, end, limit):
        start, end = instant(start), instant(end)
        if not timedelta(0) < end - start <= timedelta(days=366):
            raise ValueError("Choose a positive calendar range of up to 366 days.")
        interval = f'start="{start:%Y%m%dT%H%M%SZ}" end="{end:%Y%m%dT%H%M%SZ}"'
        collection = self.collection(calendar_id)
        rows = self.xml_request("REPORT", collection, f"""
          <c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
            <d:prop><d:getetag/><c:calendar-data><c:expand {interval}/></c:calendar-data></d:prop>
            <c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">
              <c:time-range {interval}/>
            </c:comp-filter></c:comp-filter></c:filter>
          </c:calendar-query>""", depth=1)
        events = []
        for url, props in rows:
            raw = props.findtext("c:calendar-data", namespaces=DAV)
            if raw:
                etag = props.findtext("d:getetag", "", DAV)
                event_id = self.member(collection, url)
                for event in Calendar.from_ical(raw).walk("VEVENT"):
                    events.append({
                        **summarize(event), "calendar_id": calendar_id, "event_id": event_id, "etag": etag,
                    })
        events.sort(key=lambda event: event["start"] or "")
        return {"events": events[:limit], "truncated": len(events) > limit}

    def load(self, calendar_id, event_id):
        url = self.member(self.collection(calendar_id), event_id)
        _, headers, data = self.request("GET", url, {200})
        return url, headers.get("etag"), Calendar.from_ical(data)

    def get(self, calendar_id, event_id):
        url, etag, calendar = self.load(calendar_id, event_id)
        return {
            "ref": {"calendar_id": calendar_id, "event_id": url, "etag": etag},
            "events": [summarize(event) for event in calendar.walk("VEVENT")],
        }

    def create(self, calendar_id, title, start, end, description, location):
        start, end = event_date(start), event_date(end)
        event_dates(start, end)
        uid = str(uuid4())
        url = self.collection(calendar_id) + uid + ".ics"
        calendar = Calendar()
        calendar.add("prodid", "-//Muse iCloud Connector//EN")
        calendar.add("version", "2.0")
        event = Event()
        for key, value in {
            "uid": uid, "dtstamp": datetime.now(UTC), "summary": title, "dtstart": start, "dtend": end,
            "location": location, "description": description,
        }.items():
            if value is not None:
                event.add(key, value)
        calendar.add_component(event)
        _, headers, _ = self.request("PUT", url, {200, 201, 204}, calendar.to_ical(), {
            "If-None-Match": "*", "Content-Type": "text/calendar; charset=utf-8",
        })
        return {"event_id": url, "calendar_id": calendar_id, "etag": headers.get("etag"), **summarize(event)}

    def editable(self, ref):
        url, etag, calendar = self.load(ref.calendar_id, ref.event_id)
        if not etag or etag != ref.etag or not re.fullmatch(r'"[^"\r\n]+"', etag):
            raise ValueError("Fetch the current event to obtain its ETag before changing it.")
        events = calendar.walk("VEVENT")
        if len(events) != 1 or any(key in events[0] for key in (
            "RRULE", "RDATE", "EXDATE", "RECURRENCE-ID", "ATTENDEE", "ORGANIZER",
        )):
            raise ValueError("Calendar writes support standalone events without attendees or an organizer.")
        return url, calendar, events[0]

    def update(self, ref, title, start, end, description, location):
        url, calendar, event = self.editable(ref)
        if (start is None) != (end is None):
            raise ValueError("Provide both start and end to reschedule.")
        changes = {"summary": title, "description": description, "location": location}
        if start is not None:
            start, end = event_date(start), event_date(end)
            event_dates(start, end)
            if "DURATION" in event:
                del event["DURATION"]
            changes.update(dtstart=start, dtend=end)
        if all(value is None for value in changes.values()):
            raise ValueError("Provide at least one event field to update.")
        changes["dtstamp"] = datetime.now(UTC)
        for key, value in changes.items():
            if value is not None:
                event.pop(key.upper(), None)
                event.add(key, value)
        _, headers, _ = self.request("PUT", url, {200, 204}, calendar.to_ical(), {
            "If-Match": ref.etag, "Content-Type": "text/calendar; charset=utf-8",
        })
        return {"event_id": url, "calendar_id": ref.calendar_id, "etag": headers.get("etag"), **summarize(event)}

    def delete(self, ref):
        url, _, _ = self.editable(ref)
        self.request("DELETE", url, {200, 204}, headers={"If-Match": ref.etag})
        return {"deleted": True, "event_id": url}
