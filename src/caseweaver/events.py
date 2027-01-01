"""Read Windows events from EVTX, event XML or JSON lines into one shape."""

import io
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import ElementTree
from evtx import PyEvtxParser

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
MAX_EVENTS = 300_000


class EventError(ValueError):
    pass


@dataclass
class Event:
    record: int
    event_id: int
    time: str
    host: str
    channel: str
    data: dict[str, str]

    def get(self, name: str) -> str:
        return self.data.get(name, "")


class Log(list[Event]):
    """The events of one file. `damaged` means part of it could not be read and is missing."""

    damaged = False


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        return _text(value.get("#text")) if "#text" in value else json.dumps(value)
    if isinstance(value, list):
        return " ".join(_text(v) for v in value)
    return str(value)


def _normalise(event: Event) -> Event:
    """Give Security 4688 the field names Sysmon uses, so one rule covers both."""
    d = event.data
    if event.channel == "Security" and event.event_id == 4688:
        for ours, theirs in (("Image", "NewProcessName"), ("ParentImage", "ParentProcessName"),
                             ("User", "SubjectUserName"), ("ProcessId", "NewProcessId")):
            if theirs in d:
                d.setdefault(ours, d[theirs])
    if event.channel == SYSMON and d.get("UtcTime"):
        event.time = d["UtcTime"]
    event.time = event.time.replace("T", " ").rstrip("Z")
    return event


def _from_json(doc: dict[str, Any], number: int) -> Event:
    """Either the evtx library's nested form or a flat record (Winlogbeat, Mordor)."""
    if "Event" in doc:
        node = doc["Event"]
        system = node.get("System", {})
        data: dict[str, str] = {}
        body = node.get("EventData") or node.get("UserData") or {}
        if isinstance(body, dict):
            for key, value in body.items():
                if key == "#attributes":
                    continue
                if node.get("EventData") is None and isinstance(value, dict):
                    data.update({k: _text(v) for k, v in value.items() if k != "#attributes"})
                else:
                    data[key] = _text(value)
        created = (system.get("TimeCreated") or {}).get("#attributes", {})
        provider = (system.get("Provider") or {}).get("#attributes", {}).get("Name")
        if provider:
            data.setdefault("Provider_Name", str(provider))
        return _normalise(Event(
            number, int(_text(system.get("EventID")) or 0), _text(created.get("SystemTime")),
            _text(system.get("Computer")), _text(system.get("Channel")), data))
    data = {k: _text(v) for k, v in doc.items()}
    if data.get("SourceName"):  # what NXLog and Winlogbeat exports call the provider
        data.setdefault("Provider_Name", data["SourceName"])
    return _normalise(Event(
        int(doc.get("RecordNumber") or number), int(doc.get("EventID") or 0),
        data.get("UtcTime") or data.get("TimeCreated") or data.get("@timestamp", ""),
        data.get("Hostname") or data.get("Computer") or data.get("computer_name", ""),
        data.get("Channel") or data.get("log_name", ""), data))


def _from_evtx(raw: bytes) -> Log:
    events = Log()
    try:
        for record in PyEvtxParser(io.BytesIO(raw)).records_json():
            events.append(_from_json(json.loads(record["data"]), int(record["event_record_id"])))
            if len(events) > MAX_EVENTS:
                raise EventError(f"more than {MAX_EVENTS} events; export a shorter period")
    except EventError:
        raise
    except Exception as error:
        # One bad block must not hide everything before it: attackers and crashes both leave those.
        if not events:
            raise EventError("not a readable EVTX file") from error
        events.damaged = True
    return events


def _from_xml(text: str) -> list[Event]:
    """Output of `wevtutil qe ... /f:xml`, with or without an <Events> wrapper."""
    body = text.strip()
    if not body.startswith(("<Events", "<?xml")):
        body = f"<Events>{body}</Events>"
    try:
        root = ElementTree.fromstring(body)
    except Exception as error:
        raise EventError("not valid event XML") from error

    def find(node: Element, name: str) -> str:
        child = node.find(f"{NS}{name}")
        return (child.text or "") if child is not None else ""

    events = []
    for node in root.iter(f"{NS}Event"):
        system = node.find(f"{NS}System")
        if system is None:
            raise EventError("event without a System block")
        created = system.find(f"{NS}TimeCreated")
        data = {d.get("Name", ""): d.text or "" for d in node.iter(f"{NS}Data")}
        # UserData, used by "log cleared" among others, nests named elements instead of Data tags.
        for child in node.findall(f"{NS}UserData/*/*"):
            data.setdefault(child.tag.rsplit("}", 1)[-1], child.text or "")
        provider = system.find(f"{NS}Provider")
        if provider is not None and provider.get("Name"):
            data.setdefault("Provider_Name", provider.get("Name", ""))
        events.append(_normalise(Event(
            int(find(system, "EventRecordID") or 0), int(find(system, "EventID") or 0),
            created.get("SystemTime", "") if created is not None else "",
            find(system, "Computer"), find(system, "Channel") or SYSMON, data)))
    return events


def _from_lines(text: str) -> list[Event]:
    events = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            events.append(_from_json(json.loads(line), number))
        except (ValueError, TypeError, AttributeError) as error:
            raise EventError(f"line {number} is not a Windows event") from error
        if len(events) > MAX_EVENTS:
            raise EventError(f"more than {MAX_EVENTS} events; export a shorter period")
    return events


def load(raw: bytes) -> Log:
    events: list[Event]
    if raw.startswith(b"ElfFile"):
        events = _from_evtx(raw)
    else:
        try:
            text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
        except UnicodeDecodeError as error:
            raise EventError("not an EVTX, XML or JSON event file") from error
        events = _from_lines(text) if text.lstrip().startswith("{") else _from_xml(text)
    if not events:
        raise EventError("no events found")
    log = Log(sorted(events, key=lambda e: (e.time, e.record)))
    log.damaged = getattr(events, "damaged", False)
    return log


def load_file(path: Path) -> Log:
    return load(path.read_bytes())
