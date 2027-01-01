"""Read Windows events from EVTX, event XML or JSON lines into one shape."""

import gzip
import io
import json
import re
import sys
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import ElementTree
from evtx import PyEvtxParser

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
MAX_EVENTS = 300_000
MAX_UNPACKED = 500 * 1024 * 1024
# What XML 1.0 forbids but command lines in real exports contain, written raw or as a character reference.
BAD_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
CHAR_REFERENCE = re.compile(r"&#(x[0-9a-fA-F]+|\d+);")
RECORD_START = re.compile(r"^\{[ \t\r]*$", re.M)  # a brace alone at the left margin opens a record
AUDIT_CHANGES = (("%%8448", "Success removed"), ("%%8449", "Success Added"), ("%%8450", "Failure removed"),
                 ("%%8451", "Failure added"))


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


def sound(text: str) -> str:
    """Replace half a Unicode character (valid in JSON, storable nowhere) with a question mark."""
    try:
        text.encode()
    except UnicodeEncodeError:
        return text.encode(errors="replace").decode()
    return text


def _normalise(event: Event) -> Event:
    """Give Security 4688 the field names Sysmon uses, so one rule covers both."""
    event.host, event.channel, event.time = sound(event.host), sound(event.channel), sound(event.time)
    # Field names repeat in every event: keeping one copy of each saves much of a large log's memory.
    d = event.data = {sys.intern(sound(k)): sound(v) for k, v in event.data.items()}
    if event.channel == "Security" and event.event_id == 4688:
        for ours, theirs in (("Image", "NewProcessName"), ("ParentImage", "ParentProcessName"),
                             ("User", "SubjectUserName"), ("ProcessId", "NewProcessId")):
            if theirs in d:
                d.setdefault(ours, d[theirs])
    if event.channel == SYSMON and d.get("UtcTime"):
        event.time = d["UtcTime"]
    event.time = event.time.replace("T", " ").rstrip("Z")
    return event


def _number(value: Any) -> int:
    return int(_text(value) or 0)


def _fields(body: Any) -> dict[str, str]:
    return {k: _text(v) for k, v in body.items() if k != "#attributes"} if isinstance(body, dict) else {}


def _restore(channel: str, data: dict[str, str]) -> None:
    """Undo two rewrites Winlogbeat makes, which rules written for the original text would miss."""
    if channel == "Security" and (changes := data.get("AuditPolicyChanges")):
        for code, words in AUDIT_CHANGES:
            changes = changes.replace(words, code)
        data["AuditPolicyChanges"] = changes
    if channel == "Windows PowerShell" and "param1" in data:
        data.setdefault("Data", " ".join(data[k] for k in ("param1", "param2", "param3") if k in data))


def _from_json(doc: dict[str, Any], number: int) -> Event:
    """The evtx library's nested form, Winlogbeat's (old and current) or a flat record (Mordor, NXLog)."""
    if isinstance(doc.get("_source"), dict):  # as exported from Elasticsearch
        doc = doc["_source"]
    if "Event" in doc:
        node = doc["Event"]
        system = node.get("System", {})
        body = node.get("EventData") or node.get("UserData") or {}
        data = _fields(body)
        if node.get("EventData") is None:  # UserData nests the named values one level down
            for value in list(body.values()) if isinstance(body, dict) else []:
                if isinstance(value, dict):
                    data.update(_fields(value))
        created = (system.get("TimeCreated") or {}).get("#attributes", {})
        provider = (system.get("Provider") or {}).get("#attributes", {}).get("Name")
        if provider:
            data.setdefault("Provider_Name", str(provider))
        return _normalise(Event(
            number, _number(system.get("EventID")), _text(created.get("SystemTime")),
            _text(system.get("Computer")), _text(system.get("Channel")), data))
    log = doc.get("winlog")
    if isinstance(log, dict):
        data = _fields(log.get("event_data"))
        data.update(_fields(log.get("user_data")))
        if log.get("provider_name"):
            data.setdefault("Provider_Name", str(log["provider_name"]))
        _restore(_text(log.get("channel")), data)
        return _normalise(Event(
            int(log.get("record_id") or number),
            _number(log.get("event_id") or (doc.get("event") or {}).get("code")),
            _text(doc.get("@timestamp")), _text(log.get("computer_name")), _text(log.get("channel")), data))
    if "LogName" in doc and "Id" in doc:
        raise EventError("this is Get-WinEvent output, which has no field names; export with "
                         "wevtutil qe <log> /f:xml instead")
    data = {k: _text(v) for k, v in doc.items() if k != "event_data"}
    data.update(_fields(doc.get("event_data")))
    if data.get("SourceName") or data.get("source_name"):  # what NXLog and Winlogbeat call the provider
        data.setdefault("Provider_Name", data.get("SourceName") or data["source_name"])
    return _normalise(Event(
        int(doc.get("RecordNumber") or doc.get("record_number") or number),
        _number(doc.get("EventID") or doc.get("event_id")),
        data.get("UtcTime") or data.get("TimeCreated") or data.get("@timestamp") or data.get("EventTime", ""),
        data.get("Hostname") or data.get("Computer") or data.get("computer_name", ""),
        data.get("Channel") or data.get("log_name", ""), data))


def _limit(events: list[Event]) -> None:
    if len(events) > MAX_EVENTS:
        raise EventError(f"more than {MAX_EVENTS} events; export a shorter period")


def _from_evtx(raw: bytes) -> Log:
    events = Log()
    try:
        for record in PyEvtxParser(io.BytesIO(raw)).records_json():
            events.append(_from_json(json.loads(record["data"]), int(record["event_record_id"])))
            _limit(events)
    except EventError:
        raise
    except Exception as error:
        # One bad block must not hide everything before it: attackers and crashes both leave those.
        if not events:
            raise EventError("not a readable EVTX file") from error
        events.damaged = True
    return events


def _clean(text: str) -> str:
    def reference(found: re.Match[str]) -> str:
        value = found[1]
        code = int(value[1:], 16) if value.startswith("x") else int(value)
        allowed = code in (9, 10, 13) or 32 <= code < 0xD800 or 0xE000 <= code < 0xFFFE or 0x10000 <= code <= 0x10FFFF
        return found[0] if allowed else ""

    return CHAR_REFERENCE.sub(reference, BAD_CHARS.sub("", text))


def _elements(body: str) -> tuple[list[Element], bool]:
    """Every <Event> element, and whether some of the file had to be left out."""
    if not body.startswith(("<Events", "<?xml")):
        body = f"<Events>{body}</Events>"
    try:
        return list(ElementTree.fromstring(body).iter(f"{NS}Event")), False
    except Exception:
        pass
    # A cut-off or partly broken export: keep each event that is whole.
    found = []
    for piece in body.split("</Event>")[:-1]:
        start = max(piece.rfind("<Event "), piece.rfind("<Event>"))
        if start >= 0:
            try:
                found.append(ElementTree.fromstring(piece[start:] + "</Event>"))
            except Exception:
                continue
    if not found:
        raise EventError("not valid event XML")
    return found, True


def _from_xml(text: str) -> Log:
    """Output of `wevtutil qe ... /f:xml`, with or without an <Events> wrapper."""

    def find(node: Element, name: str) -> str:
        child = node.find(f"{NS}{name}")
        return (child.text or "") if child is not None else ""

    nodes, damaged = _elements(_clean(text).strip())
    events = Log()
    events.damaged = damaged
    for node in nodes:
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
        _limit(events)
    return events


def _record_per_line(raw: bytes) -> bool:
    """Whether the first line is a whole record, so a large file can be read a line at a time."""
    head = raw[:1_000_000].removeprefix(b"\xef\xbb\xbf").lstrip()
    if not head.startswith(b"{"):
        return False
    try:
        json.loads(head.split(b"\n", 1)[0])
    except (ValueError, RecursionError):
        return False
    return True


def _lines(raw: bytes, bad: list[int]) -> Iterator[tuple[int, Any]]:
    # One line at a time: decoding the whole file at once can take four times its size in memory.
    for number, line in enumerate(io.BytesIO(raw), start=1):
        if not line.strip():
            continue
        try:
            yield number, json.loads(_decode(line))
        except (ValueError, RecursionError):
            bad.append(number)


def _blocks(text: str, bad: list[int]) -> Iterator[tuple[int, Any]]:
    """Pretty-printed records one after another, as evtx_dump writes them."""
    decoder = json.JSONDecoder()
    for number, found in enumerate(RECORD_START.finditer(text), start=1):
        try:
            yield number, decoder.raw_decode(text, found.start())[0]
        except (ValueError, RecursionError):
            bad.append(number)


def _document(text: str, bad: list[int]) -> Iterator[tuple[int, Any]]:
    try:
        whole = json.loads(text)
    except (ValueError, RecursionError):
        if RECORD_START.search(text):
            yield from _blocks(text, bad)
        else:
            yield from _lines(text.encode(errors="replace"), bad)
    else:
        yield from enumerate(whole if isinstance(whole, list) else [whole], start=1)


def _from_records(records: Iterator[tuple[int, Any]], bad: list[int]) -> Log:
    """`bad` collects the numbers of the records that could not be read, including by the caller."""
    events = Log()
    for number, record in records:
        try:
            events.append(_from_json(record, number))
        except EventError:
            raise
        except (ValueError, TypeError, AttributeError, RecursionError):
            bad.append(number)
        _limit(events)
    if not any(e.event_id or e.channel for e in events):
        raise EventError(f"line {min(bad)} is not a Windows event" if bad else "no Windows events found")
    events.damaged = bool(bad)
    return events


def _unpack(raw: bytes) -> bytes:
    """The log inside a .gz file or a .zip that holds one file."""
    try:
        if raw.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as handle:
                data = handle.read(MAX_UNPACKED + 1)
        elif raw.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                names = [i.filename for i in archive.infolist()
                         if not i.is_dir() and not i.filename.startswith("__MACOSX/")]
                if len(names) != 1:
                    raise EventError(f"the zip holds {len(names)} files; upload one log at a time")
                with archive.open(names[0]) as handle:
                    data = handle.read(MAX_UNPACKED + 1)
        else:
            return raw
    except EventError:
        raise
    except Exception as error:  # damaged, encrypted or an unusual compression method
        raise EventError("could not unpack this compressed file") from error
    if len(data) > MAX_UNPACKED:
        raise EventError("too large once unpacked; export a shorter period")
    return data


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    except UnicodeDecodeError as error:
        # Redirecting wevtutil in a Command Prompt writes the machine's own code page.
        if raw.lstrip()[:1] in (b"<", b"{", b"["):
            return raw.decode("cp1252", errors="replace")
        raise EventError("not an EVTX, XML or JSON event file") from error


def load(raw: bytes) -> Log:
    raw = _unpack(raw)
    bad: list[int] = []
    if raw.startswith(b"ElfFile"):
        events = _from_evtx(raw)
    elif _record_per_line(raw):
        events = _from_records(_lines(raw, bad), bad)
    else:
        text = _decode(raw).lstrip()
        json_like = text.startswith(("{", "[", "Record "))
        events = _from_records(_document(text, bad), bad) if json_like else _from_xml(text)
    if not events:
        raise EventError("no events found")
    log = Log(sorted(events, key=lambda e: (e.time, e.record)))
    log.damaged = events.damaged
    return log


def load_file(path: Path) -> Log:
    return load(path.read_bytes())
