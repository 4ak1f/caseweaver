"""Load Sysmon events from the XML that `wevtutil qe ... /f:xml` produces."""

from dataclasses import dataclass, field

from defusedxml import ElementTree

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class EventError(ValueError):
    """The export could not be parsed."""


@dataclass(frozen=True)
class Event:
    record: int
    event_id: int
    time: str
    host: str
    data: dict[str, str] = field(default_factory=dict)

    def get(self, name: str) -> str:
        return self.data.get(name, "")


def load(text: str) -> list[Event]:
    """Accept one <Events> document or a bare run of <Event> elements."""
    body = text.lstrip("\ufeff").strip()
    if not body.startswith(("<Events", "<?xml")):
        body = f"<Events>{body}</Events>"
    try:
        root = ElementTree.fromstring(body)
    except Exception as error:
        raise EventError("not valid Sysmon XML") from error
    events = []
    for node in root.iter(f"{NS}Event"):
        system = node.find(f"{NS}System")
        if system is None:
            raise EventError("event without a System block")
        created = system.find(f"{NS}TimeCreated")
        data = {d.get("Name", ""): d.text or "" for d in node.iter(f"{NS}Data")}
        events.append(
            Event(
                int(system.findtext(f"{NS}EventRecordID", "0")),
                int(system.findtext(f"{NS}EventID", "0")),
                data.get("UtcTime") or (created.get("SystemTime", "") if created is not None else ""),
                system.findtext(f"{NS}Computer", ""),
                data,
            )
        )
    if not events:
        raise EventError("no events found")
    return sorted(events, key=lambda e: (e.time, e.record))
