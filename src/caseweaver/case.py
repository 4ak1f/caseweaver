"""Group findings by process tree, so related steps form one incident."""

from dataclasses import dataclass

from .events import Event
from .rules import RULES, Rule


@dataclass(frozen=True)
class Finding:
    rule: Rule
    event: Event


@dataclass(frozen=True)
class Incident:
    root: str
    findings: tuple[Finding, ...]

    @property
    def techniques(self) -> list[str]:
        return sorted({f.rule.technique for f in self.findings})


def _guid(event: Event) -> str:
    return event.get("ProcessGuid") or event.get("SourceProcessGuid")


def build(events: list[Event]) -> list[Incident]:
    parents = {
        e.get("ProcessGuid"): e.get("ParentProcessGuid")
        for e in events
        if e.event_id == 1 and e.get("ProcessGuid")
    }
    created = {e.get("ProcessGuid"): e for e in events if e.event_id == 1}

    def root_of(guid: str) -> str:
        seen = set()
        while parents.get(guid) in parents and guid not in seen:
            seen.add(guid)
            guid = parents[guid]
        return guid

    groups: dict[str, list[Finding]] = {}
    for event in events:
        for rule in RULES:
            if rule.test(event):
                key = root_of(_guid(event)) or f"record-{event.record}"
                groups.setdefault(key, []).append(Finding(rule, event))

    def name(key: str) -> str:
        event = created.get(key)
        return f"{event.get('Image')} on {event.host}" if event else key

    return [Incident(name(key), tuple(found)) for key, found in groups.items()]
