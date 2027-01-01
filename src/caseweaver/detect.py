"""Run each event past only the rules written for its kind."""

import gzip
import json
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from .events import SYSMON, Event
from .sigma import Rule, Unsupported, compile_rule

PACK = Path(__file__).parent / "data" / "sigma.json.gz"

SYSMON_CATEGORIES = {
    1: ("process_creation",), 2: ("file_change",), 3: ("network_connection",), 6: ("driver_load",),
    7: ("image_load",), 8: ("create_remote_thread",), 9: ("raw_access_thread",), 10: ("process_access",),
    11: ("file_event",), 12: ("registry_add", "registry_delete", "registry_event"),
    13: ("registry_set", "registry_event"), 14: ("registry_rename", "registry_event"),
    15: ("create_stream_hash",), 17: ("pipe_created",), 18: ("pipe_created",), 19: ("wmi_event",),
    20: ("wmi_event",), 21: ("wmi_event",), 22: ("dns_query",), 23: ("file_delete",), 25: ("process_tampering",),
    26: ("file_delete",),
}
SERVICES = {
    "Security": "security", "System": "system", "Application": "application", SYSMON: "sysmon",
    "Microsoft-Windows-PowerShell/Operational": "powershell", "Windows PowerShell": "powershell-classic",
    "Microsoft-Windows-TaskScheduler/Operational": "taskscheduler",
    "Microsoft-Windows-WMI-Activity/Operational": "wmi",
    "Microsoft-Windows-Windows Defender/Operational": "windefend",
    "Microsoft-Windows-Bits-Client/Operational": "bits-client",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": "terminalservices-localsessionmanager",
}


@dataclass(frozen=True)
class Finding:
    rule: Rule
    event: Event


class RuleSet:
    def __init__(self, documents: list[dict[str, Any]]):
        self.by_source: dict[tuple[str, str], list[Rule]] = defaultdict(list)
        self.loaded = 0
        self.skipped: list[tuple[str, str]] = []
        for doc in documents:
            try:
                rule = compile_rule(doc)
            except Unsupported as error:
                self.skipped.append((str(doc.get("title")), str(error)))
                continue
            self.by_source[rule.logsource].append(rule)
            self.loaded += 1

    def _sources(self, event: Event) -> list[tuple[str, str]]:
        sources = []
        service = SERVICES.get(event.channel)
        if service:
            sources.append(("", service))
        if event.channel == SYSMON:
            sources += [(c, "") for c in SYSMON_CATEGORIES.get(event.event_id, ())]
        elif event.channel == "Security" and event.event_id == 4688:
            sources.append(("process_creation", ""))
        elif service == "powershell":
            sources += {4103: [("ps_module", "")], 4104: [("ps_script", "")]}.get(event.event_id, [])
        elif service == "powershell-classic":
            sources += {400: [("ps_classic_start", "")], 600: [("ps_classic_provider_start", "")]}.get(
                event.event_id, [])
        return sources

    def match(self, events: list[Event]) -> list[Finding]:
        found = []
        for event in events:
            sources = self._sources(event)
            if not sources:
                continue
            original = dict(event.data)
            original["EventID"] = str(event.event_id)
            original.setdefault("Channel", event.channel)
            original.setdefault("Computer", event.host)
            lowered = {k: v.lower() for k, v in original.items()}
            for source in sources:
                found += [Finding(r, event) for r in self.by_source.get(source, ()) if r.test(lowered, original)]
        return found


@lru_cache(maxsize=1)
def bundled() -> RuleSet:
    with gzip.open(PACK, "rt", encoding="utf-8") as handle:
        return RuleSet(json.load(handle))
