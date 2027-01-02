"""Run each event past only the rules written for its kind."""

import gzip
import json
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import ahocorasick  # type: ignore[import-not-found]

from .events import SYSMON, Event
from .sigma import Rule, Unsupported, compile_rule

PACK = Path(__file__).parent / "data" / "sigma.json.gz"
EXTRA = PACK.with_name("hayabusa.json.gz")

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
    "Microsoft-Windows-AppLocker/EXE and DLL": "applocker",
    "Microsoft-Windows-AppLocker/MSI and Script": "applocker",
    "Microsoft-Windows-AppLocker/Packaged app-Deployment": "applocker",
    "Microsoft-Windows-AppLocker/Packaged app-Execution": "applocker",
    "Microsoft-Windows-AppModel-Runtime/Admin": "appmodel-runtime",
    "Microsoft-Windows-AppXDeploymentServer/Operational": "appxdeployment-server",
    "Microsoft-Windows-AppxPackaging/Operational": "appxpackaging-om",
    "Microsoft-Windows-CAPI2/Operational": "capi2",
    "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational":
        "certificateservicesclient-lifecycle-system",
    "Microsoft-Windows-CodeIntegrity/Operational": "codeintegrity-operational",
    "Microsoft-Windows-Diagnosis-Scripted/Operational": "diagnosis-scripted",
    "Microsoft-Windows-DNS Client Events/Operational": "dns-client",
    "DNS Server": "dns-server",
    "Microsoft-Windows-DNS-Server/Analytical": "dns-server-analytic",
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational": "driver-framework",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall": "firewall-as",
    "Microsoft-IIS-Configuration/Operational": "iis-configuration",
    "Microsoft-Windows-LDAP-Client/Debug": "ldap",
    "Microsoft-Windows-LSA/Operational": "lsa-server",
    "Microsoft-ServiceBus-Client/Operational": "microsoft-servicebus-client",
    "Microsoft-ServiceBus-Client/Admin": "microsoft-servicebus-client",
    "MSExchange Management": "msexchange-management",
    "Microsoft-Windows-NTLM/Operational": "ntlm",
    "OpenSSH/Operational": "openssh",
    "Microsoft-Windows-PrintService/Admin": "printservice-admin",
    "Microsoft-Windows-PrintService/Operational": "printservice-operational",
    "Microsoft-Windows-Security-Mitigations/Kernel Mode": "security-mitigations",
    "Microsoft-Windows-Security-Mitigations/User Mode": "security-mitigations",
    "Microsoft-Windows-Shell-Core/Operational": "shell-core",
    "Microsoft-Windows-SmbClient/Connectivity": "smbclient-connectivity",
    "Microsoft-Windows-SmbClient/Security": "smbclient-security",
    "Microsoft-Windows-SMBServer/Connectivity": "smbserver-connectivity",
}


@dataclass(frozen=True)
class Finding:
    rule: Rule
    event: Event


Index = tuple[list[Rule], set[int], dict[str, list[int]]]  # rules, those always tried, text -> rules


class RuleSet:
    def __init__(self, documents: list[dict[str, Any]]):
        self.by_source: dict[tuple[str, str], list[Rule]] = defaultdict(list)
        self._candidates: dict[tuple[tuple[str, str], str], Index] = {}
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
        texts = {text for rules in self.by_source.values() for rule in rules for text in rule.needs or ()}
        self._automaton = None
        if texts:
            automaton = ahocorasick.Automaton()
            for text in texts:
                automaton.add_word(text, text)
            automaton.make_automaton()
            self._automaton = automaton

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

    def _rules(self, source: tuple[str, str], event_id: str) -> Index:
        found = self._candidates.get((source, event_id))
        if found is None:
            rules = [r for r in self.by_source.get(source, ()) if r.event_ids is None or event_id in r.event_ids]
            always, wanted = set(), defaultdict(list)
            for position, rule in enumerate(rules):
                if rule.needs is None:
                    always.add(position)
                for text in rule.needs or ():
                    wanted[text].append(position)
            found = self._candidates[source, event_id] = (rules, always, dict(wanted))
        return found

    def _present(self, values: Iterable[str]) -> set[str]:
        """Which of all the strings any rule needs occur in these values, found in one pass."""
        if self._automaton is None:
            return set()
        return {text for _, text in self._automaton.iter("\0".join(values))}

    def candidates(self, source: tuple[str, str], event: Event, present: set[str] | None = None) -> list[Rule]:
        """The rules of one kind that could match this event."""
        rules, always, wanted = self._rules(source, str(event.event_id))
        if present is None:
            present = self._present(v.lower() for v in event.data.values())
        chosen = set(always)
        for text in present:
            chosen.update(wanted.get(text, ()))
        return [rules[i] for i in sorted(chosen)]

    def match(self, events: list[Event]) -> list[Finding]:
        found = []
        for event in events:
            sources = [*self._sources(event), ("", "")]  # a few rules name no log: any event may be theirs
            original = dict(event.data)
            original["EventID"] = str(event.event_id)
            original.setdefault("Channel", event.channel)
            original.setdefault("Computer", event.host)
            # Windows names some fields with spaces ("New Value"); the rules write them without.
            for name in [k for k in original if " " in k]:
                original.setdefault(name.replace(" ", ""), original[name])
            lowered = {k: v.lower() for k, v in original.items()}
            present = self._present(lowered.values())
            for source in sources:
                found += [Finding(r, event) for r in self.candidates(source, event, present)
                          if r.test(lowered, original)]
        return found


@lru_cache(maxsize=1)
def bundled() -> RuleSet:
    documents = []
    for pack in (PACK, EXTRA):
        with gzip.open(pack, "rt", encoding="utf-8") as handle:
            documents += json.load(handle)
    return RuleSet(documents)
