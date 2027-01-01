"""Weave findings into cases: one case for each process tree, with the processes that led to it."""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from hashlib import sha256

from .detect import Finding
from .events import SYSMON, Event

LEVELS = {"low": 1, "medium": 3, "high": 8, "critical": 20}
TACTICS = ("reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
           "lateral-movement",
           "collection", "command-and-control", "exfiltration", "impact")
MAX_NODES = 60


@dataclass
class Process:
    id: str
    image: str
    command: str = ""
    user: str = ""
    host: str = ""
    time: str = ""
    parent: str = ""


@dataclass
class Case:
    id: str
    title: str
    host: str
    severity: str
    score: int
    start: str
    end: str
    tactics: list[str]
    techniques: list[str]
    processes: list[Process] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _guid(event: Event) -> str:
    return event.get("ProcessGuid") or event.get("SourceProcessGuid") or event.get("SourceProcessGUID")


def process_of(event: Event) -> str:
    """The process an event belongs to: Sysmon's GUID, or host and process id for the other logs."""
    guid = _guid(event)
    if guid.strip("{}0-"):
        return guid
    pid = event.get("NewProcessId") or event.get("ProcessId") or event.get("SourceProcessId")
    return f"{event.host}:{pid}" if pid else ""


def _processes(events: list[Event]) -> dict[str, Process]:
    known: dict[str, Process] = {}
    for e in events:
        key = process_of(e)
        if not key:
            continue
        created = (e.channel == SYSMON and e.event_id == 1) or (e.channel == "Security" and e.event_id == 4688)
        if created:
            parent = e.get("ParentProcessGuid")
            if not parent and e.get("ProcessId") and e.channel == "Security":
                parent = f"{e.host}:{e.get('ProcessId')}"  # in 4688, ProcessId is the creator
            known[key] = Process(key, e.get("Image"), e.get("CommandLine"), e.get("User"), e.host, e.time,
                                 parent)
            if parent and parent not in known and e.get("ParentImage"):
                known[parent] = Process(parent, e.get("ParentImage"), e.get("ParentCommandLine"), host=e.host)
        else:
            image = e.get("Image") or e.get("SourceImage")
            if image and key not in known:
                known[key] = Process(key, image, user=e.get("User"), host=e.host, time=e.time)
    return known


def _name(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def build(events: list[Event], findings: list[Finding]) -> list[Case]:
    processes = _processes(events)

    def chain(key: str) -> list[str]:
        seen: list[str] = []
        while key in processes and key not in seen:
            seen.append(key)
            key = processes[key].parent
        return seen

    # Processes every machine runs: joining cases through them would merge unrelated activity.
    hubs = {"explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe", "smss.exe",
            "userinit.exe", "wmiprvse.exe", "system"}

    def root(key: str) -> str:
        line = chain(key)
        if not line:
            return key
        top = line[0]
        for ancestor in line[1:]:
            if _name(processes[ancestor].image).lower() in hubs:
                break
            top = ancestor
        return top

    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        key = process_of(f.event)
        # With no process to hang it on, group by machine and hour.
        groups[root(key) if key else f"{f.event.host}|{f.event.time[:13]}"].append(f)

    cases = []
    for key, found in groups.items():
        found.sort(key=lambda f: (f.event.time, f.event.record))
        wanted: dict[str, Process] = {}
        for f in found:
            for ancestor in chain(process_of(f.event)):
                if len(wanted) < MAX_NODES:
                    wanted[ancestor] = processes[ancestor]
        rules = {f.rule.id: f.rule for f in found}
        # Each rule counts once, so one noisy rule cannot outrank a varied chain.
        score = sum(LEVELS.get(r.level, 1) for r in rules.values())
        top = max(rules.values(), key=lambda r: LEVELS.get(r.level, 1))
        tactics = sorted({t for r in rules.values() for t in r.tactics if t in TACTICS}, key=TACTICS.index)
        host = found[0].event.host
        cases.append(Case(
            sha256(f"{host}|{key}|{found[0].event.time}".encode()).hexdigest()[:12],
            top.title, host, top.level, score, found[0].event.time, found[-1].event.time, tactics,
            sorted({t for r in rules.values() for t in r.techniques}),
            sorted(wanted.values(), key=lambda p: p.time), found))
    return sorted(cases, key=lambda c: (-c.score, c.start))
