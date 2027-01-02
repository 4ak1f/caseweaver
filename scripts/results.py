"""Measure CaseWeaver on six public log collections. No logs are committed here.

python scripts/results.py DIR_WITH_THE_CHECKOUTS docs/results.json
"""

import json
import re
import sys
import time
import zipfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import yaml

from caseweaver.case import LEVELS, build
from caseweaver.detect import bundled
from caseweaver.events import Event, EventError, load, load_file

rules = bundled()
TACTICS = {
    "TA0001": "initial-access", "TA0002": "execution", "TA0003": "persistence",
    "TA0004": "privilege-escalation", "TA0005": "defense-evasion", "TA0006": "credential-access",
    "TA0007": "discovery", "TA0008": "lateral-movement", "TA0009": "collection",
    "TA0011": "command-and-control", "TA0040": "impact",
}
# ATT&CK has since split defence evasion in two; the older folder names have not.
RENAMED = {"stealth": "defense-evasion", "defense-impairment": "defense-evasion"}
Sample = tuple[str, set[str], set[str], list[Event] | None]  # name, tactics, techniques, events


def read(path: Path) -> list[Event] | None:
    try:
        return load_file(path)
    except EventError:
        return None


def folders(root: Path) -> Iterator[Sample]:
    """EVTX-ATTACK-SAMPLES: the top folder is the tactic."""
    for path in sorted(root.rglob("*.evtx")):
        tactic = path.relative_to(root).parts[0].lower().replace(" ", "-")
        tactics = {tactic} if tactic in TACTICS.values() else set()
        yield str(path.relative_to(root)), tactics, set(), read(path)


def attack_ids(root: Path) -> Iterator[Sample]:
    """EVTX-to-MITRE-Attack: folders carry TA and T numbers."""
    for path in sorted(root.rglob("*.evtx")):
        where = str(path.relative_to(root))
        tactics = {TACTICS[t] for t in re.findall(r"TA00\d\d", where) if t in TACTICS}
        yield where, tactics, set(re.findall(r"(?<![A-Z])T\d{4}", where)), read(path)


def plain(root: Path) -> Iterator[Sample]:
    for path in sorted(root.rglob("*.evtx")):
        yield str(path.relative_to(root)), set(), set(), read(path)


def mordor(root: Path) -> Iterator[Sample]:
    base = root / "datasets" / "atomic"
    for meta in sorted((base / "_metadata").glob("SDWIN-*.yaml")):
        doc = yaml.safe_load(meta.read_text(encoding="utf-8"))
        maps = doc.get("attack_mappings") or []
        techniques = {str(m.get("technique")) for m in maps}
        tactics = {TACTICS[t] for m in maps for t in m.get("tactics") or [] if t in TACTICS}
        for entry in doc.get("files") or []:
            if str(entry.get("type", "")).lower() != "host":
                continue
            archive = base / entry["link"].split("/datasets/atomic/")[-1]
            if archive.suffix != ".zip" or not archive.exists():
                continue
            with zipfile.ZipFile(archive) as packed:
                for name in packed.namelist():
                    if name.endswith(".json") and not name.split("/")[-1].startswith("._"):
                        try:
                            events = load(packed.read(name))
                        except EventError:
                            events = None
                        yield f"{meta.stem}/{name}", tactics, techniques, events


def measure(samples: Iterator[Sample]) -> dict:
    total: Counter = Counter()
    misses = []
    started = time.perf_counter()
    for name, tactics, techniques, events in samples:
        if events is None:
            total["unread"] += 1
            continue
        total["files"] += 1
        total["events"] += len(events)
        findings = rules.match(events)
        for floor in ("low", "medium", "high"):
            total[f"flagged_{floor}"] += any(LEVELS.get(f.rule.level, 1) >= LEVELS[floor] for f in findings)
        kept = [f for f in findings if LEVELS.get(f.rule.level, 1) >= LEVELS["medium"]]
        cases = build(events, kept)
        total["cases"] += len(cases)
        got_tactics = {RENAMED.get(t, t) for f in kept for t in f.rule.tactics}
        got_techniques = {t.split(".")[0] for f in kept for t in f.rule.techniques}
        if tactics:
            total["tactic_of"] += 1
            total["tactic_right"] += bool(tactics & got_tactics)
        if techniques:
            total["technique_of"] += 1
            total["technique_right"] += bool(techniques & got_techniques)
        if not kept:
            kinds = Counter((e.channel, e.event_id) for e in events)
            common = [f"{channel}:{number}" for (channel, number), _ in kinds.most_common(4)]
            misses.append({"file": name, "events": len(events), "kinds": common})
    return dict(total) | {"seconds": round(time.perf_counter() - started, 1), "misses": misses}


if __name__ == "__main__":
    root = Path(sys.argv[1])
    sets = {
        "EVTX-ATTACK-SAMPLES": folders(root / "EVTX-ATTACK-SAMPLES"),
        "Security-Datasets": mordor(root / "Security-Datasets"),
        "EVTX-to-MITRE-Attack": attack_ids(root / "EVTX-to-MITRE-Attack"),
        "Yamato": plain(root / "hayabusa-sample-evtx" / "YamatoSecurity"),
        "DeepBlueCLI": plain(root / "DeepBlueCLI"),
        "Parser samples": plain(root / "evtx" / "samples"),
    }
    out = {}
    for title, samples in sets.items():
        out[title] = measure(samples)
        print(title, {k: v for k, v in out[title].items() if k != "misses"}, flush=True)
    Path(sys.argv[2]).write_text(json.dumps(out, indent=1), encoding="utf-8")
