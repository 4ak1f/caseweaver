"""Measure detection on public attack recordings. Neither set is committed here.

python scripts/evaluate.py path/to/EVTX-ATTACK-SAMPLES path/to/Security-Datasets
"""

import sys
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path

import yaml

from caseweaver.case import LEVELS, build
from caseweaver.detect import bundled
from caseweaver.events import Event, EventError, load, load_file

rules = bundled()


def evtx(root: Path) -> Iterator[tuple[set[str], list[Event] | None]]:
    for path in sorted(root.rglob("*.evtx")):
        tactic = path.relative_to(root).parts[0].lower().replace(" ", "-")
        try:
            yield {tactic}, load_file(path)
        except EventError:
            yield {tactic}, None


def mordor(root: Path) -> Iterator[tuple[set[str], list[Event] | None]]:
    base = root / "datasets" / "atomic"
    for meta in sorted((base / "_metadata").glob("SDWIN-*.yaml")):
        doc = yaml.safe_load(meta.read_text(encoding="utf-8"))
        labels = {str(m.get("technique")) for m in doc.get("attack_mappings") or []}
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
                            yield labels, load(packed.read(name))
                        except EventError:
                            yield labels, None


def run(title: str, samples: Iterator[tuple[set[str], list[Event] | None]], by: str) -> None:
    files = unread = events = 0
    floors = {"low": [0, 0, 0], "medium": [0, 0, 0], "high": [0, 0, 0]}  # flagged, right label, cases
    labelled = 0
    known = {"execution", "persistence", "privilege-escalation", "defense-evasion", "credential-access",
             "discovery", "lateral-movement", "command-and-control", "collection"}
    for labels, data in samples:
        if data is None:
            unread += 1
            continue
        files += 1
        events += len(data)
        scored = by == "technique" or bool(labels & known)
        labelled += scored
        findings = rules.match(data)
        for floor, counts in floors.items():
            kept = [f for f in findings if LEVELS.get(f.rule.level, 1) >= LEVELS[floor]]
            counts[0] += bool(kept)
            if by == "tactic":
                # ATT&CK has since split defence evasion in two; the older folder names have not.
                renamed = {"stealth": "defense-evasion", "defense-impairment": "defense-evasion"}
                right = any(labels & {renamed.get(t, t) for t in f.rule.tactics} for f in kept)
            else:
                right = any(t.split(".")[0] in labels for f in kept for t in f.rule.techniques)
            counts[1] += right and scored
            counts[2] += len(build(data, kept))
    print(f"\n{title}: {files} recordings, {events} events, {unread} unreadable, {labelled} with a {by} label")
    for floor, (flagged, right, cases) in floors.items():
        print(f"  {floor:>6} and up: something found {flagged}/{files} ({flagged / files:.0%}), "
              f"right {by} {right}/{labelled} ({right / labelled:.0%}), {cases} cases")


started = time.time()
run("EVTX-ATTACK-SAMPLES", evtx(Path(sys.argv[1])), "tactic")
run("Security-Datasets atomic Windows", mordor(Path(sys.argv[2])), "technique")
print(f"\n{time.time() - started:.0f}s")
