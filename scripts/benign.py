"""Count what the rules report on logs from clean machines, where every finding is a false alarm.

    python scripts/benign.py FOLDER [--out report.md]

Reads every .evtx below the folder in batches, so a very large log does not need to fit in memory.
"""

import argparse
import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from evtx import PyEvtxParser

from caseweaver.detect import bundled
from caseweaver.events import Event, _from_json

BATCH = 20_000
LEVELS = ("critical", "high", "medium", "low")


def batches(path: Path, unread: Counter[str]) -> Iterator[list[Event]]:
    batch: list[Event] = []
    try:
        for record in PyEvtxParser(str(path)).records_json():
            try:
                batch.append(_from_json(json.loads(record["data"]), int(record["event_record_id"])))
            except (ValueError, TypeError, AttributeError):
                unread["records"] += 1
            if len(batch) == BATCH:
                yield batch
                batch = []
    except RuntimeError:
        unread["damaged files"] += 1
    yield batch


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    rules = bundled()
    sets: dict[str, Counter[str]] = {}
    noisy: Counter[tuple[str, str]] = Counter()
    unread: Counter[str] = Counter()
    for path in sorted(args.folder.rglob("*.evtx")):
        counts = sets.setdefault(path.relative_to(args.folder).parts[0], Counter())
        counts["files"] += 1
        for batch in batches(path, unread):
            counts["events"] += len(batch)
            for finding in rules.match(batch):
                counts[finding.rule.level] += 1
                noisy[finding.rule.level, finding.rule.title] += 1
        print(f"{path.name}: {counts['events']:,} events so far", flush=True)

    total = sum(sets.values(), Counter())
    lines = ["| Machine | Files | Events | " + " | ".join(LEVELS) + " |", "|---" * (3 + len(LEVELS)) + "|"]
    for name, counts in [*sets.items(), ("All", total)]:
        lines.append(f"| {name} | {counts['files']} | {counts['events']:,} | "
                     + " | ".join(f"{counts[level]:,}" for level in LEVELS) + " |")
    serious = total["critical"] + total["high"]
    if total["events"]:
        lines += ["", f"High and critical findings per 10,000 events: {10_000 * serious / total['events']:.2f}. "
                      f"Unreadable records: {unread['records']}. Damaged files: {unread['damaged files']}."]
    lines += ["", "Noisiest rules:", "", "| Rule | Level | Findings |", "|---|---|---|"]
    lines += [f"| {title} | {level} | {n:,} |" for (level, title), n in noisy.most_common(20)]
    report = "\n".join(lines) + "\n"
    print(report)
    if args.out:
        args.out.write_text(report, encoding="utf-8")


if __name__ == "__main__":
    main()
