"""Check that a log read from EVTX and the same log as Winlogbeat wrote it give the same findings.

    python scripts/winlogbeat.py path/to/beats/x-pack/winlogbeat/module

The pairs are Elastic's own test data: `name.evtx` beside `name.evtx.golden.json`.
"""

import sys
from pathlib import Path

from caseweaver.detect import bundled
from caseweaver.events import EventError, load


def findings(raw: bytes) -> tuple[int, set[tuple[str, int]]]:
    events = load(raw)
    return len(events), {(f.rule.title, f.event.time[:19]) for f in bundled().match(events)}


def main() -> None:
    same = different = unreadable = events = matches = 0
    for golden in sorted(Path(sys.argv[1]).rglob("*.evtx.golden.json")):
        original = golden.with_name(golden.name.removesuffix(".golden.json"))
        if not original.is_file():
            continue
        try:
            ours, expected = findings(original.read_bytes())
            theirs, got = findings(golden.read_bytes())
        except EventError as error:
            unreadable += 1
            print(f"unreadable {golden.name}: {error}")
            continue
        events += theirs
        matches += len(expected)
        if got == expected:
            same += 1
        else:
            different += 1
            print(f"different {golden.name}: events {ours}/{theirs}, only EVTX {sorted(expected - got)[:3]}, "
                  f"only Winlogbeat {sorted(got - expected)[:3]}")
    print(f"{same + different + unreadable} pairs: {same} identical, {different} different, {unreadable} unreadable; "
          f"{events} Winlogbeat events, {matches} findings in the EVTX originals")
    sys.exit(1 if unreadable or same == 0 else 0)


if __name__ == "__main__":
    main()
