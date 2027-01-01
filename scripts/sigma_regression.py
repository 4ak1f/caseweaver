"""Run SigmaHQ's own regression logs and check that the rule each one was recorded for still fires.

    python scripts/sigma_regression.py path/to/sigma
"""

import sys
from collections import Counter
from pathlib import Path

import yaml

from caseweaver.detect import bundled
from caseweaver.events import EventError, load


def main() -> None:
    root, rules = Path(sys.argv[1]), bundled()
    packed = {rule.id for group in rules.by_source.values() for rule in group}
    counts: Counter[str] = Counter()
    for info in sorted((root / "regression_data").rglob("info.yml")):
        doc = yaml.safe_load(info.read_text(encoding="utf-8"))
        wanted = {m["id"] for m in doc.get("rule_metadata", [])}
        for test in doc.get("regression_tests_info", []):
            log = root / test.get("path", "")
            if test.get("type") != "evtx" or not log.is_file():
                continue
            if not wanted & packed:
                counts["for a rule that is not packed"] += 1
                continue
            try:
                fired = wanted & {f.rule.id for f in rules.match(load(log.read_bytes()))}
            except EventError as error:
                fired = set()
                print(f"unreadable {log.relative_to(root)}: {error}")
            counts["fired" if fired else "missed"] += 1
            if not fired:
                print(f"missed {log.relative_to(root)}")
    print(", ".join(f"{name}: {n}" for name, n in counts.most_common()))
    sys.exit(1 if not counts["fired"] else 0)


if __name__ == "__main__":
    main()
