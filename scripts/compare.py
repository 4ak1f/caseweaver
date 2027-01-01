"""Compare CaseWeaver with Zircolite, recording by recording, at medium severity and up.

    zircolite -e LOGS -r rules_windows_merged.json -c config.yaml -o zircolite.json
    python scripts/compare.py LOGS zircolite.json
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

from caseweaver.case import LEVELS
from caseweaver.detect import bundled
from caseweaver.events import EventError, load_file

rules = bundled()
ours: dict[str, set[str]] = {}
for path in sorted(Path(sys.argv[1]).rglob("*.evtx")):
    try:
        events = load_file(path)
    except EventError:
        continue
    ours[path.name] = {f.rule.title for f in rules.match(events) if LEVELS.get(f.rule.level, 1) >= LEVELS["medium"]}

theirs: dict[str, set[str]] = defaultdict(set)
for detection in json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")):
    if LEVELS.get(detection.get("rule_level"), 1) >= LEVELS["medium"]:
        for match in detection["matches"]:
            theirs[Path(match.get("OriginalLogfile", "")).name].add(detection["title"])

both = [f for f in ours if ours[f] and theirs.get(f)]
only_ours = [f for f in ours if ours[f] and not theirs.get(f)]
only_theirs = [f for f in ours if theirs.get(f) and not ours[f]]
print(f"{len(ours)} recordings. Flagged by both: {len(both)}, only CaseWeaver: {len(only_ours)}, "
      f"only Zircolite: {len(only_theirs)}")
for name in only_theirs:
    print(f"  missed {name}: {', '.join(sorted(theirs[name]))}")
