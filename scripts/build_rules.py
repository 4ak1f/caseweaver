"""Pack the Windows rules from a SigmaHQ checkout: python scripts/build_rules.py path/to/sigma"""

import gzip
import json
import subprocess
import sys
from pathlib import Path

import yaml

from caseweaver.detect import PACK, RuleSet

root = Path(sys.argv[1])
keep = ("id", "title", "level", "description", "author", "tags", "logsource", "detection", "status")
documents = []
for folder in ("rules/windows", "rules-emerging-threats"):
    for path in sorted((root / folder).rglob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if doc.get("logsource", {}).get("product", "windows") != "windows":
            continue
        if doc.get("status") in ("deprecated", "unsupported") or doc.get("level") == "informational":
            continue
        documents.append({k: doc[k] for k in keep if k in doc})

with open(PACK, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as packed:
    packed.write(json.dumps(documents, separators=(",", ":"), default=str).encode())

commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], text=True).strip()
(PACK.parent / "NOTICE.md").write_text(
    f"`sigma.json.gz` is packed from https://github.com/SigmaHQ/sigma at commit {commit}.\n"
    "The rules are under the Detection Rule License 1.1 (https://github.com/SigmaHQ/Detection-Rule-License).\n"
    "Each rule keeps its author, which CaseWeaver shows with every match.\n", encoding="utf-8")
rules = RuleSet(documents)
print(f"{len(documents)} rules packed, {rules.loaded} usable, {len(rules.skipped)} unsupported")
for title, why in rules.skipped[:15]:
    print("  skipped:", title, "-", why)
