"""Pack the Windows rules: python scripts/build_rules.py path/to/sigma path/to/hayabusa-rules

SigmaHQ supplies the main set. Yamato Security's own Hayabusa rules add what Sigma leaves out, mostly
built-in Windows logs; those that fired more than 100 times on clean machines are left out.
"""

import gzip
import json
import subprocess
import sys
from pathlib import Path

import yaml

from caseweaver.detect import EXTRA, PACK, RuleSet

keep = ("id", "title", "level", "description", "author", "tags", "logsource", "detection", "status")
# Findings on 6,611,239 events of NextronSystems/evtx-baseline (docs/RESULTS.md).
NOISY = {"Raw Access Read": 12_314, "Process Ran With High Privilege": 7_673, "Proc Injection": 694,
         "Possible Hidden Service Created": 212}


def read(folder: Path) -> list[dict]:
    found = []
    for path in sorted(folder.rglob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not doc or "detection" not in doc:
                continue
            if doc.get("logsource", {}).get("product", "windows") != "windows":
                continue
            if doc.get("status") not in ("deprecated", "unsupported"):
                found.append({k: doc[k] for k in keep if k in doc})
    return found


def write(path: Path, documents: list[dict]) -> None:
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as packed:
        packed.write(json.dumps(documents, separators=(",", ":"), default=str).encode())
    rules = RuleSet(documents)
    print(f"{path.name}: {len(documents)} rules packed, {rules.loaded} usable, {len(rules.skipped)} unsupported")
    for title, why in rules.skipped[:15]:
        print("  skipped:", title, "-", why)


def commit(root: Path) -> str:
    return subprocess.check_output(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], text=True).strip()


def main(sigma: Path, hayabusa: Path) -> None:
    main_rules = [d for folder in ("rules/windows", "rules-emerging-threats") for d in read(sigma / folder)
                  if d.get("level") != "informational"]
    extra = []
    for doc in read(hayabusa / "hayabusa"):
        source = doc.get("logsource", {})
        if doc.get("level") not in ("medium", "high", "critical") or doc.get("title") in NOISY:
            continue
        if source.get("category"):  # a kind of event is narrower than the log it is written to
            source.pop("service", None)
        elif not source.get("service"):
            continue  # names no log, so there is nothing to try it on
        extra.append(doc)
    write(PACK, main_rules)
    write(EXTRA, extra)
    (PACK.parent / "NOTICE.md").write_text(
        f"`sigma.json.gz` is packed from https://github.com/SigmaHQ/sigma at commit {commit(sigma)}.\n"
        f"`hayabusa.json.gz` is packed from https://github.com/Yamato-Security/hayabusa-rules (its own rules, "
        f"medium and up) at commit {commit(hayabusa)}.\n"
        "Both sets are under the Detection Rule License 1.1 "
        "(https://github.com/SigmaHQ/Detection-Rule-License).\n"
        "Each rule keeps its author, which CaseWeaver shows with every match.\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
