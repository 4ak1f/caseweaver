"""Give CaseWeaver every event log in a folder and record what happens to each.

    python scripts/corpus.py FOLDER [FOLDER ...] [--out results.json]

Reads .evtx, .xml, .json and .jsonl files, including those inside .zip and .tar.gz archives. Each log is
analysed in its own process with a time and memory limit: load, match the bundled rules, build cases and
write the report. It may be read, or refused with a reason. A crash, hang or running out of memory is a
failure and makes the exit status 1. Linux and macOS only.
"""

import argparse
import json
import multiprocessing
import resource
import sys
import tarfile
import time
import zipfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from caseweaver.case import build
from caseweaver.detect import bundled
from caseweaver.events import EventError, load
from caseweaver.report import render
from caseweaver.store import _body

KINDS = (".evtx", ".xml", ".json", ".jsonl")
MAX_BYTES = 100 * 1024 * 1024  # what the web screen accepts
SECONDS = 180
MEMORY = 3 * 1024**3


def logs(root: Path) -> Iterator[tuple[str, bytes | None]]:
    """(name, contents) of every log; contents is None when it is over the size limit."""
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        name, lower = str(path.relative_to(root)), path.name.lower()
        try:
            if lower.endswith(".zip"):
                with zipfile.ZipFile(path) as archive:
                    for item in archive.infolist():
                        if item.filename.lower().endswith(KINDS) and not item.filename.startswith("__MACOSX/"):
                            big = item.file_size > MAX_BYTES
                            yield f"{name}:{item.filename}", None if big else archive.read(item)
            elif lower.endswith((".tar.gz", ".tgz")):
                with tarfile.open(path) as bundle:
                    for member in bundle:
                        if member.isfile() and member.name.lower().endswith(KINDS):
                            handle = None if member.size > MAX_BYTES else bundle.extractfile(member)
                            yield f"{name}:{member.name}", handle.read() if handle else None
            elif lower.endswith(KINDS):
                yield name, None if path.stat().st_size > MAX_BYTES else path.read_bytes()
        except (OSError, zipfile.BadZipFile, tarfile.TarError, RuntimeError, NotImplementedError) as error:
            print(f"cannot open {name}: {error}", file=sys.stderr)


def _analyse(name: str, raw: bytes, send: Any) -> None:
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    try:
        try:
            events = load(raw)
        except EventError as error:
            send.send(("refused", {"why": str(error)}))
            return
        cases = build(events, bundled().match(events))
        for case in cases:
            render(_body(case) | {"title": case.title, "severity": case.severity, "status": "new",
                                  "start": case.start, "end": case.end, "source": name,
                                  "techniques": case.techniques}, [])
        send.send(("read", {
            "events": len(events), "cases": len(cases), "damaged": events.damaged,
            "unknown": sum(1 for e in events if not e.event_id),
        }))
    except BaseException as error:  # exactly what this script is looking for
        send.send(("crash", {"why": f"{type(error).__name__}: {error}"[:200]}))


def one(name: str, raw: bytes | None) -> dict[str, Any]:
    if raw is None:
        return {"file": name, "outcome": "refused", "why": "over 100 MB", "seconds": 0.0}
    context = multiprocessing.get_context("fork")
    receive, send = context.Pipe(duplex=False)
    child = context.Process(target=_analyse, args=(name, raw, send))
    started = time.perf_counter()
    child.start()
    send.close()
    if receive.poll(SECONDS):
        try:
            outcome, detail = receive.recv()
        except EOFError:
            child.join()
            outcome, detail = "crash", {"why": f"process died with code {child.exitcode}"}
    else:
        outcome, detail = "hang", {"why": f"still working after {SECONDS}s"}
        child.kill()
    child.join()
    seconds = round(time.perf_counter() - started, 2)
    return {"file": name, "outcome": outcome, "bytes": len(raw), "seconds": seconds} | detail


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folders", type=Path, nargs="+")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    bundled()  # compile the rules once; the child processes share them
    everything = []
    for folder in args.folders:
        found = []
        for name, raw in logs(folder):
            found.append(one(name, raw) | {"set": folder.name})
            if found[-1]["outcome"] in ("crash", "hang"):
                print(f"FAIL {name}: {found[-1]['outcome']} {found[-1]['why']}", flush=True)
        counts = Counter(r["outcome"] for r in found)
        events = sum(r.get("events", 0) for r in found)
        print(f"{folder.name}: {len(found)} logs {dict(counts)}, {events:,} events, "
              f"{sum(r.get('cases', 0) for r in found):,} cases, slowest "
              f"{max((r['seconds'] for r in found), default=0)}s", flush=True)
        for why, n in Counter(r["why"][:80] for r in found if r["outcome"] == "refused").most_common(5):
            print(f"  refused {n}: {why}")
        unknown = [r for r in found if r.get("events") and r.get("unknown", 0) == r["events"]]
        if unknown:
            print(f"  {len(unknown)} read with no event recognised, e.g. {unknown[0]['file']}")
        everything += found
        if args.out:
            args.out.write_text(json.dumps(everything, indent=1), encoding="utf-8")
    sys.exit(1 if any(r["outcome"] in ("crash", "hang") for r in everything) else 0)


if __name__ == "__main__":
    main()
