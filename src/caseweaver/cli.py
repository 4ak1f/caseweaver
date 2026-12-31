"""caseweaver events.xml -o report.md"""

import argparse
import sys
from pathlib import Path

from .case import build
from .events import EventError, load
from .report import render


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="caseweaver")
    parser.add_argument("events", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    try:
        raw = args.events.read_bytes()
        encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
        events = load(raw.decode(encoding))
    except (OSError, UnicodeDecodeError, EventError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    incidents = build(events)
    report = render(incidents, len(events))
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        print(report)
    return 1 if incidents else 0
