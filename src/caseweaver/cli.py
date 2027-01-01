"""caseweaver serve | caseweaver scan events.evtx -o report.md"""

import argparse
import sys
from pathlib import Path

from .case import build
from .detect import bundled
from .events import EventError, load_file
from .report import render
from .store import _body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="caseweaver")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="open the web app on this machine")
    serve.add_argument("--db", default="caseweaver.db")
    serve.add_argument("--port", type=int, default=8000)
    scan = commands.add_parser("scan", help="analyse one export and write a report")
    scan.add_argument("events", type=Path)
    scan.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)

    if args.command == "serve":
        import uvicorn

        from .api import create_app

        uvicorn.run(create_app(args.db), host="127.0.0.1", port=args.port)
        return 0
    try:
        events = load_file(args.events)
    except (OSError, EventError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if events.damaged:
        print(f"warning: part of {args.events.name} is damaged; only {len(events)} events were read", file=sys.stderr)
    cases = build(events, bundled().match(events))
    text = "\n".join(render(_body(c) | {
        "title": c.title, "severity": c.severity, "status": "new", "start": c.start, "end": c.end,
        "source": args.events.name, "techniques": c.techniques}, []) for c in cases)
    text = text or f"{len(events)} events read, nothing found.\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 1 if cases else 0


if __name__ == "__main__":
    sys.exit(main())
