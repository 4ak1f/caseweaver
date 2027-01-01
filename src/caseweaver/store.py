"""Cases, their triage history and muted rules, in one SQLite file."""

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from typing import Any

from .case import LEVELS, TACTICS, Case, build, process_of
from .detect import RuleSet
from .events import load

STATUSES = ("new", "investigating", "true_positive", "false_positive")
MAX_FINDINGS = 400
SCHEMA = """
CREATE TABLE IF NOT EXISTS imports (id TEXT PRIMARY KEY, name TEXT, events INTEGER, cases INTEGER,
  added TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, import_id TEXT REFERENCES imports(id) ON DELETE CASCADE,
  body TEXT, status TEXT DEFAULT 'new');
CREATE TABLE IF NOT EXISTS history (case_id TEXT, status TEXT, note TEXT, at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS mutes (id INTEGER PRIMARY KEY, rule_id TEXT, image TEXT, title TEXT,
  UNIQUE(rule_id, image));
"""


def _short(value: str) -> str:
    return value if len(value) <= 2000 else value[:2000] + " …"


def _body(case: Case) -> dict[str, Any]:
    # Keep the most severe findings if a case is huge, then put them back in time order.
    kept = sorted(case.findings, key=lambda f: -LEVELS.get(f.rule.level, 1))[:MAX_FINDINGS]
    kept.sort(key=lambda f: (f.event.time, f.event.record))
    return {
        "id": case.id, "host": case.host,
        "processes": [asdict(p) | {"command": _short(p.command)} for p in case.processes],
        "total_findings": len(case.findings),
        "findings": [{
            "rule": f.rule.id, "title": f.rule.title, "level": f.rule.level, "author": f.rule.author,
            "description": f.rule.description.strip(), "tactics": f.rule.tactics,
            "techniques": f.rule.techniques, "process": process_of(f.event), "time": f.event.time,
            "record": f.event.record, "event_id": f.event.event_id, "channel": f.event.channel,
            "data": {k: _short(v) for k, v in f.event.data.items() if v},
        } for f in kept],
    }


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


class Store:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self.lock = threading.Lock()
        with self.db() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def db(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            connection = sqlite3.connect(self.path)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            try:
                with connection:
                    yield connection
            finally:
                connection.close()

    def add(self, name: str, raw: bytes, rules: RuleSet) -> dict[str, Any]:
        events = load(raw)
        cases = build(events, rules.match(events))
        key = sha256(raw).hexdigest()[:16]
        with self.db() as db:
            # The same file again is the same evidence: keep what the analyst already decided.
            db.execute("INSERT OR IGNORE INTO imports (id, name, events, cases) VALUES (?, ?, ?, ?)",
                       (key, name[:200], len(events), len(cases)))
            db.executemany("INSERT OR IGNORE INTO cases (id, import_id, body) VALUES (?, ?, ?)",
                           [(c.id, key, json.dumps(_body(c))) for c in cases])
        return {"id": key, "events": len(events), "cases": len(cases), "damaged": events.damaged}

    def _view(self, row: sqlite3.Row, mutes: set[tuple[str, str]]) -> dict[str, Any] | None:
        """A stored case with muted findings removed and its score worked out again."""
        body: dict[str, Any] = json.loads(row["body"])
        images = {p["id"]: _basename(p["image"]) for p in body["processes"]}
        findings = [f for f in body["findings"]
                    if (f["rule"], "") not in mutes and (f["rule"], images.get(f["process"], "")) not in mutes]
        if not findings:
            return None
        rules = {f["rule"]: f for f in findings}
        top = max(rules.values(), key=lambda f: LEVELS.get(f["level"], 1))
        return body | {
            "findings": findings, "title": top["title"], "severity": top["level"],
            "score": sum(LEVELS.get(f["level"], 1) for f in rules.values()),
            "start": findings[0]["time"], "end": findings[-1]["time"],
            "tactics": sorted({t for f in findings for t in f["tactics"] if t in TACTICS}, key=TACTICS.index),
            "techniques": sorted({t for f in findings for t in f["techniques"]}),
            "status": row["status"], "source": row["name"],
        }

    def cases(self, only: str = "") -> list[dict[str, Any]]:
        query = "SELECT cases.*, imports.name FROM cases JOIN imports ON imports.id = cases.import_id"
        with self.db() as db:
            mutes = {(m["rule_id"], m["image"]) for m in db.execute("SELECT * FROM mutes")}
            rows = db.execute(query + (" WHERE cases.id = ?" if only else ""), (only,) if only else ()).fetchall()
        views = [v for v in (self._view(r, mutes) for r in rows) if v]
        return sorted(views, key=lambda c: (-c["score"], c["start"]))

    def history(self, case_id: str) -> list[dict[str, str]]:
        with self.db() as db:
            rows = db.execute("SELECT status, note, at FROM history WHERE case_id = ? ORDER BY rowid", (case_id,))
            return [dict(r) for r in rows]

    def decide(self, case_id: str, status: str, note: str) -> bool:
        with self.db() as db:
            if not db.execute("UPDATE cases SET status = ? WHERE id = ?", (status, case_id)).rowcount:
                return False
            db.execute("INSERT INTO history (case_id, status, note) VALUES (?, ?, ?)", (case_id, status, note))
        return True

    def mute(self, rule_id: str, image: str, title: str) -> None:
        with self.db() as db:
            db.execute("INSERT OR IGNORE INTO mutes (rule_id, image, title) VALUES (?, ?, ?)",
                       (rule_id, _basename(image), title))

    def mutes(self) -> list[dict[str, Any]]:
        with self.db() as db:
            return [dict(r) for r in db.execute("SELECT * FROM mutes ORDER BY id")]

    def unmute(self, mute_id: int) -> None:
        with self.db() as db:
            db.execute("DELETE FROM mutes WHERE id = ?", (mute_id,))

    def clear(self) -> None:
        with self.db() as db:
            db.execute("DELETE FROM imports")
            db.execute("DELETE FROM history")
