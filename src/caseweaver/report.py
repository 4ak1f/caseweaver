"""A case as Markdown, ready to paste into a ticket. Every row names its source record."""

from typing import Any


def _cell(value: str) -> str:
    """Event text is attacker-controlled: keep it from breaking the table or adding markup."""
    text = " ".join(value.split())[:200]
    for old, new in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "\\|"), ("`", "'"),
                     ("[", "\\["), ("]", "\\]")):
        text = text.replace(old, new)
    return text


def detail(finding: dict[str, Any]) -> str:
    data = finding["data"]
    for name in ("CommandLine", "TargetObject", "TargetImage", "ImageLoaded", "TargetFilename",
                 "ScriptBlockText", "Payload", "DestinationIp", "QueryName", "ServiceFileName", "ObjectName"):
        if data.get(name):
            return str(data[name])
    return ""


def render(case: dict[str, Any], history: list[dict[str, str]]) -> str:
    lines = [f"# {_cell(case['title'])} on {_cell(case['host'])}", "",
             f"Severity {case['severity']}, status {case['status'].replace('_', ' ')}. "
             f"{case['start']} to {case['end']} (UTC). From {_cell(case['source'])}.", "",
             f"Techniques: {', '.join(case['techniques']) or 'none tagged'}", "",
             "| Time (UTC) | Record | Finding | Rule author | Detail |", "|---|---|---|---|---|"]
    lines += [f"| {_cell(f['time'])} | {f['record']} | {_cell(f['title'])} ({f['level']}) | {_cell(f['author'])} "
              f"| {_cell(detail(f))} |" for f in case["findings"]]
    if history:
        lines += ["", "## Decisions", ""]
        lines += [f"- {h['at']}: {h['status'].replace('_', ' ')}. {_cell(h['note'])}" for h in history]
    return "\n".join(lines) + "\n"
