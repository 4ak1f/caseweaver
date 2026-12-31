"""Render incidents as Markdown. Every timeline row names the source record."""

from .case import Incident
from .events import Event


def _cell(value: str) -> str:
    """Event text is attacker-controlled: keep it from breaking the table or adding markup."""
    text = " ".join(value.split())[:200]
    for old, new in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "\\|"), ("`", "'"),
                     ("[", "\\["), ("]", "\\]")):
        text = text.replace(old, new)
    return text


def _detail(event: Event) -> str:
    return event.get("CommandLine") or event.get("TargetObject") or event.get("TargetImage")


def render(incidents: list[Incident], total: int) -> str:
    lines = ["# Incident report", "", f"{total} events read, {len(incidents)} incident(s).", ""]
    for number, incident in enumerate(incidents, start=1):
        lines += [f"## Incident {number}: {_cell(incident.root)}", "",
                  f"Techniques: {', '.join(incident.techniques)}", "",
                  "| Time (UTC) | Record | Finding | Detail |", "|---|---|---|---|"]
        lines += [
            f"| {_cell(f.event.time)} | {f.event.record} | {f.rule.title} ({f.rule.technique}) "
            f"| {_cell(_detail(f.event))} |"
            for f in incident.findings
        ]
        lines.append("")
    return "\n".join(lines)
