"""Small, readable detections. Each says why it fired and maps to a MITRE ATT&CK technique."""

import re
from collections.abc import Callable
from dataclasses import dataclass

from .events import Event


@dataclass(frozen=True)
class Rule:
    id: str
    technique: str
    title: str
    test: Callable[[Event], bool]


def _base(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
ENCODED = re.compile(r"\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+[A-Za-z0-9+/=]{20,}", re.I)

RULES = (
    Rule("office-shell", "T1204.002", "Office application started a shell or script host",
         lambda e: e.event_id == 1 and _base(e.get("ParentImage")) in OFFICE
         and _base(e.get("Image")) in SHELLS),
    Rule("encoded-powershell", "T1059.001", "PowerShell run with an encoded command",
         lambda e: e.event_id == 1 and _base(e.get("Image")) in {"powershell.exe", "pwsh.exe"}
         and bool(ENCODED.search(e.get("CommandLine")))),
    Rule("run-key", "T1547.001", "Autorun registry key written",
         lambda e: e.event_id == 13
         and "\\currentversion\\run" in e.get("TargetObject").lower()),
    Rule("schtasks-create", "T1053.005", "Scheduled task created from the command line",
         lambda e: e.event_id == 1 and _base(e.get("Image")) == "schtasks.exe"
         and "/create" in e.get("CommandLine").lower()),
    Rule("lsass-access", "T1003.001", "Process opened LSASS memory",
         lambda e: e.event_id == 10 and _base(e.get("TargetImage")) == "lsass.exe"
         and int(e.get("GrantedAccess") or "0", 16) & 0x10 != 0),
)
