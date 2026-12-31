# CaseWeaver

**Status:** v0.1.0, first working version. Tested on synthetic events only.

Turns a Sysmon XML export into an incident timeline, grouped by process tree, with the reason and
MITRE ATT&CK technique for every finding. Defensive analysis only; it reads a file and writes a report.

```bash
pip install -e ".[dev]"
caseweaver examples/synthetic-attack.xml -o report.md
```

To export your own events on Windows (administrator prompt):

```
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > events.xml
```

| Rule | ATT&CK | Looks for |
|---|---|---|
| office-shell | T1204.002 | Office starting a shell or script host |
| encoded-powershell | T1059.001 | `-EncodedCommand` and its short forms |
| run-key | T1547.001 | Writes under `CurrentVersion\Run` |
| schtasks-create | T1053.005 | `schtasks /create` |
| lsass-access | T1003.001 | Memory-read access to LSASS |

Exit code: 0 nothing found, 1 findings, 2 unreadable input.

## Limitations

- Five rules. It will miss most attacks, and legitimate software can trigger some rules.
- Detection quality has not been measured on real attack data yet.
- Events are correlated on one export by process GUID; there is no cross-host correlation.
- Reports contain command lines from your machine, which may include secrets. Review before sharing.
