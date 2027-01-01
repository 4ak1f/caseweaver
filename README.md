# CaseWeaver

**Status:** v0.4.0, in active development.

Drop in a Windows event log and CaseWeaver turns it into cases you can replay: which process started which,
what each one did that a detection rule objects to, and how far along the attack got. It runs on your own
machine and sends nothing anywhere.

![A case woven as one thread for each process, with a knot wherever a rule fired](docs/case.png)

![The same case part way through the replay](docs/replay.png)

## Run it

```bash
pip install -e .
python -m caseweaver serve
```

Open http://127.0.0.1:8000 and load the sample intrusion, or drop in your own log. For a report without the
web page: `python -m caseweaver scan events.evtx -o report.md`.

To export logs on Windows (administrator prompt):

```
wevtutil epl Microsoft-Windows-Sysmon/Operational sysmon.evtx
wevtutil epl Security security.evtx
```

Sysmon gives the richest picture of processes. Security and PowerShell logs also work.

## What it does

- Reads EVTX, event XML and JSON lines.
- Runs about 2,800 Windows detection rules from [SigmaHQ](https://github.com/SigmaHQ/sigma) with its own
  rule evaluator. A rule that needs an unsupported feature is left out, never half-applied.
- Groups findings into one case for each process tree, ranked by how severe and how varied they are.
- Draws a case as a loom: one thread for each process, a knot wherever a rule fired, and the ATT&CK stages
  punched underneath. Replay it, or drag across it to move through time.
- Records verdicts and notes, mutes noisy rules (for one program or everywhere) and exports a Markdown report.

## Measured results

Run on 1 January 2027 with `scripts/evaluate.py`, on public attack recordings, counting rules of medium
severity and up.

| Data | Recordings with a finding | Finding with the correct ATT&CK label |
|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), 278 files | 202 (73%) | 119 of 261 tactics (46%) |
| [Security-Datasets](https://github.com/OTRF/Security-Datasets) Windows atomic, 108 files | 99 (92%) | 60 of 108 techniques (56%) |

Version 0.1.0, with five hand-written rules, flagged 26 of the 278 files.

Read these with care:

- **False positives have not been measured.** I had no labelled set of ordinary Windows activity. The second
  column counts any finding, right or wrong.
- The sets are not unseen. SigmaHQ rule authors test against public samples like these.
- I fixed several bugs after looking at misses in these sets.

Four more public collections, a before and after, and a file-by-file comparison with Zircolite are in
[docs/RESULTS.md](docs/RESULTS.md).

## Limitations

- Detection is only as good as the rules and the logging on the machine that produced the file.
- Cases are not linked across machines.
- The web upload stops at 100 MB or 300,000 events.
- Reports and the database contain command lines from the log, which may include secrets.
- No sign-in: it is a single-user tool that listens on this machine only.

## Development

```bash
pip install -e ".[dev]"
ruff check . && mypy && pytest
cd web && npm ci && npm run build      # the built page is committed under src/caseweaver/static
python scripts/build_rules.py ../sigma # refresh the packed rules
```

Code is MIT licensed. The detection rules are under the Detection Rule License 1.1; see
[the notice](src/caseweaver/data/NOTICE.md).
