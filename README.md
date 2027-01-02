# CaseWeaver

**Status:** v0.5.0, in active development.

**[Try the sample online](https://caseweaver-coral.vercel.app).** It holds the sample intrusion only; install CaseWeaver to open your own logs.

Drop in a Windows event log and CaseWeaver turns it into cases you can replay: which process started which,
what each one did that a detection rule objects to, and how far along the attack got. It runs on your own
machine and sends nothing anywhere.

![A case woven as one thread for each process, with a knot wherever a rule fired](docs/case.png)

![The same case part way through the replay](docs/replay.png)

## The sample intrusion

Load the built-in sample and one case appears, on a machine called `FINANCE-07`. In short:

| Time (UTC) | What ran | Why a rule objected |
|---|---|---|
| 09:02 | PowerShell with a base64 command | the real command is hidden |
| 09:03 | `whoami /all` | finding out which account and rights it has |
| 09:04 | a scheduled task and a Run key named `Updater` | arranging to start again later |
| 09:06 | a memory dump of LSASS | where Windows keeps credentials |
| 09:08 | `wevtutil cl Security` | clearing the Security log |

Read one warning at a time, these look like five unrelated alerts. Joined by which process started which, they
are one story.

## Who it is for

Someone who has an event log and a worry: a student learning what an attack looks like, a small IT team
without a SIEM, or an analyst who wants a first pass over an exported log before digging in.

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

- Reads EVTX, event XML and JSON (lines, arrays, Winlogbeat and Elastic records), also zipped or gzipped.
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

- **This table does not measure false positives.** That is measured separately, below. The second
  column counts any finding, right or wrong.
- The sets are not unseen. SigmaHQ rule authors test against public samples like these.
- I fixed several bugs after looking at misses in these sets.

Four more public collections, a before and after, and a file-by-file comparison with Zircolite are in
[docs/RESULTS.md](docs/RESULTS.md).

## Tested on

2,812 public log files holding 1.1 million events, each in its own process: 2,660 read, 152 refused with a
reason, no crash or hang.

False alarms, on 6.6 million events from clean Windows machines
([evtx-baseline](https://github.com/NextronSystems/evtx-baseline)): 0 critical and 1,239 high findings, which
is 1.9 high findings for every 10,000 events. One Windows Server image produced 1,032 of them.

The method, what it turned up and every source are in
[docs/ROBUSTNESS.md](docs/ROBUSTNESS.md).

## Limitations

- Detection is only as good as the rules and the logging on the machine that produced the file.
- Cases are not linked across machines.
- The web upload stops at 100 MB or 300,000 events; a zipped log may unpack to 500 MB.
- A zip must hold one log.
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
