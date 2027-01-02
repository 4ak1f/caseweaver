# CaseWeaver

**Status:** v0.6.0, in active development.

**[Try it online](https://caseweaver-coral.vercel.app).** Open "Sample logs" for three real attack recordings
([OTRF Security-Datasets](src/caseweaver/data/samples/NOTICE.md), MIT) and one made-up intrusion; each can be
downloaded and opened in your own copy. Install CaseWeaver to open your own logs.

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
- Runs about 2,900 Windows detection rules from [SigmaHQ](https://github.com/SigmaHQ/sigma) and Yamato
  Security's [Hayabusa rules](https://github.com/Yamato-Security/hayabusa-rules) with its own rule evaluator. A
  rule that needs an unsupported feature is left out, never half-applied.
- Groups findings into one case for each process tree, ranked by how severe and how varied they are.
- Draws a case as a loom: one thread for each process, a knot wherever a rule fired, and the ATT&CK stages
  punched underneath. Replay it, or drag across it to move through time.
- Records verdicts and notes, mutes noisy rules (for one program or everywhere) and exports a Markdown report.

## Measured results

Run on 3 January 2027 on public attack recordings, counting rules of medium severity and up. Full tables,
method and limits are in [docs/RESULTS.md](docs/RESULTS.md).

![Recordings flagged by CaseWeaver 0.5, CaseWeaver 0.6 and Zircolite](docs/detection.png)

| Data | Recordings with a finding | Finding with the correct ATT&CK label |
|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), 278 files | 217 (78%) | 120 of 261 tactics (46%) |
| [Security-Datasets](https://github.com/OTRF/Security-Datasets) Windows atomic, 108 files | 102 (94%) | 63 of 108 techniques (58%) |
| [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack), 293 files | 162 (55%) | 71 of 279 techniques (25%) |

- The sets are not unseen: rule authors test against public recordings like these. Expect less on a new attack.
- Zircolite, a command-line tool with the same kind of rules, is about twice as fast.
- False alarms on 6.6 million events from clean Windows machines: 0 critical and 1,322 high findings, which is
  2.0 for every 10,000 events. One Windows Server image produced 1,041 of them.

## Tested on

2,812 public log files holding 1.1 million events, each in its own process (version 0.5.0): 2,660 read, 152
refused with a reason, no crash or hang. The method and sources are in [docs/ROBUSTNESS.md](docs/ROBUSTNESS.md).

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
python scripts/build_rules.py ../sigma ../hayabusa-rules   # refresh the packed rules
```

Code is MIT licensed. The detection rules are under the Detection Rule License 1.1; see
[the notice](src/caseweaver/data/NOTICE.md).
