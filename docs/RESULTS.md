# Results on public event logs

Run on 3 January 2027 on a 2-core Linux machine. A recording counts as flagged when at least one rule of medium
severity or higher fires. No logs are committed to this repository; the numbers are in
[results.json](results.json), [results-0.5.json](results-0.5.json) and [results-other.json](results-other.json).

![Recordings flagged by CaseWeaver 0.5, CaseWeaver 0.6 and Zircolite](detection.png)

## Collections

| Collection | Source | Commit | What it is |
|---|---|---|---|
| EVTX-ATTACK-SAMPLES | [sbousseaden](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0) | `4ceed2f` | 278 attack recordings, by tactic |
| Security-Datasets | [OTRF](https://github.com/OTRF/Security-Datasets) (MIT) | `d9d40ef` | 108 Windows atomic recordings, 751,997 events |
| EVTX-to-MITRE-Attack | [mdecrevoisier](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | `4748560` | 293 recordings, mostly single events |
| Yamato | [hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx), `YamatoSecurity` folder | `0845333` | 16 recordings |
| DeepBlueCLI | [sans-blue-team](https://github.com/sans-blue-team/DeepBlueCLI) | `2eecc65` | 25 recordings |
| Parser samples | [omerbenamram/evtx](https://github.com/omerbenamram/evtx), `samples` folder | `af41bd7` | 37 everyday and deliberately broken files |
| Clean machines | [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (Apache-2.0) | latest release | 6,611,239 events with no attack in them |

## 0.5 against 0.6

| Collection | Flagged 0.5 | Flagged 0.6 | Right ATT&CK label 0.5 | Right ATT&CK label 0.6 |
|---|---|---|---|---|
| EVTX-ATTACK-SAMPLES | 202 of 278 | **217** | 119 of 261 tactics | 120 |
| Security-Datasets | 99 of 108 | **102** | 60 of 108 techniques | 63 |
| EVTX-to-MITRE-Attack | 150 of 293 | **162** | 64 of 279 techniques | 71 |
| Yamato | 10 of 16 | **12** | | |
| DeepBlueCLI | 23 of 25 | **24** | | |
| Parser samples (not known to be clean or hostile) | 11 of 36 readable | 15 | | |

## What was changed, and why

1. **An empty field is no longer treated as a missing one.** Sigma writes them differently (`''` and `null`).
   CaseWeaver mixed them up, so a filter hid a firewall rule that had been added for any program, which Windows
   logs with an empty program path.
2. **Rules that name no log are now tried.** SigmaHQ's "Mimikatz Use" is written for any Windows log. It was
   loaded and counted, but never run.
3. **Yamato Security's own [Hayabusa rules](https://github.com/Yamato-Security/hayabusa-rules) were added**
   (commit `29897b3`, medium severity and up, Detection Rule License 1.1). Most of the gain comes from this. They
   cover account, service and logon events that the Sigma set has little for.
4. **Four of those rules were left out** because they fired constantly on clean machines:

| Rule left out | Findings on clean machines |
|---|---|
| Raw Access Read | 12,314 |
| Process Ran With High Privilege | 7,673 |
| Proc Injection | 694 |
| Possible Hidden Service Created | 212 |

## False alarms

![High and critical findings per 10,000 events on each clean machine](false-alarms.png)

| Rules | critical | high | medium | low | high and critical per 10,000 events |
|---|---|---|---|---|---|
| SigmaHQ only | 0 | 1,239 | 10,084 | 1,504 | 1.87 |
| CaseWeaver 0.6 | 0 | 1,322 | 10,208 | 1,504 | 2.00 |
| With the four noisy rules left in | 0 | 1,322 | 31,088 | 1,504 | 2.00 |

One Windows Server image gives 1,041 of the 1,322. The noisiest rules are SigmaHQ's LSASS access, EVTX file
location and COM hijacking rules, on a Sysmon configuration that records far more than a production one would.
The app lets you mute a rule for one program.

## Compared with Zircolite

[Zircolite](https://github.com/wagga40/Zircolite) 4.12.0 (commit `3e05cb9`) with its default
`rules_windows_merged.json`, compared file by file with `scripts/compare.py`.

| Collection | Compared | CaseWeaver | Zircolite | Both | Only CaseWeaver | Only Zircolite |
|---|---|---|---|---|---|---|
| EVTX-ATTACK-SAMPLES | 277 | 217 | 204 | 201 | 16 | 3 |
| EVTX-to-MITRE-Attack | 293 | 162 | 153 | 151 | 11 | 2 |
| Yamato | 16 | 12 | 10 | 10 | 2 | 0 |
| DeepBlueCLI | 25 | 24 | 22 | 22 | 2 | 0 |
| Parser samples | 36 | 15 | 11 | 11 | 4 | 0 |

All five recordings that only Zircolite flags come from SigmaHQ's `rules-threat-hunting` folder, which its
default set includes and CaseWeaver leaves out on purpose: SigmaHQ describes those rules as starting points for
a search, not alerts. CaseWeaver's lead is a difference in **rules**, not in engines. Zircolite can load
Hayabusa rules too; that setup was not measured here.

Speed, median of three runs of the full command:

| Log | CaseWeaver | Zircolite |
|---|---|---|
| `security_big_sample.evtx` (31 MB) | 4.6 s | 2.4 s |
| `2-system-Security-dirty.evtx` (12 MB) | 2.5 s | 1.1 s |

**Zircolite is about twice as fast.** What CaseWeaver adds comes after detection: cases, the process picture,
verdicts and reports.

## What is still missed

61 of the EVTX-ATTACK-SAMPLES recordings, 6 of Security-Datasets and 131 of EVTX-to-MITRE-Attack still have no
finding. The most common event types in them are single process starts (Security 4688, Sysmon 1), Windows
PowerShell 800, SQL Server audit events (Application 33205), file share access (Security 5145) and directory
changes (Security 5136). Neither rule set alerts on these as recorded. Each file is listed in
[results.json](results.json).

## What these numbers do not show

- **The attack sets are not unseen.** SigmaHQ and Hayabusa rule authors test against public recordings like
  these, and Yamato's sample repository includes copies of several of them. Expect less on a new attack.
- **The four rules were left out after looking at the clean set**, so that set is not an independent test of them.
- A flagged recording means something fired, not that the analyst was told the right story. The ATT&CK columns
  show how often the label matches, and it is often about half.
- One collector (the author of this project) ran everything, on one machine.

## Run it again

```bash
python scripts/build_rules.py ../sigma ../hayabusa-rules
python scripts/results.py DIR_WITH_THE_COLLECTIONS docs/results.json
python scripts/benign.py DIR_WITH_EVTX_BASELINE
python scripts/compare.py LOGS zircolite.json
python scripts/charts.py
```
