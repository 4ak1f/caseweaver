# Robustness

What happens when CaseWeaver is given files that are large, damaged, in another tool's shape or not event logs
at all. Measured on 1 January 2027 with version 0.5.0 on a 2-core Linux machine with 7 GB of memory.

All the figures here come from public logs and datasets, listed under Sources. The tests in
`tests/test_robustness.py` also use short hand-written records to reproduce single faults; those are test
cases, not measurements.

## Every public log, one at a time

`scripts/corpus.py` gives each log its own process with a time and memory limit: read it, run the rules, build
the cases and write the report. A file may be read, or refused with a reason. A crash, a hang or running out of
memory is a failure.

| Collection | Logs | Read | Refused | Failed | Events | Slowest log |
|---|---|---|---|---|---|---|
| EVTX-ATTACK-SAMPLES | 279 | 278 | 1 | 0 | 37,364 | 0.5 s |
| Security-Datasets | 147 | 130 | 17 | 0 | 891,309 | 12 s |
| DeepBlueCLI | 25 | 25 | 0 | 0 | 29,732 | 2.8 s |
| EVTX-to-MITRE-Attack | 293 | 293 | 0 | 0 | 12,812 | 0.4 s |
| hayabusa-sample-evtx | 599 | 599 | 0 | 0 | 47,699 | 2.0 s |
| omerbenamram/evtx | 62 | 45 | 17 | 0 | 101,293 | 4.5 s |
| Sigma regression data | 948 | 948 | 0 | 0 | 1,020 | 0.1 s |
| Winlogbeat test data | 459 | 342 | 117 | 0 | 1,129 | 0.1 s |
| **All** | **2,812** | **2,660** | **152** | **0** | **1,122,358** | **12 s** |

Refused files are ones with nothing to analyse: settings and schema files that happen to end in `.json`, cloud
audit logs (not Windows events), empty logs, and datasets over the 100 MB upload limit when unpacked (a zipped
copy of those can be uploaded).

## Checks with a known answer

| Check | Result | Script |
|---|---|---|
| SigmaHQ's regression logs: does the rule each was recorded for fire? | 461 of 462 | `scripts/sigma_regression.py` |
| Elastic's Winlogbeat test pairs: does the Winlogbeat JSON give the same findings as the original EVTX? | 105 of 105 identical (340 events, 13 findings) | `scripts/winlogbeat.py` |
| Faster rule matching against the previous matcher, every finding on 2,305 logs (1,121,180 events) | identical, 22,566 findings | compared file by file |

The one missed regression log is the keyword rule "Mimikatz Use". Twelve more regression logs belong to rules
that are not packed (informational level).

## What was wrong, and is fixed

| Found on real files | Before | Now |
|---|---|---|
| Winlogbeat and Elastic JSON (`winlog.*`, and the older `event_id`, `log_name`) | read as events with no ID, so nothing fired | read; rules match as on the EVTX |
| JSON that is not an event log (`package.json`, cloud audit records) | accepted and reported as nothing found | refused |
| JSON arrays, pretty-printed and back-to-back records (`evtx_dump -o json`) | refused | read |
| 13,223-event Security log with 8,346 process creations | 54 s | under 2 s |
| 196,081-event dataset (385 MB of JSON) | 2.9 GB of memory | 1.3 GB |
| Zipped or gzipped logs | refused | read (one log per archive) |

Fixed from shapes that exports can take, each with a test:

- A cut-off line or a truncated XML export used to lose the whole file. The complete events are now kept, with a
  warning that part is missing.
- Control characters in a command line, and XML saved in the Windows code page, are read.
- `Get-WinEvent | ConvertTo-Json` output has no field names; the error now says which command to use instead.
- Half a Unicode character in an event or a request, and an impossible ID in a request, returned a server error.
- A long rule name made the page scroll sideways on a phone.

## Large files

| Log | Events | Time to analyse | Peak memory |
|---|---|---|---|
| LSASS dump campaign (106 MB JSON, uploaded zipped) | 53,698 | 8 s | 0.4 GB |
| APT29 day 1 (385 MB JSON, uploaded zipped) | 196,081 | 39 s | 1.3 GB |

The second day of APT29 (1.7 GB unpacked) is over the 500 MB limit and is refused with that reason.

## The screen

`web/ui-stress.mjs` opened all 71 cases from five real logs and one hostile record (script tags, a 400-character
host name, a 20,000-character command line) at 1360 px and a sample at 390 px: no script ran, no page errors,
the slowest case opened in 0.7 s and nothing was wider than the screen.

## False alarms

Measured with 0.5.0. The figures for the current version are in [RESULTS.md](RESULTS.md).

Measured on GitHub by the **False positives** workflow (`scripts/benign.py`) on
[NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (Apache-2.0), logs from clean
Windows installations with ordinary software use. Every finding there is a false alarm, or at least something an analyst would have to
dismiss.

| Machine | Files | Events | critical | high | medium | low |
|---|---|---|---|---|---|---|
| win10-client | 352 | 784,156 | 0 | 19 | 263 | 139 |
| win11-client | 355 | 1,758,102 | 0 | 55 | 536 | 272 |
| win11-client-2023 | 381 | 1,794,003 | 0 | 77 | 3,032 | 690 |
| win2022-0-20348-azure | 355 | 1,450,883 | 0 | 1,032 | 5,147 | 175 |
| win2022-ad | 337 | 451,934 | 0 | 35 | 627 | 110 |
| win2022-evtx | 330 | 242,133 | 0 | 5 | 5 | 64 |
| win7-x86 | 129 | 130,028 | 0 | 16 | 474 | 54 |
| All | 2239 | 6,611,239 | 0 | 1,239 | 10,084 | 1,504 |

High and critical findings per 10,000 events: 1.87. Unreadable records: 0. Damaged files: 1.

The noisiest rules:

| Rule | Level | Findings |
|---|---|---|
| Potential Credential Dumping Activity Via LSASS | medium | 6,135 |
| EVTX Created In Uncommon Location | medium | 2,153 |
| Removal of Potential COM Hijacking Registry Keys | medium | 1,438 |
| Windows Shell/Scripting Application File Write to Suspicious Folder | high | 991 |
| Potential Raspberry Robin Registry Set Internet Settings ZoneMap | low | 420 |
| Modification of IE Registry Settings | low | 231 |
| Browser Execution In Headless Mode | low | 212 |
| Stop Windows Service Via Net.EXE | low | 134 |
| Potential Defense Evasion Via Raw Disk Access By Uncommon Tools | low | 98 |
| Share And Session Enumeration Using Net.EXE | low | 88 |
| Suspicious Windows Service Tampering | high | 88 |
| Windows Firewall Settings Have Been Changed | low | 83 |
| SCM Database Privileged Operation | medium | 78 |
| Potential Persistence Via Custom Protocol Handler | medium | 58 |
| Non Interactive PowerShell Process Spawned | low | 58 |
| RunMRU Registry Key Deletion - Registry | high | 53 |
| Hidden Executable In NTFS Alternate Data Stream | medium | 47 |
| HackTool - SysmonEnte Execution | high | 33 |
| Important Windows Event Auditing Disabled | high | 31 |
| CodeIntegrity - Unmet Signing Level Requirements By File Under Validation | low | 27 |

No critical finding fired. The noise comes from a few SigmaHQ rules, on a Sysmon configuration that records far
more than a production one would (the baseline's README gives it). Muting a rule for one program is what the app
offers for this. One log file in the download is damaged and was read as far as possible.

## Still not handled

- A zip holding several logs has to be unpacked first.
- CSV and text exports from Event Viewer are not supported; save as `.evtx`.
- `Get-WinEvent` JSON cannot be analysed, because it carries no field names.

## Sources

| Data | Used for | Licence | Commit |
|---|---|---|---|
| [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 278 attack logs | GPL-3.0 | 4ceed2f |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | attack datasets as JSON, including APT29 and LSASS campaigns | MIT | d9d40ef |
| [sans-blue-team/DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI) | 25 logs | GPL-3.0 | 2eecc65 |
| [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | 293 logs | CC0 | 4748560 |
| [Yamato-Security/hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx) | 599 logs, many of them copies from the three collections above | none stated | 0845333 |
| [omerbenamram/evtx](https://github.com/omerbenamram/evtx) | parser samples, including deliberately broken files | MIT or Apache-2.0 | af41bd7 |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | rules and their regression logs | Detection Rule License 1.1 | a75d8c6 |
| [elastic/beats](https://github.com/elastic/beats), `x-pack/winlogbeat/module` | EVTX and Winlogbeat JSON pairs | Elastic License | 1ce119b |

No log from these sources is committed to this repository.
