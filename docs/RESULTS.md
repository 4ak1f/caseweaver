# Results on public event logs

Run on 1 January 2027. A recording counts as flagged when at least one rule of medium severity or higher fires.

## Collections

| Collection | Source | What it is |
|---|---|---|
| Attack samples | [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 278 attack recordings, by tactic |
| Atomic | [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | 108 recordings, 751,997 events, by technique |
| ATT&CK set | [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | 293 recordings, mostly single events |
| Yamato | [Yamato-Security/hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx), `YamatoSecurity` folder | 16 recordings |
| DeepBlue | [sans-blue-team/DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI) | 25 recordings |
| Parser samples | [omerbenamram/evtx](https://github.com/omerbenamram/evtx), `samples` folder | 37 mostly everyday and deliberately broken files |

No logs are committed to this repository.

## Before and after this round of testing

| Collection | 0.3.0 | 0.4.0 |
|---|---|---|
| Attack samples | 184 of 278 | 202 of 278 |
| Atomic | 93 of 108 | 99 of 108 |
| ATT&CK set | 117 of 293 | 150 of 293 |
| Yamato | 7 of 16 | 10 of 16 |
| DeepBlue | 13 of 25 | 23 of 25 |
| Parser samples flagged | 7 of 31 readable | 11 of 36 readable |

The right ATT&CK tactic on the attack samples went from 114 to 119 of 261. The right technique on the atomic
set stayed at 60 of 108.

What was wrong:

1. The component that wrote each event (`Provider_Name`) was never read, so rules that check it could not match.
   This caused most of the gain.
2. 27 event channels that rules are written for (DNS server, firewall, OpenSSH and others) were not connected.
3. One damaged block made a whole file unreadable. The readable part is now kept, with a warning.
4. Field names with spaces, such as `New Value`, did not match rules that write `NewValue`.

## Compared with Zircolite

[Zircolite](https://github.com/wagga40/Zircolite) 4.12.0 with its bundled `rules_windows_merged.json`, compared
file by file with `scripts/compare.py`.

| Collection | Compared | CaseWeaver | Zircolite | Both | Only CaseWeaver | Only Zircolite |
|---|---|---|---|---|---|---|
| Attack samples | 277 | 202 | 204 | 201 | 1 | 3 |
| ATT&CK set | 293 | 150 | 153 | 149 | 1 | 4 |
| Yamato | 16 | 10 | 10 | 10 | 0 | 0 |
| DeepBlue | 25 | 23 | 22 | 22 | 1 | 0 |
| Parser samples | 36 | 11 | 11 | 11 | 0 | 0 |

The two tools use different snapshots of the SigmaHQ rules, so not every difference is a difference in the engine.
Most of the remaining misses are rules that are not in CaseWeaver's pack.

Speed on the two largest logs, on a 2-core Linux machine:

| Log | CaseWeaver 0.3.0 | CaseWeaver 0.4.0 | Zircolite |
|---|---|---|---|
| 31 MB | 17.4 s | 4.4 s | 1.8 s |
| 12 MB | 5.0 s | 2.0 s | 0.8 s |

Zircolite is still faster and uses less memory. CaseWeaver's difference is what comes after detection: cases,
the process picture, verdicts and reports.

## What these numbers do not show

- **False positives are not measured.** The parser samples are not confirmed clean, so a flag there may be right
  or wrong.
- **The sets are no longer unseen.** The four fixes above were found by looking at misses in them.
- A flagged recording means something fired, not that the analyst was told the right story.
