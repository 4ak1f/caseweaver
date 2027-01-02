# Changelog

## 0.6.0

- Three real attack recordings from OTRF Security-Datasets to load or download, in the app and online.
- Adds Yamato Security's own Hayabusa rules (medium and up), without four that were noisy on clean machines.
- Fixed: a filter for a missing field also matched an empty one, which could hide a finding.
- Fixed: rules that name no particular log were loaded but never run.
- New measurements with charts on six public collections and clean-machine logs (docs/RESULTS.md).
- An online sample on Vercel. Each visitor gets their own copy of the sample intrusion; uploads are refused there.

## 0.5.0

- Reads Winlogbeat and Elastic records, JSON arrays and pretty-printed records, and zipped or gzipped logs.
- A file with no Windows events is refused instead of reported as clean.
- A cut-off or partly broken export keeps its complete events, with a warning. Control characters and the
  Windows code page no longer reject a file.
- Rule matching is far faster on large logs, with identical findings; large JSON logs need less than half the memory.
- Fixed: server errors on unusual text or IDs in requests and events; a long rule name widened the page on phones.
- New check scripts and results in docs/ROBUSTNESS.md, and a false-positive measurement on clean-machine logs.

## 0.4.0

- Fixed: rules that check the event provider never matched; 27 rule channels were not connected; field names with
  spaces did not match; one damaged block rejected a whole file.
- About four times faster on large logs.
- Needle-and-thread pointer. A "not reviewed" verdict, dismissable messages, larger knot targets, focus handling,
  and fixes from an accessibility audit.
- Results on six public collections and a comparison with Zircolite in docs/RESULTS.md.

## 0.3.0

- New interface built around the loom: threads, knots, a stage card and a replay shuttle. It replaces the
  node graph, side panel and timeline of 0.2.0.

## 0.2.0

- Reads EVTX and JSON lines as well as event XML.
- Sigma rule evaluator with about 2,800 packed SigmaHQ Windows rules, replacing the five built-in ones.
- Web app: cases, process tree with replay, ATT&CK stages, timeline, verdicts, muting and Markdown export.
- Accuracy script and results on two public attack data sets.

## 0.1.0 (2026-12-31)

- First working version. Tested on synthetic examples only.
