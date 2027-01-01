# Changelog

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
