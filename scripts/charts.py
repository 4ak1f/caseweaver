"""Draw the charts in docs/RESULTS.md from the recorded numbers: python scripts/charts.py (needs matplotlib)."""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

DOCS = Path(__file__).resolve().parents[1] / "docs"
FILES = {"EVTX-ATTACK-SAMPLES": 278, "Security-Datasets": 108, "EVTX-to-MITRE-Attack": 293, "Yamato": 16,
         "DeepBlueCLI": 25}  # the parser samples are not attacks, so they are not charted
GREY, BLUE, ORANGE, INK = "#b4b2ac", "#2a78d6", "#eb6834", "#33332f"


def load(name: str) -> dict:
    return json.loads((DOCS / name).read_text(encoding="utf-8"))


def detection() -> None:
    old, new, other = load("results-0.5.json"), load("results.json"), load("results-other.json")
    theirs = other["zircolite_4.12.0_flagged"]
    series = [("CaseWeaver 0.5", GREY, {k: old[k]["flagged_medium"] for k in FILES}),
              ("CaseWeaver 0.6", BLUE, {k: new[k]["flagged_medium"] for k in FILES}),
              ("Zircolite 4.12", ORANGE, theirs)]
    figure, axis = plt.subplots(figsize=(8, 5.6))
    for row, (name, files) in enumerate(FILES.items()):
        for i, (label, colour, values) in enumerate(series):
            y = row + (i - 1) * 0.27
            if name not in values:
                axis.text(1, y, "Zircolite not run: JSON recordings", va="center", fontsize=8, color=INK)
                continue
            share = 100 * values[name] / files
            axis.barh(y, share, height=0.24, color=colour, label=label if row == 0 else None)
            axis.text(share + 1, y, f"{values[name]}", va="center", fontsize=8, color=INK)
    axis.set_yticks(range(len(FILES)), [f"{name}\n{n} files" for name, n in FILES.items()], fontsize=9)
    axis.invert_yaxis()
    axis.set_xlim(0, 108)
    axis.set_xlabel("recordings with at least one finding of medium severity or higher (%)", fontsize=9)
    axis.set_title("Attack recordings flagged", loc="left", fontsize=12, color=INK, pad=26)
    axis.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=3, frameon=False, fontsize=9)
    save(figure, axis, "detection.png")


def false_alarms() -> None:
    machines = load("results-other.json")["clean_machines_0.6"]
    rates = {name: 10_000 * (row["critical"] + row["high"]) / row["events"] for name, row in machines.items()}
    figure, axis = plt.subplots(figsize=(8, 3.6))
    axis.barh(range(len(rates)), list(rates.values()), height=0.6, color=BLUE)
    for row, (name, rate) in enumerate(rates.items()):
        count = machines[name]["high"] + machines[name]["critical"]
        axis.text(rate + 0.08, row, f"{rate:.2f}  ({count:,} findings)", va="center", fontsize=8, color=INK)
    axis.set_yticks(range(len(rates)), list(rates), fontsize=9)
    axis.invert_yaxis()
    axis.set_xlim(0, max(rates.values()) * 1.3)
    axis.set_xlabel("high and critical findings per 10,000 events (every one is a false alarm)", fontsize=9)
    axis.set_title("False alarms on clean Windows machines", loc="left", fontsize=12, color=INK)
    save(figure, axis, "false-alarms.png")


def save(figure: plt.Figure, axis: plt.Axes, name: str) -> None:
    for side in ("top", "right"):
        axis.spines[side].set_visible(False)
    figure.tight_layout()
    figure.savefig(DOCS / name, dpi=170, facecolor="white")
    plt.close(figure)


if __name__ == "__main__":
    detection()
    false_alarms()
