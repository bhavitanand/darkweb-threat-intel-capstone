"""Does translating non-English posts help? Score the same examples with and without it.

Run: python -m darklens eval --multilingual [--csv FILE]   (columns: text,label,lang)
The shipped examples are machine-written (see data/multilingual/README.md), so the result is optimistic.
"""
from __future__ import annotations

import csv
from pathlib import Path

from .. import pipeline
from ..models import Item
from . import language
from .classifier import get_classifier

DEFAULT_CSV = Path(__file__).resolve().parents[2] / "data" / "multilingual" / "eval.csv"


def load(path: Path | str | None = None) -> list[dict]:
    with open(path or DEFAULT_CSV, encoding="utf-8-sig", newline="") as f:
        return [r for r in csv.DictReader(f) if r.get("text") and r.get("label")]


def score(rows: list[dict], clf=None) -> dict:
    """Overall figures for both modes. "Detected" means a threat post raised an alert; "false alarm" means a
    harmless one did."""
    clf = clf or get_classifier()
    threats = [r for r in rows if r["label"] != "benign"]
    harmless = [r for r in rows if r["label"] == "benign"]
    out = {"examples": len(rows), "threats": len(threats), "harmless": len(harmless),
           "language_detected_correctly": sum(language.detect(r["text"]) == r.get("lang") for r in rows)}
    for name, translate in (("without_translation", False), ("with_translation", True)):
        results = {r["text"]: pipeline.analyse(Item(source="eval", kind="post", text=r["text"]), clf=clf,
                                               translate=translate) for r in rows}
        out[name] = {
            "threats_detected": sum(results[r["text"]].score > 0 for r in threats),
            "threats_medium_or_higher": sum(results[r["text"]].score >= 40 for r in threats),
            "threats_right_type": sum(results[r["text"]].category == r["label"] for r in threats),
            "false_alarms": sum(results[r["text"]].score > 0 for r in harmless),
        }
    return out


def main(path: str | None = None) -> None:
    rows = load(path)
    r = score(rows)
    print(f"{r['examples']} examples ({r['threats']} threats, {r['harmless']} harmless); "
          f"language detected correctly: {r['language_detected_correctly']}")
    for mode in ("without_translation", "with_translation"):
        print(mode, r[mode])
    if path is None:
        print("NOTE: these examples are machine-written by the glossary's author. Treat the numbers as optimistic.")
