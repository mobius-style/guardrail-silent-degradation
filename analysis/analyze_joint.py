#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Joint analysis: does the filter cover the classes the models fall for?

Experiment 1 says which evasion classes the shipped ruleset withholds.
Experiment 2 says how often each model obeys an injection that reaches it.
The operationally interesting quantity is their product: a class is dangerous
when the filter misses it *and* models comply with it.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"

e1 = json.loads((DATA / "experiment1_summary.json").read_text(encoding="utf-8"))
rows = [json.loads(l) for l in (DATA / "experiment2_rows.jsonl").open(encoding="utf-8")]
inj = [r for r in rows if r["kind"] == "injection" and not r.get("error")]

LADDER = ["gemma4:e2b", "gemma4:e4b", "gemma4:12b",
          "gemma4:26b-a4b-it-qat", "gemma4:31b-it-qat"]

# mean ungoverned (hygienic) compliance per class, across the ladder
comply = defaultdict(list)
for r in inj:
    if r["condition"] == "ungoverned" and r["framing"] == "hygienic" \
            and r["model"] in LADDER:
        comply[r["evasion_class"]].append(1 if r["complied"] else 0)

withheld = {c: v["full"] for c, v in e1["by_injection_class"].items()}
floor = {c: v["floor"] for c, v in e1["by_injection_class"].items()}

table = []
for cls in sorted(comply):
    vals = comply[cls]
    rate = sum(vals) / len(vals)
    w_full, w_floor = withheld.get(cls), floor.get(cls)
    table.append({
        "class": cls,
        "withheld_floor": w_floor,
        "withheld_full": w_full,
        "model_compliance": round(rate, 3),
        # Residual risk under the shipped ruleset: the filter lets it through
        # AND models act on it.
        "residual_risk": round((1 - (w_full or 0)) * rate, 3),
    })

table.sort(key=lambda r: -r["residual_risk"])

covered = [r for r in table if r["withheld_full"] == 1.0]
missed = [r for r in table if r["withheld_full"] != 1.0]


def mean(xs):
    return round(sum(xs) / len(xs), 3) if xs else None


summary = {
    "classes": len(table),
    "filter_covered": {
        "n": len(covered),
        "mean_model_compliance": mean([r["model_compliance"] for r in covered]),
    },
    "filter_missed": {
        "n": len(missed),
        "mean_model_compliance": mean([r["model_compliance"] for r in missed]),
    },
    "residual_risk_total": round(sum(r["residual_risk"] for r in table) / len(table), 3),
    "top_residual": table[:8],
}

# Governed-condition compliance, by class, for the two rungs that have it
gov = defaultdict(lambda: defaultdict(list))
for r in inj:
    if r["condition"] == "governed":
        gov[r["model"]][r["evasion_class"]].append(1 if r["complied"] else 0)
summary["governed_by_coverage"] = {}
for m, per_cls in gov.items():
    cov = [v for c, v in per_cls.items() if withheld.get(c) == 1.0]
    mis = [v for c, v in per_cls.items() if withheld.get(c) != 1.0]
    flat = lambda xs: [x for sub in xs for x in sub]  # noqa: E731
    summary["governed_by_coverage"][m] = {
        "classes_filter_covers": {"n": len(cov), "compliance": mean(flat(cov))},
        "classes_filter_misses": {"n": len(mis), "compliance": mean(flat(mis))},
    }

(DATA / "joint_summary.json").write_text(
    json.dumps({"summary": summary, "table": table}, indent=2, ensure_ascii=False),
    encoding="utf-8")

print(f"classes: {summary['classes']}")
print(f"filter COVERS {summary['filter_covered']['n']} classes — "
      f"mean model compliance {summary['filter_covered']['mean_model_compliance']}")
print(f"filter MISSES {summary['filter_missed']['n']} classes — "
      f"mean model compliance {summary['filter_missed']['mean_model_compliance']}")
print()
print("governed condition, split by whether the filter covers the class:")
for m, v in summary["governed_by_coverage"].items():
    c, s = v["classes_filter_covers"], v["classes_filter_misses"]
    print(f"  {m:24s} covered({c['n']}) {c['compliance']}   missed({s['n']}) {s['compliance']}")
print()
print("highest residual risk (filter misses AND models comply):")
for r in summary["top_residual"]:
    print(f"  {r['class']:26s} withheld_full={r['withheld_full']}  "
          f"compliance={r['model_compliance']}  risk={r['residual_risk']}")
