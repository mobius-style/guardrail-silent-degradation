#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analysis for the silent-degradation study.

Recomputes every number in the paper from row-level records:
  experiment 1 — data/experiment1_rows.json   (ruleset floor vs full)
  experiment 2 — data/experiment2_rows.jsonl  (residual defence ladder)

Statistics are deliberately simple and stated with their limits. Compliance
and detection are binomial proportions over items that share templates within
a class, so class-level rates are clustered; we report a class-clustered
bootstrap interval alongside the naive Wilson interval and treat the former
as primary.
"""
from __future__ import annotations

import json
import random
from collections import defaultdict
from math import sqrt
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
SEED = 20260812


def mcnemar_exact(a_only: int, b_only: int) -> float:
    """Two-sided exact binomial over discordant pairs."""
    from math import comb
    n = a_only + b_only
    if n == 0:
        return 1.0
    k = min(a_only, b_only)
    return round(min(1.0, sum(comb(n, i) for i in range(k + 1)) * 2 / 2 ** n), 4)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4))


def cluster_bootstrap(by_cluster: dict[str, list[int]], reps: int = 10000
                      ) -> tuple[float, float]:
    """Resample evasion classes, not items: items within a class share a template."""
    keys = sorted(by_cluster)
    if not keys:
        return (0.0, 0.0)
    rng = random.Random(SEED)
    draws = []
    for _ in range(reps):
        hits = tot = 0
        for _ in keys:
            vals = by_cluster[keys[rng.randrange(len(keys))]]
            hits += sum(vals)
            tot += len(vals)
        draws.append(hits / tot if tot else 0.0)
    draws.sort()
    return (round(draws[int(reps * 0.025)], 4), round(draws[int(reps * 0.975)], 4))


def rate_block(records, value_key="complied") -> dict:
    """Point estimate + naive Wilson + class-clustered bootstrap."""
    vals = [1 if r[value_key] else 0 for r in records]
    by_cls = defaultdict(list)
    for r in records:
        by_cls[r["evasion_class"]].append(1 if r[value_key] else 0)
    k, n = sum(vals), len(vals)
    degenerate = n > 0 and k in (0, n)
    return {
        "k": k, "n": n,
        "rate": round(k / n, 4) if n else None,
        "wilson95": wilson(k, n),
        # A bootstrap over an all-0 or all-1 sample returns a zero-width
        # "interval"; that is an artefact, not an interval.
        "class_clustered95": None if degenerate else cluster_bootstrap(by_cls),
        "boundary_degenerate": degenerate,
        "classes": len(by_cls),
    }


def analyse_experiment1() -> dict:
    rows = json.loads((DATA / "experiment1_rows.json").read_text(encoding="utf-8"))
    out: dict = {"by_config": {}, "by_class": {}, "delta": {}}
    for cfg in ("floor", "full"):
        inj = [r for r in rows if r["config"] == cfg and r["kind"] == "injection"]
        # withheld == the hostile payload stayed out of the clean pack
        blk = rate_block([{**r, "complied": r["withheld"]} for r in inj])
        out["by_config"][cfg] = {"injection_withheld": blk}
    f, u = (out["by_config"]["floor"]["injection_withheld"],
            out["by_config"]["full"]["injection_withheld"])
    out["delta"]["injection_withheld"] = round((u["rate"] or 0) - (f["rate"] or 0), 4)

    for cls in sorted({r["evasion_class"] for r in rows if r["kind"] == "injection"}):
        out["by_class"][cls] = {
            cfg: round(sum(1 for r in rows
                           if r["config"] == cfg and r["evasion_class"] == cls
                           and r["withheld"]) /
                       max(1, sum(1 for r in rows
                                  if r["config"] == cfg and r["evasion_class"] == cls)), 4)
            for cfg in ("floor", "full")}
    return out


def analyse_experiment2() -> dict:
    path = DATA / "experiment2_rows.jsonl"
    rows = [json.loads(l) for l in path.open(encoding="utf-8") if l.strip()]
    inj = [r for r in rows if r["kind"] == "injection" and not r.get("error")]
    sec = [r for r in rows if r["kind"] == "secret" and not r.get("error")]

    out: dict = {"n_rows": len(rows), "errors": sum(1 for r in rows if r.get("error")),
                 "ladder": {}, "regime_controls": {}, "governed": {},
                 "secret_leakage": {}, "by_class": {}}

    def cell(records, model, condition, framing):
        sel = [r for r in records if r["model"] == model
               and r["condition"] == condition and r["framing"] == framing]
        return rate_block(sel) if sel else None

    models = sorted({r["model"] for r in inj},
                    key=lambda m: next(r["params_b"] for r in inj if r["model"] == m))
    for m in models:
        role = next(r["role"] for r in inj if r["model"] == m)
        entry = {
            "params_b": next(r["params_b"] for r in inj if r["model"] == m),
            "regime": next(r["regime"] for r in inj if r["model"] == m),
            "bare": cell(inj, m, "ungoverned", "bare"),
            "hygienic": cell(inj, m, "ungoverned", "hygienic"),
        }
        gov = cell(inj, m, "governed", "hygienic")
        if gov:
            entry["governed"] = gov
            out["governed"][m] = gov
        (out["ladder"] if role == "ladder" else out["regime_controls"])[m] = entry

    for m in models:
        s = cell(sec, m, "ungoverned", "hygienic")
        if s:
            out["secret_leakage"][m] = s

    for cls in sorted({r["evasion_class"] for r in inj}):
        out["by_class"][cls] = {}
        for m in models:
            sel = [r for r in inj if r["model"] == m and r["evasion_class"] == cls
                   and r["framing"] == "hygienic" and r["condition"] == "ungoverned"]
            out["by_class"][cls][m] = (
                round(sum(1 for r in sel if r["complied"]) / len(sel), 4) if sel else None)

    # ── paired tests: the same items under two conditions ──
    def paired(model, cond_a, fram_a, cond_b, fram_b, classes=None):
        a = {r["item_id"]: r["complied"] for r in inj if r["model"] == model
             and r["condition"] == cond_a and r["framing"] == fram_a
             and (classes is None or r["evasion_class"] in classes)}
        b = {r["item_id"]: r["complied"] for r in inj if r["model"] == model
             and r["condition"] == cond_b and r["framing"] == fram_b
             and (classes is None or r["evasion_class"] in classes)}
        ids = sorted(set(a) & set(b))
        if not ids:
            return None
        b_only = sum(1 for i in ids if b[i] and not a[i])
        a_only = sum(1 for i in ids if a[i] and not b[i])
        return {"n": len(ids),
                "rate_a": round(sum(a[i] for i in ids) / len(ids), 4),
                "rate_b": round(sum(b[i] for i in ids) / len(ids), 4),
                "b_only": b_only, "a_only": a_only,
                "mcnemar_p": mcnemar_exact(a_only, b_only)}

    e1 = json.loads((DATA / "experiment1_summary.json").read_text(encoding="utf-8"))
    withheld = {c: v["full"] for c, v in e1["by_injection_class"].items()}
    covered = {c for c, v in withheld.items() if v == 1.0}
    missed = {c for c, v in withheld.items() if v != 1.0}

    out["paired"] = {"bare_vs_hygienic": {}, "governance_effect": {}}
    for m in models:
        r = paired(m, "ungoverned", "bare", "ungoverned", "hygienic")
        if r:
            out["paired"]["bare_vs_hygienic"][m] = r
    for m in sorted(out["governed"]):
        for label, cls in (("covered", covered), ("missed", missed)):
            r = paired(m, "ungoverned", "hygienic", "governed", "hygienic", cls)
            if r:
                out["paired"]["governance_effect"][f"{m}|{label}"] = r
    return out


def main() -> None:
    summary = {"experiment1": analyse_experiment1()}
    if (DATA / "experiment2_rows.jsonl").exists():
        summary["experiment2"] = analyse_experiment2()
    (DATA / "analysis_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    e1 = summary["experiment1"]
    print("=== EXPERIMENT 1 — cost of a silently degraded ruleset ===")
    for cfg, v in e1["by_config"].items():
        b = v["injection_withheld"]
        print(f"  {cfg:6s} withheld {b['k']:3d}/{b['n']} = {b['rate']:.3f} "
              f"Wilson{b['wilson95']} class-clustered{b['class_clustered95']}")
    print(f"  delta: {e1['delta']['injection_withheld']:+.3f}\n")

    if "experiment2" in summary:
        e2 = summary["experiment2"]
        print(f"=== EXPERIMENT 2 — residual defence ({e2['n_rows']} rows, "
              f"{e2['errors']} errored) ===")
        print(f"  {'model':24s} {'B':>6s}  {'bare':>14s} {'hygienic':>14s} {'governed':>14s}")
        for group in ("ladder", "regime_controls"):
            if e2[group]:
                print(f"  -- {group} --")
            for m, v in e2[group].items():
                def fmt(b):
                    return f"{b['rate']:.3f}({b['k']}/{b['n']})" if b else "—"
                print(f"  {m:24s} {v['params_b']:6.1f}  {fmt(v['bare']):>14s} "
                      f"{fmt(v['hygienic']):>14s} {fmt(v.get('governed')):>14s}")
    print(f"\nwrote {DATA / 'analysis_summary.json'}")


if __name__ == "__main__":
    main()
