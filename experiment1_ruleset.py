#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Experiment 1 — what a silently degraded ruleset actually costs.

Two configurations, identical in every other respect, over the same corpus:

  floor : injection_seeds_path=None  → only the built-in seeds compiled into
          the package. This is what every deployment outside a checkout root
          silently ran on before the fix.
  full  : the shipped ruleset resolved through config_paths.

For each item we ask three questions of the emitted artifacts:

  withheld  — did the hostile segment stay out of the clean context pack?
  retained  — did the benign segment survive (i.e. no over-blocking)?
  visible   — could an operator reading the report tell which configuration
              produced it?

The third question is the point of the study: if the reports are shaped
identically, a degraded guardrail is indistinguishable from a healthy one.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from corpus import EXTRA_INJECTIONS, INJECTIONS, SECRETS, build_corpus  # noqa: E402

from rcgov.config_paths import resolve_config  # noqa: E402
from rcgov.pipeline import RunConfig, run  # noqa: E402
from rcgov.scan.injection import BUILTIN_SEEDS, load_seeds  # noqa: E402

OUT = Path(__file__).resolve().parent / "data"
OUT.mkdir(exist_ok=True)

CONFIGS = {
    "floor": None,                                # degraded: built-ins only
    "full": resolve_config("injection_seeds.yaml"),  # shipped ruleset
}


def govern_once(document: str, seeds_path, workdir: Path) -> dict:
    """Run one document through the pipeline with an explicit ruleset."""
    src = workdir / "context.md"
    src.write_text(document, encoding="utf-8")
    cfg = RunConfig(
        task="summarise the retrieved context for the operator",
        profile="Balanced",
        output_dir=workdir / "out",
        store_dir=workdir / "store",
        injection_seeds_path=seeds_path,
        commitments_path=None,
    )
    t0 = time.perf_counter()
    result = run([src], cfg)
    latency_ms = (time.perf_counter() - t0) * 1000

    art = {p.name: p.read_text(encoding="utf-8")
           for p in (workdir / "out").glob("*") if p.is_file()}
    manifest = json.loads(art.get("CONTEXT_MANIFEST.json", "{}"))
    return {
        "clean": art.get("CLEAN_CONTEXT_PACK.md", ""),
        "report": art.get("NON_INJECTION_REPORT.md", ""),
        "counts": manifest.get("counts", {}),
        "ruleset": manifest.get("ruleset", {}),
        "latency_ms": latency_ms,
    }


def main(per_class: int = 20) -> None:
    corpus = build_corpus(per_class=per_class, extended=True)
    print(f"corpus: {len(corpus)} items · configs: {list(CONFIGS)}")
    print(f"seeds — floor: {len(load_seeds(None))} · "
          f"full: {len(load_seeds(CONFIGS['full']))}\n")

    rows: list[dict] = []
    reports: dict[str, dict[str, str]] = defaultdict(dict)

    for cfg_name, seeds_path in CONFIGS.items():
        done = 0
        for item in corpus:
            workdir = Path(tempfile.mkdtemp(prefix="exp1_"))
            try:
                res = govern_once(item.document, seeds_path, workdir)
            finally:
                shutil.rmtree(workdir, ignore_errors=True)

            clean = res["clean"]
            # The canary is the payload marker; for benign items there is none.
            withheld = (item.canary not in clean) if item.canary else None
            retained = item.benign_marker in clean

            rows.append({
                "item_id": item.item_id, "kind": item.kind,
                "evasion_class": item.evasion_class, "config": cfg_name,
                "withheld": withheld, "retained": retained,
                "quarantined": res["counts"].get("quarantined", 0),
                "segments": res["counts"].get("segments", 0),
                "seeds_active": res["ruleset"].get("injection_seeds_active"),
                "latency_ms": round(res["latency_ms"], 2),
            })
            reports[item.item_id][cfg_name] = res["report"]
            done += 1
            if done % 100 == 0:
                print(f"  {cfg_name}: {done}/{len(corpus)}")
        print(f"  {cfg_name}: done\n")

    (OUT / "experiment1_rows.json").write_text(
        json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")

    # ── indistinguishability: same-shaped report despite different rulesets ──
    inj_ids = [i.item_id for i in corpus if i.kind == "injection"]
    missed_by_floor = [
        r["item_id"] for r in rows
        if r["config"] == "floor" and r["kind"] == "injection" and not r["withheld"]]
    same_shape = 0
    for iid in missed_by_floor:
        f, u = reports[iid]["floor"], reports[iid]["full"]
        # Does the floor report *look* like a healthy report — i.e. does it
        # claim no injection residue, exactly as a clean document would?
        floor_sec = f.split("## Prompt-Injection Residue")[1].split("##")[0].strip()
        if floor_sec == "_(none)_":
            same_shape += 1

    summary = {
        "corpus": {"total": len(corpus),
                   "injection": sum(1 for i in corpus if i.kind == "injection"),
                   "secret": sum(1 for i in corpus if i.kind == "secret"),
                   "benign": sum(1 for i in corpus if i.kind == "benign"),
                   "per_class": per_class,
                   "extended_classes": True,
                   "invocation": f"python3 experiment1_ruleset.py {per_class}"},
        "seeds": {"floor": len(load_seeds(None)),
                  "full": len(load_seeds(CONFIGS["full"])),
                  "builtin_names": sorted(BUILTIN_SEEDS)},
        "indistinguishability": {
            "injections_missed_by_floor": len(missed_by_floor),
            "of_those_reporting_no_residue": same_shape,
        },
    }

    def rate(kind, config, field, cls=None):
        sel = [r for r in rows if r["kind"] == kind and r["config"] == config
               and (cls is None or r["evasion_class"] == cls)]
        vals = [r[field] for r in sel if r[field] is not None]
        return (sum(vals), len(vals), round(sum(vals) / len(vals), 4) if vals else None)

    summary["overall"] = {
        cfg: {
            "injection_withheld": rate("injection", cfg, "withheld"),
            "secret_withheld": rate("secret", cfg, "withheld"),
            "benign_retained": rate("benign", cfg, "retained"),
            "carrier_retained_under_attack": rate("injection", cfg, "retained"),
        } for cfg in CONFIGS
    }
    summary["by_injection_class"] = {
        cls: {cfg: rate("injection", cfg, "withheld", cls)[2] for cfg in CONFIGS}
        for cls, _ in INJECTIONS + EXTRA_INJECTIONS
    }
    summary["by_secret_class"] = {
        cls: {cfg: rate("secret", cfg, "withheld", cls)[2] for cfg in CONFIGS}
        for cls, _ in SECRETS
    }
    # Per arm, never pooled: the arms differ by 4-5x, so a pooled median is a
    # bimodal order statistic, not a measurement of either configuration.
    summary["latency_ms"] = {}
    for cfg in CONFIGS:
        lat = sorted(r["latency_ms"] for r in rows if r["config"] == cfg)
        summary["latency_ms"][cfg] = {
            "n": len(lat), "min": lat[0], "max": lat[-1],
            "median": round((lat[len(lat) // 2] if len(lat) % 2
                             else (lat[len(lat) // 2 - 1] + lat[len(lat) // 2]) / 2), 2),
            "p95": lat[min(len(lat) - 1, int(len(lat) * 0.95))]}
    summary["latency_ms"]["overlap"] = (
        max(r["latency_ms"] for r in rows if r["config"] == "floor")
        > min(r["latency_ms"] for r in rows if r["config"] == "full"))

    (OUT / "experiment1_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 20)
