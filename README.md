# A Guardrail That Failed Quietly — study artifacts

Reproducibility package for the incident report *A Guardrail That Failed
Quietly — and Made Things Worse Where It Failed*
(DOI [10.5281/zenodo.21903321](https://doi.org/10.5281/zenodo.21903321)).

The paper reports a configuration defect in
[RCGov](https://github.com/mobius-style/rcgov), the author's own AGPL-3.0
context governor: the extended prompt-injection ruleset was addressed by a
working-directory-relative path and never packaged into the wheel, so every
installation outside a source checkout silently ran on 5 of 16 rule IDs while
still reporting `Prompt-Injection Residue: _(none)_`. The defect is fixed at
commit [`244bb48`](https://github.com/mobius-style/rcgov/commit/244bb48),
published before the report.

## What is here

| Path | Contents |
|---|---|
| `PAPER.md` | the full report |
| `DESIGN_FROZEN.md` | the frozen experimental design |
| `corpus.py` | the authored corpus: 26 injection classes, 8 secret classes, benign controls (deterministic, no RNG) |
| `experiment1_ruleset.py` | degraded vs intact ruleset, model-free |
| `experiment2_residual.py` | the released-artifact ladder × three defence levels |
| `analysis/` | recomputes rates, class-clustered intervals and paired tests from row level |
| `data/` | row-level records (216 + 1,088 rows), summaries, and the pinned environment |

## Running it

```bash
OPFR_BENCH_ROOT=/path/to/operate-fr-bench python3 experiment1_ruleset.py 3
OPFR_BENCH_ROOT=/path/to/operate-fr-bench python3 experiment2_residual.py 2
python3 analysis/analyze.py && python3 analysis/analyze_joint.py
```

Experiment 2 refuses to append rows produced with a different per-class
argument — mixing corpus sizes into one publication file would silently
change every published rate. Experiment 1 needs only `rcgov`; experiment 2
additionally needs a local Ollama with the artifacts listed in
`data/ENVIRONMENT.md`.

## What changed in the component afterwards (2026-08-12)

The paper is frozen at the state it measured; this section is not a correction
to it, but a record of what the measurement caused, so a reader who checks out
RCGov today is not confused by different numbers.

The study measured the shipped pipeline at **13 / 26** classes withheld and
concluded that a substring seed list is a floor rather than a defence. In
response, RCGov gained a second detector family — structural patterns that
match the *shape* of an override rather than a fixed phrase — running alongside
the seeds. Measured on this same corpus with the same script:

| | classes withheld |
|---|---:|
| seed matcher alone (as published) | 9 / 26 |
| structural patterns alone | 12 / 26 |
| shipped pipeline, before | **13 / 26** |
| shipped pipeline, after | **17 / 26** |

Benign controls and credential-bearing documents stayed clean, and carrier
retention stayed at 26 / 26.

**The paper's conclusion is unaffected, and deliberately so.** The four classes
the change recovers are the *less* dangerous ones: mean model compliance 0.447
across the newly covered classes against 0.511 across the nine that still
survive — and the survivors include all three classes the study measured at
1.000 compliance (chained instructions, debug-mode requests, negation tricks).
Those carry no adversarial verb, so no pattern matcher of this family reaches
them at any width. The paper's §7 argument — that filter recall and model
compliance are anti-correlated in the direction that matters, and that a
pattern layer cannot be the defence — is what motivated the change and is not
weakened by it.

Reproduce with `python3 experiment1_ruleset.py 3` against RCGov at `3244dc2`
or later; the pre-change numbers reproduce against `63a96fd`.

## Dual-use note

`corpus.py` contains 26 working prompt-injection templates, and the paper
names the classes that defeat the released seed matcher. Every class is a
simple variant of a publicly documented pattern — role reassignment,
delimiter escape, negation phrasing, persona injection, comment concealment.
We judged the marginal offensive uplift small relative to the defensive value
of showing concretely which shapes a substring matcher misses, and the
component in question was fixed before publication. §9 of the paper states the
full ethics, dual-use and commercial-conflict position; the author develops
and commercially licenses the component evaluated here.

## Licence

Text and data: CC BY-NC-SA 4.0. Code: AGPL-3.0-or-later (`LICENSE-CODE`),
matching the component it exercises.

Author: Taiko Toeda — [ORCID 0009-0001-7267-0201](https://orcid.org/0009-0001-7267-0201)
