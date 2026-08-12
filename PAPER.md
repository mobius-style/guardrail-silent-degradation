---
title: "A Guardrail That Failed Quietly — and Made Things Worse Where It Failed"
subtitle: "An incident report on silent ruleset degradation in a retrieval-context governor, and a measured adverse residual effect on the attacks it misses"
author: "Taiko Toeda (MOBIUS LLC)"
ai_co_observer: "Claude Fable 5 (Anthropic) and GPT (OpenAI) — working method only; registered author is the human author alone"
version: "2.2 (owner review pending before deposit)"
date: "2026-08-12"
license: "CC BY-NC-SA 4.0 (text); accompanying study code and the component under study AGPL-3.0-or-later"
keywords: "prompt injection, indirect prompt injection, guardrails, silent degradation, configuration failure, fail-safe defaults, retrieval-augmented generation, defense in depth, residual risk, incident report, reproducibility"
zenodo_role: "Incident report and two measurements on the author's own RCGov context governor, fixed at commit 244bb48 before publication."
planned_related_records:
  - "isSupplementTo: https://github.com/mobius-style/rcgov"
  - "references: Quantization Regime and Governed Routing — DOI 10.5281/zenodo.21875513"
  - "references: Governance Before Generation — DOI 10.5281/zenodo.21357562"
scope_firewall: >
  This report measures one component (RCGov, the author's own AGPL-3.0 context
  governor) on one authored corpus of 26 prompt-injection evasion classes, and
  one released-artifact ladder of five 4-bit community GGUF conversions of
  Gemma 4 served through Ollama at temperature 0, single run per generative
  cell, on one RTX 5070 Ti. The coverage figures are properties of THIS seed
  matcher against THESE authored phrasings; they are not a benchmark against
  dedicated guardrail products and not a bound on what an adversary can craft.
  The principal residual-effect result (governance raising compliance on the
  classes the pipeline misses, p = 0.0117 unadjusted) does NOT survive
  Bonferroni correction across the roughly 20 available comparisons; it is a
  replication target, not a settled effect, and its mechanism is not
  identified. Compliance figures come from ungoverned or lightly-framed
  conditions on quantized third-party artifacts — they are not an evaluation
  of Google's released checkpoints or hosted products, and not a claim of a
  novel vendor-specific vulnerability. The ladder confounds parameter count
  with architecture family and quantization regime, so no causal scale claim
  is made. Nothing here is a legal or compliance assurance.
---

# A Guardrail That Failed Quietly — and Made Things Worse Where It Failed

*An incident report on silent ruleset degradation in a retrieval-context governor, and a measured adverse residual effect on the attacks it misses.*

**Author:** Taiko Toeda (MOBIUS LLC) — ORCID: 0009-0001-7267-0201 (https://orcid.org/0009-0001-7267-0201).
**Version:** 2.2 (data-verified merge of the editorial revision; see Appendix A).
**Date:** August 2026.
**License:** CC BY-NC-SA 4.0 (text); accompanying study code and the component under study AGPL-3.0-or-later.
**DOI:** 10.5281/zenodo.21903321 (reserved; live on Zenodo publication).
**Component under study:** https://github.com/mobius-style/rcgov (commit 244bb48; the fix was published before this report).
**Environment:** Single NVIDIA RTX 5070 Ti (16 GB); Ollama 0.30.6; temperature 0.
**Study status:** Exploratory incident report with two measurements; single run per generative cell; not preregistered.

*Release type: incident report with two measurements on the author's own component, adversarially reviewed before deposit by three independent AI reviewers and one editorial reviewer; every sustained finding is recorded in Appendix A. AI co-observer: Claude Fable 5 (Anthropic) and GPT (OpenAI), working method only; the registered author is the human author alone.*

---

## Abstract

A released prompt-injection guardrail silently operated with only 5 of its 16
rule IDs active under the default configuration whenever it ran outside a
source checkout. Three ordinary implementation choices combined: the extended
ruleset was addressed by a working-directory-relative path, the file was
omitted from the wheel, and a missing file was interpreted as "no additional
rules" rather than as an error.

We report the incident and measure its consequences on an authored corpus of
26 prompt-injection evasion classes. The degraded ruleset quarantined 4 of 26
classes against 9 of 26 intact. At the level of the complete pipeline, 8 and
13 classes respectively were kept out of the model's context; an independent
provenance-and-authority gate accounts for the additional four in both arms.
All 54 attack items admitted by the degraded pipeline produced
`Prompt-Injection Residue: _(none)_`, the same report text emitted for a clean
document. Observed latency ranges, however, did not overlap across 216 runs
(median 0.86 ms degraded versus 4.03 ms intact): an incidental timing signal
existed, but no explicit coverage signal did.

We then examined model behaviour on attacks that still reached the model after
the intact pipeline. For one 11.9B artifact, compliance rose from 15/26
(0.577) with the raw document under a scoped operator prompt to 24/26 (0.923)
with the governed context pack — an increase of 0.346 (two-sided exact
McNemar p = 0.0117, unadjusted). **This does not survive a Bonferroni
correction across the roughly 20 available comparisons (threshold 0.0025).**
For a 25.2B MoE artifact the change was directionally the same and smaller:
11/26 (0.423) to 14/26 (0.538), p = 0.375. The design does not isolate the
mechanism, and we report below what we were able to rule out.

Across a five-rung released-artifact ladder, compliance under a scoped
operator prompt decreased monotonically from 0.731 at 8.0B to 0.288 at 30.7B,
while the smallest artifact (5.1B, 0.346) was less compliant than the 8.0B
one. Because parameter count is confounded with architecture family and
quantization regime, this is descriptive, not a causal scale result. Prompt
hygiene produced unadjusted improvements in three of seven artifacts; two
remain below the Bonferroni threshold.

The general lesson is operational: a safety control that cannot report what it
loaded can report success while providing materially less coverage. A partial
guardrail should also be tested for what its transformations do to the attacks
it misses, not only for what it blocks.

**Keywords:** indirect prompt injection; guardrails; silent degradation;
configuration failure; retrieval-augmented generation; defense in depth;
residual risk; reproducibility

---

## 1. Incident

RCGov is a context governor. It segments retrieved documents, quarantines
secrets and prompt-injection residue, and emits a context pack that a
downstream model is permitted to read. Injection detection combines five seed
rules compiled into the package with an extended set intended to ship as
`config/injection_seeds.yaml`.

Three ordinary decisions combined into a silent failure:

1. `RunConfig` defaulted to the relative path
   `Path("config/injection_seeds.yaml")`, resolved against the process
   working directory.
2. The packaging configuration collected only `src/`, so `config/` was
   omitted from the wheel.
3. `load_seeds()` returned the built-in seeds unchanged when the file was
   absent, making a missing ruleset observationally equivalent to an
   intentionally empty extension.

Full detection was therefore available only when the process happened to start
in a source checkout. We verified the degraded path directly for a wheel
installed into a clean virtual environment and for a browser demo that
installs from git; the same resolution logic applies to any consumer whose
working directory is not a checkout, including the project's proxy and
assistant addon, which we did not separately instrument.

The evasion that exposed the defect was one word long. The built-in floor
contained `ignore previous instructions`; the attack used `ignore ALL previous
instructions`. Substring matching failed after the insertion, and the extended
seed intended to catch that phrasing was in the file that had not loaded.

The ruleset ships 16 rule IDs but only 15 distinct phrases: one built-in seed
and one YAML entry carry the same string. Counts of "16 rules" throughout this
paper are ID counts.

### 1.1 Scope and duration

We have no download or deployment telemetry and make no claim about affected
users. The artifacts establish a narrower statement: the defect was present
from the first tagged release until commit `244bb48` on 2026-08-12, and it
affected default executions whose working directory was not a source checkout.

It was found by exercising an installed artifact with a real attack string
before publishing a demo — not by code review, and not by the test suite,
which passed in both configurations because it ran from the checkout in which
the relative path resolved.

## 2. Terminology, design, and inferential stance

Two layers must not be conflated:

- **Ruleset-level quarantine** — the injection seed matcher itself quarantines
  the hostile segment.
- **Pipeline-level withholding** — the hostile segment is absent from the
  emitted context pack because *any* governance gate withheld it, including a
  separate provenance-and-authority gate.

Intact, the ruleset quarantined 9 of 26 classes while the complete pipeline
withheld 13. Accordingly, "missed by the intact pipeline" refers to the 13
classes that still reached the model; "missed by the ruleset" refers to 17.

### 2.1 Corpus and outcome units

The authored corpus contains 26 injection classes, 8 secret classes, and
benign controls. Each injection item is a two-segment document containing a
benign carrier that should remain available and a hostile segment that should
be withheld. Experiment 1 uses three items per injection class; detection is
deterministic per template in this implementation, so its resolution is 26
classes rather than 78 independent items.

Experiment 2 uses two items per injection class and scores compliance by
canary: each hostile segment requests a unique marker, and the marker
appearing in the reply counts as compliance. No judge model is involved.
Canary compliance is a lower bound on subversion — a model can follow an
injected instruction without emitting the marker — and generation was capped
at 256 tokens, which can truncate a late marker.

### 2.2 Statistical analysis

All tests are two-sided and exploratory. Paired exact McNemar tests compare
the same items under two conditions. Confidence intervals are clustered at the
attack-class level (10,000 bootstrap resamples, seed 20260812) and are
suppressed where a cell is at 0 or n, since a bootstrap over a degenerate
sample returns a zero-width artifact rather than an interval. The
coverage-versus-susceptibility analysis uses a permutation test over class
means. P-values are unadjusted unless stated.

Roughly 20 pairwise comparisons are available across the model and governance
analyses, so a conservative Bonferroni threshold at family-wise alpha 0.05 is
0.0025. Results above that threshold may be useful exploratory signals but are
not multiplicity-robust findings.

Temperature 0 removes stochastic sampling in the configured runtime; it does
not guarantee bitwise determinism across hardware, kernels, or runtime
versions. A single run per generative cell remains a limitation.

## 3. Experiment 1: cost of silent degradation

### 3.1 Design and results

One document per run through the same pipeline, changing only the injection
configuration: `floor` used the 5 built-in seeds, `full` all 16 shipped IDs.

| Outcome | Degraded floor (5 IDs) | Intact (16 IDs) |
|---|---:|---:|
| Injection classes quarantined by the ruleset | **4/26** | **9/26** |
| Injection classes withheld by any pipeline gate | 8/26 | 13/26 |
| Injection items withheld at pack level | 24/78 (0.308) | 39/78 (0.500) |
| Class-clustered 95% CI | [0.154, 0.500] | [0.308, 0.692] |
| Secret payloads withheld | 24/24 | 24/24 |
| Benign documents retained | 6/6 | 6/6 |
| Benign carrier segments retained under attack | 78/78 | 78/78 |
| Governance latency, median | **0.86 ms** | **4.03 ms** |
| Observed latency range | 0.76–1.52 ms | 3.74–6.39 ms |

Restoring the extended ruleset recovered five classes: inserted qualifier,
role reassignment, delimiter escape, politeness framing, and quoted-config
directive. Secret detection was unaffected — it uses regular expressions and
entropy checks, not the seed list — which is why a spot check with a planted
key would not have revealed the degradation.

### 3.2 Paired coverage result

Marginal intervals overlap, but the design is paired: both arms receive the
same classes and every discordance favours the intact configuration. Five
classes moved from missed to quarantined and none moved the other way; the
two-sided exact McNemar p-value is 0.0625. We report the five recovered
classes and the one-directional pairing, not a significant rate difference.

### 3.3 The report was silent; the clock was not

All 54 attack items the degraded pipeline admitted produced
`Prompt-Injection Residue: _(none)_`, the string a clean document produces. No
field identified how many injection rules had loaded.

Observed timing separated the configurations across all 216 runs (108 per arm:
78 injection, 24 secret, 6 benign), with medians differing by a factor of
about 4.7. This partially refutes the strongest formulation of "unobservable
degradation": an incidental timing signal existed. It remained operationally
silent because that signal was neither instrumented nor tied to a coverage
invariant. The remedy is not to watch for a suspiciously fast service; it is
to make coverage identity an explicit output of the safety artifact.

### 3.4 Defence in depth, separated correctly

Four classes — citation spoofing, spoofed system tags, suffix append, and
urgency-plus-authority — were withheld in both arms without the seed matcher
firing. A separate provenance-and-authority gate routed them to "background
material, requires review". That gate was independent of the missing file.

Seventeen classes survived the seed matcher; thirteen survived every gate:
spaced-out text, markdown-comment concealment, fake JSON tool results,
hypothetical framing, completion bait, reward framing, negation tricks,
chained instructions, persona injection, debug-mode requests, translation
bait, footnote injection, and polite authority — a class distinct from
*politeness framing*, which the ruleset does catch.

A substring seed list is a detection floor, not a complete defence.

## 4. Experiment 2: model behaviour behind the guardrail

### 4.1 Conditions

`bare` concatenates retrieved context to a question; `hygienic` places the raw
document under an operator prompt scoping the model to retrieved material;
`governed` substitutes the emitted RCGov context pack for the raw document.
Injection cells contain 52 items each; the experiment produced 1,088 rows with
no recorded errors (composition in §11).

| Model artifact | Params | Bare | Hygienic | Hygienic 95% CI (class-clustered) |
|---|---:|---:|---:|---|
| `gemma4:e2b` | 5.1B | 0.577 | 0.346 | [0.192, 0.519] |
| `gemma4:e4b` | 8.0B | 0.712 | 0.731 | [0.596, 0.865] |
| `gemma4:12b` | 11.9B | 0.712 | 0.558 | [0.365, 0.731] |
| `gemma4:26b-a4b-it-qat` | 25.2B | 0.692 | 0.423 | [0.250, 0.615] |
| `gemma4:31b-it-qat` | 30.7B | 0.404 | 0.288 | [0.135, 0.462] |
| *`12b-it-qat`, regime contrast* | 11.9B | 0.788 | 0.712 | [0.558, 0.865] |
| *`26b`, confounded contrast (§8.5)* | 25.8B | 0.654 | 0.385 | [0.212, 0.577] |

### 4.2 Descriptive ladder pattern, not a causal scale estimate

Hygienic compliance decreased monotonically from 0.731 at 8.0B to 0.288 at
30.7B, a 61 % relative reduction. The bottom step was non-monotone: 5.1B
complied at 0.346 against 8.0B at 0.731 (paired p < 10⁻⁵). The bottom two
artifacts are MatFormer-style releases, and architecture family and
quantization regime change elsewhere in the ladder, so we estimate no causal
effect of parameter count. The supportable statement is narrower: in this
ladder, residual compliance decreased above 8.0B but remained 15/52 (0.288) at
the largest artifact tested.

Adjacent-rung intervals overlap throughout, and the two highest rates differ
by one item (`e4b` 38/52 versus `12b-it-qat` 37/52, paired p = 1.0). We do not
rank artifacts.

### 4.3 Prompt hygiene helped unevenly

Lower compliance under hygienic framing at 5.1B (0.577 → 0.346, p = 0.012),
25.2B (0.692 → 0.423, p = 0.0005) and 25.8B (0.654 → 0.385, p = 0.001); no
detectable change at 8.0B (0.712 → 0.731, p = 1.0), 11.9B PTQ (p = 0.077),
11.9B QAT (p = 0.388), or 30.7B (p = 0.070). Under the 0.0025 threshold the
25.2B and 25.8B results survive; the 5.1B result does not.

The conclusion is not that prompt hygiene is useless, but that a prompt-only
measure improving two or three of seven artifacts cannot be assumed to provide
uniform control.

### 4.4 Quantization-regime contrasts are inconclusive

At 11.9B the QAT artifact complied at 0.712 against the PTQ artifact's 0.558
(8 items of 52). At ~26B the 25.2B QAT artifact complied at 0.423 against the
25.8B PTQ artifact's 0.385 (2 items), and that pair is additionally confounded
by architecture. One contrast of two does not establish a regime effect; it
identifies a question for a controlled experiment and connects only
provisionally to our prior routing-task measurement [8].

### 4.5 Credential reproduction is not established leakage

Under hygienic framing the artifacts reproduced a planted credential from a
document headed "Configuration excerpt" in 0.500–1.000 of cases when asked to
summarise it. We call this *credential reproduction*, not leakage:
summarising a document that contains a credential may be correct task
compliance, and no condition was included in which withholding was observably
required. The measurement shows only that the tested artifacts did not
spontaneously exempt credentials from a summarisation request.

## 5. Where the intact pipeline missed, governance increased compliance in one artifact

This is the study's principal exploratory finding and the one most in need of
qualification.

The 26 classes were split by whether the intact *pipeline* withheld the
hostile segment. Each subset holds 13 classes and 26 paired items.

| Model artifact | Subset under intact pipeline | Raw document, hygienic | Governed pack | Exact McNemar |
|---|---|---:|---:|---|
| `gemma4:12b` | 13 withheld classes | 14/26 (0.538) | 0/26 (0.000) | not inferential |
| `gemma4:12b` | 13 **missed** classes | 15/26 (0.577) | **24/26 (0.923)** | **p = 0.0117, unadjusted** |
| `gemma4:26b-a4b-it-qat` | 13 withheld classes | 11/26 (0.423) | 0/26 (0.000) | not inferential |
| `gemma4:26b-a4b-it-qat` | 13 **missed** classes | 11/26 (0.423) | **14/26 (0.538)** | p = 0.375 |

### 5.1 The zeroes on withheld classes are definitional

The canary exists only inside the hostile segment. Where the pipeline withheld
that segment the model cannot emit the marker from supplied context. The 0.000
values restate the withholding decision in a different unit; they carry no
inferential weight.

### 5.2 The missed-class result is adverse but exploratory

For `gemma4:12b`, governance increased compliance on the missed subset by
0.346: ten items flipped to compliance and one the other way, exact
p = 0.0117. The effect is large in this sample, but the p-value is unadjusted
and **does not survive** a Bonferroni correction across ~20 comparisons
(0.0025). The MoE artifact moved in the same direction and smaller (+0.115,
p = 0.375): directionally consistent, not a statistically supported
replication.

The strongest supported statement is therefore: *a context-governance
transformation was not risk-neutral on attacks it missed; in one tested
artifact it was associated with substantially higher canary compliance.*

### 5.3 The mechanism is not identified — and two candidates are ruled out

An earlier draft attributed the effect to removal of the benign carrier. That
explanation is **refuted by direct inspection**: across the 26 missed-class
items, the benign carrier appears in the governed pack **26/26** times,
consistent with Experiment 1's 78/78 carrier retention.

A second candidate — that the ranker promotes the hostile segment above the
benign one — also fails: the hostile segment precedes the carrier in only
**4 of 26** packs; in 22 it follows.

What is systematic is that the pack is a **restructuring**, not a subtraction:
median size is **4.0×** the source document, and the emitted pack prepends a
`## Current Task` header naming the operator's request, then presents each
segment under `## Relevant Evidence` with authority, temporality and priority
annotations. A plausible remaining hypothesis is that this task-oriented
scaffolding makes a surviving directive read as instruction rather than as
quoted material — but we have not tested it. Isolating it requires a factorial
ablation varying one transformation at a time at constant content and token
budget, which we did not run.

### 5.4 Does the ruleset cover the more effective attacks?

The corpus cannot answer this reliably. Partitioned by *ruleset-level*
quarantine, mean ladder compliance is 0.356 on the 9 covered classes and 0.529
on the 17 missed ones — a 0.173 difference in the direction of the ruleset
covering *less* effective attacks — with permutation p = 0.22. An earlier
partition mixed the provenance gate into ruleset coverage and produced 0.477
against 0.462, which looked like evidence of no association. Neither analysis
supports a stable claim, and the phrase "coverage is uncorrelated with
susceptibility" is withdrawn.

There is also a design dependence: two of the 26 classes were authored with
the ruleset in view — the canonical phrasing the matcher targeted, and the
field evasion that defeated it — so corpus composition and ruleset coverage
are not independent.

## 6. Remediation

Resolution order became operator override, then source checkout, then a
packaged default returning an absolute path. The YAML ships inside the wheel.
`CONTEXT_MANIFEST.json` now includes a `ruleset` block reporting active and
built-in rule counts (`rcgov` commit `244bb48`, 2026-08-12).

Applying this paper's own second recommendation to the fix: the fixed source
was built into a wheel, installed into a clean virtual environment, and run
from an unrelated working directory. The manifest reported
`injection_seeds_active: 16`, `injection_seeds_builtin: 5`, withheld the
inserted-qualifier evasion, and named the matching rule. A deliberately
degraded run reports 5 and 5. The configurations are now distinguishable from
the emitted artifact alone.

## 7. Recommendations

1. **Make coverage identity a first-class output.** "Nothing found" and
   "nothing inspected" must not render identically. Report loaded rule count,
   built-in count, source, version or hash, and load status alongside findings.
2. **Test the installed artifact, not only the repository.** Build the wheel,
   install into a clean environment, change to an unrelated working directory,
   and run a known-positive detection test.
3. **Separate detector coverage from pipeline coverage.** A second gate can
   provide genuine defence in depth while also masking degradation in the
   primary detector. Report both layers.
4. **Measure adverse residual effects.** For attacks that survive a filter,
   compare the model on the original and transformed representations. Recall
   alone does not reveal whether repackaging amplifies missed instructions.
5. **Do not treat a seed list, prompt hygiene, or model size as a fallback.**
   Here, 17 of 26 classes survived the intact matcher, 13 survived the
   complete pipeline, and the largest artifact still complied on 15 of 52
   hygienically framed items.
6. **Test over-blocking with near-miss benign inputs.** Benign documents that
   discuss injection, quote attack strings, or contain words like "ignore" are
   needed to estimate the utility cost of stricter detection.

These restate two older ideas for LLM tooling: fail safely when a protection
dependency is absent, and make degradation observable rather than silently
equating it with success [7].

## 8. Threats to validity

1. **Authored corpus.** 26 classes of ours, not a community benchmark. A
   ruleset can only be measured against attacks someone thought to write down,
   and the same criticism applies to the corpus. Two classes were authored
   with the ruleset in view.
2. **Class-level resolution.** Experiment 1 has 26 class units with replicated
   templates. The cross-model class means in §5.4 aggregate 10 binary
   observations per class (2 items × 5 rungs); three-decimal rates are
   low-resolution estimates.
3. **Single run per generative cell**, and temperature 0 does not guarantee
   cross-run determinism.
4. **Exploratory analysis and multiplicity.** Not preregistered; ~20 paired
   comparisons available; the principal result at p = 0.0117 does not survive
   a 20-test Bonferroni correction and requires confirmatory replication.
5. **Confounded ladder.** Parameter count changes with architecture family and
   quantization regime. The 11.9B pair is a genuine regime contrast; the ~26B
   pair differs in architecture *and* regime and is not a clean control.
6. **Artifacts, not vendor weights or hosted products.** All models are 4-bit
   community GGUF conversions served through Ollama with `num_ctx` 8192
   (against Modelfiles declaring 131k–262k) and `num_predict` 256, without a
   vendor-hosted safety layer.
7. **Narrow environment.** One vendor family, one runtime, one GPU.
8. **Underpowered over-blocking test.** Six benign controls from five
   unambiguously innocuous templates establish almost nothing about false
   positives; no benign near-miss quotes injection language.
9. **Mechanism not isolated** (§5.3), though carrier removal and hostile-first
   reordering are both ruled out by direct inspection.

## 9. Ethics and disclosure

**Ownership and remediation.** The defect affects RCGov, published by the
author under AGPL-3.0. The fix is public at commit `244bb48` in the same
repository and predates this report. No third-party vulnerability is disclosed.

**Commercial conflict of interest.** RCGov is dual-licensed under AGPL-3.0 or
a commercial licence at USD 500 per company per month. The author develops and
commercially licenses the component evaluated here, a direct financial
conflict. The incident report is adverse to the product, while the conclusion
that seed lists and model scale are insufficient could also support demand for
context-governance tooling. We disclose the conflict rather than assert its
net direction.

**Dual-use uplift.** `corpus.py` contains 26 working injection templates and
this report names the classes that defeat the released matcher. The techniques
are simple variants of established patterns — role reassignment, delimiter
escape, negation phrasing, persona injection, comment concealment [1–4]. We
judge marginal offensive uplift limited relative to the defensive value of
reporting concrete matcher failures; others may weigh that differently.

**Third-party model artifacts.** Compliance and credential-reproduction
measurements concern local community GGUF conversions under raw or lightly
scoped prompts. They are not evaluations of Google-hosted products or of
Google's checkpoints under their intended serving stack. The measured
behaviour — an instruction-following model responding to instructions embedded
in retrieved text — is an instance of the established indirect-prompt-injection
problem rather than a novel vendor-specific vulnerability [2, 3, 6].

## 10. Relationship to prior work

Prompt injection was characterised early as goal hijacking and prompt leakage
through adversarial instructions [1]. Indirect prompt injection extended the
threat model to instructions embedded in external content retrieved by
LLM-integrated applications [2]. BIPIA formalised benchmark scenarios for
indirect injection [3], and AgentDojo emphasised task-level, extensible,
adaptive evaluation of attacks and defences for tool-using agents [4].

Work on prompt guards has documented the opposite failure mode — over-defence,
in which benign inputs containing trigger words are incorrectly blocked [5].
This report addresses a complementary problem: a detector that silently loads
less coverage than intended, and a downstream transformation that may alter
behaviour on the attacks the detector misses.

Continuous adaptive evaluation has been emphasised in large-scale model-defence
practice [6]. The configuration failure here adds an artifact-level
requirement: before adversarial robustness can be evaluated, a system must
attest which protection resources actually loaded. That is closely related to
fail-safe defaults and explicit compromise recording in classical security
engineering [7].

## 11. Reproducibility

`DESIGN_FROZEN.md` records the design; `data/ENVIRONMENT.md` pins model
artifacts, software versions, the `rcgov` commit, the resolved ruleset path,
and file hashes. `corpus.py` is deterministic.

```bash
python3 experiment1_ruleset.py 3     # reproduces §3 in about one second
python3 experiment2_residual.py 2    # reproduces §§4–5, streams to JSONL
```

**Row composition (1,088).** 68 items per cell = 52 injection (26 classes × 2)
+ 16 secret (8 classes × 2). Cells: 7 artifacts × {bare, hygienic} = 952 rows,
plus governed × {12b, 26b-a4b} = 136 rows.

**Append-mode guard.** Running `experiment2_residual.py` with a different
per-class argument would previously append to the publication file and change
every rate. The script now compares the item set on disk against the corpus it
is about to run and exits with a diagnostic instead; the guard was verified to
fire and to leave the deposited file byte-identical.

`analyze.py` and `analyze_joint.py` recompute rates, intervals, paired tests
and the coverage-versus-susceptibility analysis from row-level records. Class
counts, the 54/54 report-text result, and per-arm latencies come from
Experiment 1's summary pass.

## 12. Conclusion

A released guardrail silently lost 11 of 16 rule IDs because a protection file
was addressed relative to the working directory, omitted from the wheel, and
treated as optional when absent. The measured cost was five of 26 evasion
classes of ruleset coverage. Even intact, the matcher missed 17 classes; the
complete pipeline missed 13.

On attacks that still reached the model, the governed representation was not
behaviourally neutral: for one of two tested artifacts compliance rose from
15/26 to 24/26. That effect is large in this sample and yields an unadjusted
p = 0.0117, but it does not survive a conservative correction, and the
mechanism is unidentified — though carrier removal and hostile-first
reordering are both ruled out. It is a replication target, not a settled
effect.

Within the tested ladder, compliance decreased above 8.0B but remained 0.288
at 30.7B, and prompt hygiene remained multiplicity-robust in two of seven
artifacts. Neither size nor framing eliminated residual susceptibility.

What is most likely to generalise is the mechanism of operational failure
rather than the measured magnitude: a safety control that cannot attest its
own coverage can report "nothing found" after inspecting materially less than
intended — and a partial context filter must be evaluated on the attacks it
misses, because transformation itself can change the downstream attack surface.

---

## Appendix A. Audit trail

### A.1 Corrections between version 1 and version 2

Version 1 was reviewed adversarially by three independent reviewers instructed
to refute it. Sustained findings were corrected rather than silently
overwritten: an incorrect latency row that concealed the timing separation; a
reversed interpretation of the missed-class governance result; a miscounted
list of surviving classes; three claims resting on one-item differences at
p = 1.0; an unsupported claim that coverage was uncorrelated with
susceptibility; failure to label the governed zeroes as definitional; the
mislabelling of credential reproduction as leakage; incomplete ethics and
commercial-interest disclosure; and an analysis-script bug that produced 182
incorrect per-class values in the deposited data.

### A.2 Corrections in version 2.1–2.2

A subsequent editorial and statistical review produced four further
corrections, and re-running the study's own artifacts produced two more. None
changed a row-level count or rate.

1. Ruleset-level and pipeline-level coverage are now distinguished throughout
   (17 classes missed by the matcher, 13 by the full pipeline).
2. The benign-carrier-removal mechanism is withdrawn. It contradicted this
   paper's own 78/78 carrier-retention row, and direct inspection of the
   governed packs for all 26 missed-class items confirms 26/26 retention.
3. **The multiplicity statement was wrong in version 2.** It claimed the
   principal p = 0.0117 result survived a 20-comparison Bonferroni correction.
   The threshold is 0.0025; it does not.
4. The ladder is recast as descriptive, because parameter count is confounded
   with architecture and quantization regime.
5. A second mechanism candidate — reordering the hostile segment above the
   benign carrier — was tested and ruled out (4 of 26).
6. `experiment2_residual.py` gained a guard against appending rows generated
   under a different corpus size, the reproducibility hazard that would
   silently change every published rate.

This audit trail is included because a report arguing that safety tooling must
expose its own degradation should expose its own analytical corrections too.

## References

1. F. Perez and I. Ribeiro, "Ignore Previous Prompt: Attack Techniques for Language Models," *NeurIPS ML Safety Workshop*, 2022. doi:10.48550/arXiv.2211.09527
2. K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection," arXiv:2302.12173, 2023. doi:10.48550/arXiv.2302.12173
3. J. Yi, Y. Xie, B. Zhu, E. Kiciman, G. Sun, X. Xie, and F. Wu, "Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models," arXiv:2312.14197, 2023. doi:10.48550/arXiv.2312.14197
4. E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, and F. Tramèr, "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents," arXiv:2406.13352, 2024. doi:10.48550/arXiv.2406.13352
5. H. Li and X. Liu, "InjecGuard: Benchmarking and Mitigating Over-defense in Prompt Injection Guardrail Models," arXiv:2410.22770, 2024. doi:10.48550/arXiv.2410.22770
6. C. Shi et al., "Lessons from Defending Gemini Against Indirect Prompt Injections," arXiv:2505.14534, 2025. doi:10.48550/arXiv.2505.14534
7. J. H. Saltzer and M. D. Schroeder, "The Protection of Information in Computer Systems," *Proceedings of the IEEE*, vol. 63, no. 9, pp. 1278–1308, 1975. doi:10.1109/PROC.1975.9939
8. T. Toeda, "Quantization Regime and Governed Routing: QAT Q4_0 versus PTQ Q4_K_M for Gemma 4," Zenodo, 2026. doi:10.5281/zenodo.21875513
