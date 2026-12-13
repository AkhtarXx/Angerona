# AIxCC + AI Decompilation SOTA — Wave 1 Research

Source: expert research agent, 2026-12-13. Tags: [C] confirmed from a primary
page fetched live; [R] reported by a credible secondary source; [I] inference.

## 1. AIxCC final scoreboard [C]

| Rank | Team | CRS | Score | PoV | Patch | Bundle | Accuracy loss | LLM spend |
|---|---|---|---|---|---|---|---|---|
| 1 | Team Atlanta | Atlantis | 392.8 | 79.6 | 171.0 | 136.2 | -0.4 | $29.4K |
| 2 | Trail of Bits | Buttercup | 219.4 | 52.4 | 100.9 | 65.1 | -0.6 | $21.1K |
| 3 | Theori | RoboDuck | 210.7 | 54.3 | 101.6 | 49.8 | -16.3 | $11.5K |
| 4 | All You Need IS A Fuzzing Brain | FuzzingBrain | 153.7 | 52.3 | 68.8 | 26.4 | -13.5 | $12.2K |
| 5 | Shellphish | Artiphishell | 135.9 | 47.8 | 54.3 | 25.3 | -0.1 | $2.9K |
| 6 | 42-b3yond-6ug | BugBuster | 105.0 | 70.1 | 14.2 | 11.0 | -0.3 | $1.1K |
| 7 | Lacrosse | Lacrosse | 9.6 | 1.5 | 4.9 | 3.2 | -1.1 | $0.6K |

DARPA aggregate [C]: 54/63 synthetic vulns found (86%), 43 patched (68%),
average patch in 45 minutes, 18 real 0-days (6 C, 12 Java), ~$152 average cost
per task. SoK separately reports 25 distinct 0-days across 10 projects,
12 patched (different scope).

## 2. What decided the outcome [C]

- **Stability beats brilliance.** Atlantis never went dark; per-challenge
  fault isolation, redundant bug-finders, and budget keys per module.
- **Verification throughput + submission discipline > generation quality.**
  Accuracy multiplier punished bursty duplicate submissions (Theori -16.3,
  FuzzingBrain -13.5).
- **Ensemble + orthogonal strategies.** Three independent bug-finders + eight
  patcher architectures.
- **LLMs complement fuzzing** in delta/directed and constraint-heavy inputs
  (regex, URL encoding, Unicode, zlib, symlinks, TLV/PDF/XLSX, indirect calls).
- **Multi-observation validation + post-patch fuzz + reflection** correlate
  with higher patch accuracy (AT 83.8%, TB 79.2%) vs. 23-32% for parallel
  generation without dedup.
- **Minimal covering set** (one patch covers many PoVs) avoids duplicates and
  accuracy penalties.
- **Cheap models + good decomposition** can win: Buttercup took 2nd with
  mid-tier non-reasoning models and the best cost-per-point of the top two.
- **"LLM writes a script, not a payload"**: all six teams doing seed generation
  had the LLM emit Python that generates inputs.

## 3. What failed [C]

- Stability at scale: ~1 TB of compiled artifacts, OOM on a master scheduler,
  silent Java `poi` failures.
- Accuracy-multiplier blowups from bursty duplicate submissions.
- Build-system deviation (FuzzTest/Jazzer overrides).
- Reproduction-criteria mismatch: a stateful bug crashes on the second
  execution; single-execution verifiers discarded valid PoVs.
- Wrong sanitizer: signed integer overflow needs UBSan, not ASan.
- Dedup granularity collapsed distinct bugs.
- Shallow-timeout starvation blocked deeper timeout bugs.
- **Semantic patch incorrectness:** 38-46% of patches that passed build + PoV +
  test-suite were semantically wrong on manual review. Best CRSs were still
  16-21% semantically incorrect.
- Concolic/hybrid fuzzing contributed only 1.7% (Atlantis) and broke
  cross-project instrumentation [R].
- Directed fuzzing found no uniquely-discovered delta bugs [C].
- No-ground-truth patching is high variance; all teams delayed submission.

## 4. Benchmark design lessons [C]

- Score the artifact, not the claim: PoV, patch, SARIF assessment, bundle.
- Accuracy multiplier (tolerant at 90%, brutal at 40%).
- Time decay.
- Bundling with negative value (relational metric).
- Patch scored against all teams' PoVs.
- Organizer-run solvable floor: parallel fuzzing (PF), MultiRetrieval (MR),
  Claude Code (CC) on every CPV; 34/63 PoV-solvable, 31/33 patchable.
- Per-CPV matrices, not aggregates.

Decompilation benchmarks (LLM4Decompile, SK2Decompile, D-LiFT, Decompile-Bench,
DecompileBench, codealign, ReSym) validate against a **fixed observation set**.
AIxCC shows that this oracle passes 38-46% semantically wrong artifacts.
Angerona's `reconstruction_bench` (exit/stdout/stderr on declared inputs)
structurally inherits the same blind spot.

## 5. Angerona strengths vs AIxCC [C]

- Three independent behavioral oracles in `binary_bequiv.py`: Unicorn function
  diff, bubblewrap-sandboxed GDB diff, whole-program CLI diff. Fail-closed;
  matching crashes are not equivalence.
- AI repair loop driven by exact failing inputs.
- Provenance gate in `SupervisorLoop._consolidate` (RARE mitigation).
- Per-run budget authority (`budget_harness.py`): reserve/commit, conservative
  charge, hash-chained, cross-process locked.
- External hash-chained observability with trace/span lineage.
- K isolated trajectories + immutable round seed + spawn planning.
- Lexicographic acceptance (Compile -> Behavior -> Vuln-Preserved -> StructDiff
  -> R2I) and a reconstruction benchmark with preregistration and paired tests.

## 6. Confirmed gaps

| # | Gap | Evidence |
|---|---|---|
| G1 | No fuzzing campaign/corpus/coverage scheduler; `pov_oracle.py` is targeted crash confirmation only | file inspection |
| G2 | Behavioral oracle uses fixed type-aware vectors, not coverage-guided/symbolic discovery | docstring |
| G3 | No sanitizer/optimization matrix (ASan/UBSan/MSan) | grep |
| G4 | Single-execution reproduction; no repeat-N or stateful triggers | docs |
| G5 | No full validation ladder (build -> repro -> tests -> N-repro -> judge -> post-fuzz) | [C]/[I] |
| G6 | Homogeneous K trajectories; no architecturally distinct reconstructors | [I] |
| G7 | No deadline-aware/value-of-information scheduling | [C] |
| G8 | Zero SARIF support | grep |
| G9 | No minimal covering set for observations | [C]/[I] |
| G10 | No reflection/failure taxonomy in the agent layer | grep |
| G11 | Benchmark has no external baseline and no semantic adjudication | VERIFICATION.md |
| G12 | No cross-run corpus/seed reuse | [C]/[I] |
| G13 | No no-ground-truth path with delayed confidence-gated release | [I] |

## 7. Top recommendations (Tier 1: close the verification hole)

**R1. Coverage-guided + symbolic input discovery for the behavioral oracle.**
Fuzz the reconstructed build and original binary with a differential harness;
use SymDec/D-Helix for branch inputs; confirm every symbolic candidate by
concrete machine-code replay.
→ `binary_bequiv.py`, `src/execution/symbolic/`, `symdec_oracle.py`.

**R2. Sanitizer x optimization build matrix; "no finding under one sanitizer"
is inconclusive, not pass.** ASan + UBSan + MSan at -O0/-O1/-O2/-O3.
→ new `src/analysis/build_matrix.py`, gate in `verify.py`.

**R3. Repeat every behavioral check R times; support stateful/multi-execution
triggers.** Record `reproduced_r_of_n`. Organizers ran PoVs 100x; a stateful bug
crashed only on the second run.
→ `binary_bequiv.py`.

**R4. Full validation ladder as the only path to accepted.**
`build -> 1-observation repro -> project/declared tests -> N-observation
repro (cross-block) -> LLM judge -> post-repair differential fuzz`.
→ `loop.py::_verify_understanding_step`, `binary_bequiv.py`.

**R5. Post-reconstruction differential fuzzing as a first-class stage.**
25 s-5 min campaign comparing original vs reconstructed on generated inputs,
diffing return values/output buffers/basic-block traces.
→ new stage in `batch_spine.py`; reuse `insitu_trace_verifier.py`.

**R6. Semantic adjudication in the benchmark; report
auto-pass-but-wrong rate.** Sample accepted reconstructions for blind review;
publish `auto_pass_rate`, `semantic_pass_rate`, and the gap.
→ `benchmarks/reconstruction_bench/compare_quality.py`, `CAMPAIGN.md`.

## 8. Tier 2: agent loop

**R7. Multi-architecture reconstructor ensemble** (deterministic workflow,
autonomous tool-use agent, off-the-shelf coding agent, multi-agent split).
→ `spawn_plan.py`, new `reconstructor_registry`.

**R8. Split localization (RCA) from reconstruction; use multiple observations
for RCA.** → new `src/agents/rca.py`.

**R9. Reflection agent with typed failure taxonomy** (`build | repro | behavior
| timeout | wrong-root-cause | incomplete-fix | functionality-deviation |
new-bug`). → new `src/agents/reflection.py`.

**R10. Minimal covering set** instead of one artifact per observation.
→ `evidence_chain_gate.py`, `loop.py`.

**R11. Precision-first submission; LLM judge may only demote, never promote.**
→ `verify.py`, `finding_evidence.py`.

**R12. Deadline-aware, value-of-information scheduler with time decay.**
→ `spawn_plan.py`, `supervisor.py`.

**R13. No-observation path with delayed, confidence-gated release.**
→ `held_findings` queue in `RunWorkspace`.

**R14. Two-phase skeleton -> skin with different verifiers per phase.**
→ `reconstructor.py`, `decompile_prep.py`.

**R15. Blocking, machine-checkable vulnerability-erasure sink ledger.**
→ `symdec_oracle.py`, `reconstructor.py`.

## 9. Tier 3: evaluation/operations

**R16. SARIF ingestion + triage calibration.** → new `src/analysis/sarif_triage.py`.

**R17. Benchmark around solvable-floor annotation and per-item matrices.**
→ `benchmarks/reconstruction_bench/`.

**R18. Run external baselines** (raw Ghidra, IDA, LLM4Decompile, SK2Decompile,
coding agent) with cost/time. → `compare_quality.py`, `CAMPAIGN.md`.

**R19. Accuracy multiplier + time decay + cost-per-point in internal scoring.**
→ `rebench_eval.py`, `cost.py`.

**R20. Decision traces for post-hoc failure attribution.** → `observability.py`,
`loop.py`.

## 10. What not to copy

- Concolic/hybrid fuzzing as a core module (1.7% contribution).
- Directed fuzzing as a differentiator.
- LLM-judge-centric triage (precision loss).
- Parallel generation without dedup.
- Single master scheduler.
- Uniform per-item timeouts.
- 23-strategy sprawl / framework maximalism.

## 11. One-paragraph answer

AIxCC's real finding is not "LLMs find bugs." It is that **a reliable system
executing known-good techniques beats a brilliant system executing novel ones**,
and that **the binding constraint is verification throughput and submission
discipline, not generation quality**. Angerona already has better verification
honesty than any AIxCC team (fail-closed oracles, provenance gate, hash-chained
audit). The gap is **verification breadth**: one build, one sanitizer, one
execution, fixed inputs, no fuzz, no reflection, no covering-set selection, no
semantic adjudication in the benchmark. R1-R6 close exactly that gap.
