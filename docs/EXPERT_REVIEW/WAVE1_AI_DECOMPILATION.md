# AI Source Reconstruction & Verification Review — Wave 1

Reviewer: AI/LLM-for-binary-analysis researcher (decompilation, code
reconstruction, agentic program analysis). Read-only review, 2026-12-13.

## What is done well

- **Agent-output trust boundary is genuinely strong** (`src/agents/
  output_boundary.py`): size/control/bidi/NFKC checks, instruction-override
  rejection, role impersonation, downstream directives, unauthorized
  verdict/plan/control, envelope breakout, canonical zero-authority JSON
  envelope with SHA-256, strict terminal reviewer verdict, resume byte binding.
- **Prompt threat model is explicit** (`src/agents/prompts.py`): run isolation,
  no old workspaces, no nested agents, no exfiltration, untrusted tool output,
  reviewer must independently reproduce, adversarial critic.
- **Verification vocabulary is honest at the top level**: `DRAFT` if not
  compiled; strict link for whole build; `incomplete` on failure.
- **Repair loop gives concrete feedback**: compiler error, structural family
  scores/diagnostics, region hints, behavioral mismatches, vuln-erasure
  warnings; DDPF conservative fallback; MSSC-checked naming pass.
- **Benchmark scorer is methodologically careful** (`compare_quality.py`):
  project as unit, strict link, unevaluable in denominator, one-sided exact
  paired sign test, stratum regressions, SHA-256 binding, refuses smoke-plan
  superiority.
- **Reproducibility/security engineering above average where wired**: chained
  crash-safe journal, run contract, budget reservations, content-addressed
  context recovery, bubblewrap CLI diff, GDB result file, token redaction.
- **Integration tests prove plumbing**: resume, truncation, config
  invalidation, real compile/StructDiff/Unicorn/CLI differential with stub AI.

## Critical validity problems

### Critical: cross-format/architecture structural verification is not rejected
`compiler_matcher.candidate_profiles()` only tries
`i686-w64-mingw32-gcc` for PE i386; if absent it falls back to native
gcc/clang without `-m32` (`compiler_matcher.py:314-343`). `structdiff.
_load_elf_context()` only parses ELF and defaults to x86_64
(`structdiff.py:261-293`); `diff_function_binaries()` never checks format/arch
(`structdiff.py:852`). WSL `cand_0_gcc_O0.out` is ELF64 x86-64 (`7F 45 4C 46
02 ... 3E`) while target is PE32 i386; report still records `compiled=True`
and structural score 0.459. A wrong-architecture compile can be counted as
`STRUCTURALLY_VERIFIED`.

### Critical: model output written without C/symbol validation
`extract_code_block()` returns the longest fenced block even if JSON
(`cloudflare_ai.py:334-347`); `reconstruct_binary()` falls back to
`{"code": extract_code_block(ai_text)}` (`reconstructor.py:1705-1718`);
`_assemble_and_write_project()` writes `fn.code` unconditionally
(`reconstructor.py:988`). The Windows `helpers.c` contains a raw JSON fragment
for `__NLG_Notify1` ending `"test_vectors": [[0], [1]`. Duplicate
`indirect_call_thunk` in `crypto.c` and `helpers.c`; header declares it twice.

### Critical: vulnerability erasure below behavioral equivalence and absent from badge
`compute_d_score()` tuple is `(compile, behavior, vuln, struct, ...)`
(`decompile_prep.py:605-612`); `compute_trust_badge()` has no vuln-erasure
argument (`reconstructor.py:548-567`). Erased+equivalent tuple
`(1,2,0,...)` beats preserved+unverifiable `(1,1,1,...)`. A model that
silently fixes a real bug can be selected and badged.

### High: no compiler/toolchain preflight; DRAFT written as project
AI client constructed before compiler check; `compile_err` set only after the
first candidate; loop continues rounds/DDPF then writes `src/` anyway.
90 minutes/$0.26 spent on a run that could never compile.

### High: evidence chain is self-referential
`validate_evidence_chain()` compares model-authored notes to model-authored
reconstructed code; docstring says no independent original-binary evidence;
`verified_count=0` hardcoded (`evidence_chain_gate.py:335-340,438`). 11
"corroborated" notes are consistency matches, not binary evidence.

### High: reconstruction bypasses output_boundary; cross-function prompt injection
`reconstructor.py` does not import `output_boundary`. `_build_function_prompt`
puts shared header (model-authored types/prototypes from previous functions)
and callee lines outside `<untrusted_binary_data>` (`:817-819`, `:788-797`);
only strings/decomp/disasm fenced (`:840-843`). `_build_repair_prompt` inserts
structural diagnostics (can contain original strings) unfenced (`:861-875`);
security-review prompt inserts verification map unfenced (`:2205-2211`). A
malicious binary can inject instructions into `types_and_structs`, persisted in
the shared header for every later function.

### High: `max_functions` selects smallest leaf/CRT functions
`order_functions_bottom_up()` sorts ready functions by `(len(deps), size,
name)` (`:524-539`); truncation (`:1155-1162`). Windows run selected 3-9 byte
thunks/CRT helpers; unpacker `FUN_00402000` not selected.

### High: PE/i386 behavioral/symbolic/trace verification unsupported but CLI claims PE
Unicorn only x86_64/AArch64 (`binary_bequiv.py:377-398`,
`insitu_trace_verifier.py:147-164`); SymDec only AMD64/AArch64
(`symdec_oracle.py:121-131`); GDB/CLI Linux/bwrap-oriented. CLI advertises
ELF/PE/Mach-O (`cli.py:2771`). For the actual target: 0 behavioral evidence,
0 symbolic seeds, 0 trace diff.

### High: silent model fallback confounds attribution/reproducibility
`CloudflareAIClient.chat()` builds primary+fallback chain and switches on
errors (`cloudflare_ai.py:624-724`); `reconstruct_binary()` never disables
fallback. 5-function run used glm-5.3 and inkling-2-small, with qwen/deepseek
billed; `run.json` records only glm-5.3. Cannot attribute per function or
reproduce provider comparison.

### High: no cost/latency budget
`ReconstructConfig` has max_functions/max_rounds/request_timeout/
sse_wall_budget but no max USD/tokens/wall. `UsageLedger` records cost but
never stops. 30,083-token completion for a call configured `max_tokens=16384`.
40-function run can take hours/unbounded spend.

### High: `is_main` picks `___tmainCRTStartup` as main for PE
`detect_main_function_name()` falls back to first non-boilerplate callee of
`entry` (`:482-499`); for this PE, entry calls `___tmainCRTStartup`, so it
becomes main and is forced to `int main(int argc, char **argv)`
(`:811-814`). Actual user entry `FUN_004018f0` is called inside. Writeback
would rename CRT startup to main.

### High: PE globals not recovered; strict link cannot succeed
`binary_globals.recover_binary_globals()` handles ELF only and returns empty
for PE (`binary_globals.py:262-300`). `main.c` references
`DAT_00413eb8`/`DAT_004132e0`; no `globals.c`. Makefile cannot produce a
program.

### High: security review is one model on reconstructed code, not binary
`run_security_review` sends written sources + verification map to one reviewer
(`:2199-2227`); never sees original decompilation/binary. `docs/review.md`
empty; `docs/findings.md` just generated guide. Cannot catch reconstruction
errors.

### Medium: DRAFT writeback not gated
Mutations created for any `clean_name != original_name` regardless of badge
(`:2075-2112`). Windows `writeback_plan.json` includes DRAFT
`___tmainCRTStartup -> main` and `indirect_call_thunk_2` (symbol mismatch).

### Medium: R2I/D-score/StructDiff unvalidated
R2I starts at 0.72 and gives 0.94 to one-line `target();`
(`decompile_prep.py:488-567`). Windows report `average_r2i=0.8522` with
`compiled=0/5`. StructDiff is custom five-family, not BinDiff, not validated.

### Medium: model `test_vectors` requested but never used
Prompt asks 4-8 diverse vectors (`:814`, `:745`); `_evaluate_candidate()`
never reads `parsed_obj["test_vectors"]`; `ReconstructedFunction` has no field.
Behavior uses `generate_test_vectors()` + SymDec.

### Medium: behavior verification narrow
Unicorn compares return/out-buffers; CLI compares exit/stdout/stderr. No
memory/file/global/concurrency equivalence. Badge legend says "Declared Test
Suite" but suite is generated.

## Missing pieces

- No PE/Mach-O benchmark; targets are tiny Linux x86-64 ELF.
- No actual Angerona candidate result in benchmark; only raw Ghidra/IDA
  baselines 0/3.
- No baseline comparison vs LLM4Decompile, SK2Decompile, D-LiFT, ReSym,
  Agent4Decompile, AIxCC.
- No human evaluation of readability/correctness.
- No prompt/response hashes or per-call events in reconstruction workspace.
- No signed reports; compare_quality binds self-attested reports.
- No multiplicity correction across baselines/strata.
- No Windows agent path (`fcntl`); reconstruction resume tests skipped on
  Windows.
- No tests for truncated JSON, duplicate symbols, cross-arch compile, DRAFT
  writeback, vuln-erasure badge, PE globals.

## Scientific defensibility

As a negative result, yes: 0/5 compiled, 0 structural, 0 behavioral, all
DRAFT, strict link failed, incomplete. As a positive claim, no: no held-out
Angerona result, no baseline comparison, no validated correctness metric;
evidence chain self-consistency; structural score can compare different
architectures; behavioral oracle does not run on target arch; readability not
validated. "Angerona reconstructs verified source" is ahead of evidence.

## Score: 4/10

| Dimension | Score |
|---|---:|
| Prompt design (agent swarm) | 7/10 |
| Untrusted-data fencing | 5/10 |
| Hallucination controls | 5/10 |
| Model routing | 3/10 |
| Repair loop | 6/10 |
| K-candidate selection | 3/10 |
| Verification gates | 3/10 |
| Benchmark methodology | 6/10 |
| Reproducibility | 4/10 |
| Cost/latency | 2/10 |
| Evaluation validity | 2/10 |
| Scientific defensibility | 3/10 |
| **Overall** | **4/10** |

Verdict: do not adopt as a reconstruction/verification oracle. Approve a
constrained pilot only: Linux x86-64 ELF, gcc/clang, bwrap/prlimit, GDB,
Unicorn; curated 10-30 security-relevant functions; fixed primary model,
fallback disabled, cost/latency cap, prompt/response hashes; human review of
every DRAFT; no writeback; no automated vulnerability conclusions.

## Top 10 fixes

1. Fail closed on unsupported target/compiler before any model call; write
   only `drafts/` if unavailable.
2. Validate model output before writing (strict JSON, C, symbol definition,
   duplicate/prototype checks, quarantine invalid).
3. Make vulnerability erasure a hard gate above behavior in rank tuple and
   badge.
4. Wire `output_boundary` into reconstruction; fence shared header,
   prototypes, callee lines, struct hints, globals summary, repair diagnostics,
   security-review map.
5. Select security-relevant functions (entry reachability, string/xref hits,
   crypto/parser/auth indicators, size; exclude CRT/library; use
   KEY_FUNCTIONS.json).
6. Fix `is_main` for PE/MSVC (real user entry or refuse to rename CRT).
7. Add callers/xrefs/data refs to prompt; use model `test_vectors`.
8. Add cost/latency budgets + per-call telemetry; record fallback path,
   prompt/response hashes, latency; disable fallback in benchmarks.
9. Ground evidence chain in raw decompilation/binary; check line hints,
   strings, addresses; remove hardcoded verified_count=0 or rename to
   self-consistency.
10. Run a real held-out benchmark with actual Angerona candidate, fixed model,
    no fallback, LLM4Decompile/SK2Decompile/raw Ghidra baselines; publish
    project-level paired results and cost/latency.

Also: gate writeback on badge; add PE global recovery or refuse PE; add i386
Unicorn or mark unverifiable; add regression tests for truncated JSON,
duplicate symbols, cross-arch compile, vuln-erasure ranking.
