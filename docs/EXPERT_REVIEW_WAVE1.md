# Expert Review Wave 1 — State-of-the-Art Program

## Purpose

This document tracks the expert-review -> fix -> benchmark -> competition-gap
loop for Angerona. The goal is not to collect opinions; it is to convert
independent expert evidence into a prioritized, testable roadmap.

## Wave 1 reviewers

| # | Persona | Focus |
|---|---|---|
| 1 | Principal Binary RE Engineer | decompilers, types, C++, stripped/PE/ELF, StructDiff/behavioral verification |
| 2 | AI/LLM Binary Analysis Researcher | prompts, hallucination, agent loop, reconstruction evaluation |
| 3 | Offensive Security / Vuln Research Lead | sinks, reachability, PoV, symbolic/fuzzing, AIxCC comparison |
| 4 | DFIR / Malware Analyst | triage, packing, anti-analysis, evidence, detonation, Android malware |
| 5 | Data Engineering / Graph & ML Infra | analysis graph, scale, persistence, indexing, benchmarks |
| 6 | Security Systems / Sandbox & Supply Chain | isolation, credentials, fail-closed, CI, Windows portability |
| 7 | CTF / RE Competition Champion | time-to-answer, workflow, competition-critical features |
| 8 | Android / Mobile RE Expert | APK coverage, DEX, Frida, packers, verdicts |
| 9 | Product / Adoption Engineer | onboarding, docs, UX, pricing, team adoption |
| 10 | Solana / Blockchain RE Expert | BPF, Anchor, CPI/PDA, EVM, multi-engine fusion |
| R1 | RE Competition Historian | Flare-On, DEF CON, Google CTF, PlaidCTF, HITCON, SECCON, CSAW, AIxCC, Pwn2Own |
| R2 | AIxCC / Autonomous RE Researcher | winners, open-source systems, SOTA decompilation/verification |

## Questions every reviewer answers

1. What is done well? (evidence: paths/functions)
2. What is wrong, risky, or missing? (severity + evidence)
3. Would you use it daily / on a big real project? Why?
4. Would you recommend it to teammates? Why/why not?
5. Top 10 fixes ranked by impact vs effort.
6. Competitive gap vs SOTA.
7. Score 1-10 and adoption verdict.

## Wave 1 evidence already available

- Real PE installer (`idman643build20.exe`, SHA-256
  `7ae9a65a...e3bd`) analyzed end-to-end.
- Stub: 272 functions, 271 decompiled.
- Overlay: 188 files / 26.1 MB extracted (45 PEs, 56 text, 4 CHM, 3 ZIP,
  6 BMP, 1 MSFT).
- Main installer `IDM5.tmp`: 22,616 functions, 21,828 decompiled.
- AI reconstruction (5 functions, Windows, no compiler): readable C, but all
  `DRAFT`, `compiled=0`, `strict_link_failed`.
- WSL Ubuntu 24.04 verified environment: Ghidra ready, Java 21, gcc 13.3,
  clang 18.1.3, bwrap, GDB, objdump, Angerona venv.
- Harness: `scripts/angerona_autore.py` (overlay -> export -> reconstruct).
- Windows portability bugs found: `Config.analyze_headless` (Unix script),
  `RunWorkspace._save_meta` (O_DIRECTORY fsync), `ObservabilityLedger`
  (`fcntl`/`dir_fd`), `Config.runs_dir` missing, cp1252 text I/O.

## Fix policy

Every accepted fix must have:

1. A linked reviewer finding (persona + evidence).
2. A focused regression test (success, failure, missing dependency, security
   boundary where applicable).
3. A real-target or benchmark check when the fix affects analysis quality.
4. No weakening of fail-closed semantics.
5. A documented status in `docs/codebase/` when externally visible.

Priority order:

- P0: correctness/security bugs, false verification, credential/isolation
  failures, Windows hard failures.
- P1: analysis quality gaps with benchmark evidence.
- P2: workflow/adoption/performance.
- P3: research bets.

## Wave loop

```
Wave N reviews
  -> synthesize consensus + contradictions
  -> pick P0/P1 fixes
  -> implement + tests
  -> run real-target/benchmark checks
  -> competition-gap research
  -> Wave N+1 reviews on the new baseline
```

## Preliminary research findings (AIxCC/SOTA agent)

Full report: `docs/EXPERT_REVIEW/WAVE1_AIXCC_SOTA.md`.

- AIxCC winner: Team Atlanta (Atlantis) 392.8; Trail of Bits (Buttercup) 219.4;
  Theori (RoboDuck) 210.7. Stability and submission discipline decided the
  podium; Theori lost 16.3 points to an accuracy penalty.
- 38-46% of AIxCC patches that passed build + PoV + test suite were
  **semantically wrong** on manual review. The same blind spot applies to
  fixed-input decompilation benchmarks, including Angerona's current
  `reconstruction_bench`.
- Angerona already has strong verification honesty: fail-closed Unicorn/GDB/CLI
  oracles, provenance gate, per-run budget authority, hash-chained
  observability, K-isolated trajectories.
- The main gap is **verification breadth**: one build, one sanitizer, one
  execution, fixed inputs, no fuzzing, no reflection, no covering-set
  selection, no semantic adjudication.
- Top six fixes: (R1) coverage-guided + symbolic input discovery; (R2)
  sanitizer x optimization matrix; (R3) repeat-N + stateful triggers; (R4)
  full validation ladder; (R5) post-reconstruction differential fuzzing; (R6)
  semantic adjudication in the benchmark.

## Preliminary competition findings (RE competitions agent)

Full report: `docs/EXPERT_REVIEW/WAVE1_RE_COMPETITIONS.md`.

- Winners win by **orchestration and experimental loops**, not by having the
  best decompiler. They detect the real format, capture the real runtime,
  reconstruct missing semantics, and verify a concrete flag/PoC.
- Four recurring problem families: runtime-generated code (JIT/unpacking/
  self-modification), custom VMs/ISAs, unusual containers/architectures, and
  constraint-solving checkers.
- Tools fail at boundaries: packer->runtime, static->JIT, managed->native,
  binary->HDL, source->firmware, userland->kernel/hypervisor.
- Scale and anti-debug are recurring differentiators (`nloads` 13,613
  binaries; Flare-On `10000` 10,000 resources; SECCON `packed` decoy UPX).
- First three foundations to build: (1) CTF benchmark runner; (2) challenge
  dossier/toolchain router; (3) runtime/exception/VM capture + graph fusion.
- Twenty capability recommendations are mapped to competitions and suggested
  benchmarks in the full report.

## Preliminary data-layer findings (Data/Graph agent)

Full report: `docs/EXPERT_REVIEW/WAVE1_DATA_GRAPH.md`.

Measured on the real 21,828-function export:

- **44.7% duplicate edges**: 170,087 -> 94,005 unique `(src,dst)`; NetworkX
  `DiGraph` silently drops 45% of edge multiplicity.
- **No instruction/block nodes**: the "CFG" is synthesized from decompiled C
  text with fabricated addresses (`cfgs.json` has `mnemonic: "void"`).
- **Similarity ingest is O(F^2)**: measured 6.35 s/file -> **38.5 h** for
  21,828 files; query cap allows ~45 functions against a 21.8k corpus.
- **Graph persistence is write-only**: 89 MB JSON, no schema_version, no query
  layer, no production `load_json` caller.
- **Checkpointing is unwired**: no production callers; insert rollback writes
  `"null"` instead of deleting.
- **Windows core is POSIX-only**: 217 failed tests, 82 `fcntl` failures.
- **Benchmark matrix is vacuous**: empty `cfg_edges` oracles make
  `cfg_edge_recall` pass by definition; n=1; not in CI.
- **Address bug**: `"00403f00"` lookup returns None (zero-padded hex).
- **Token quality**: median 5 tokens/function; >50% skipped as low-info.

Score: **4/10 as a data/graph platform**. The audit/observability patterns
are strong; the data layer is not ready for 20k+ corpora or multi-binary
graphs.

## Preliminary AI reconstruction findings (AI decompilation agent)

Full report: `docs/EXPERT_REVIEW/WAVE1_AI_DECOMPILATION.md`. Score **4/10**.

- Strong: `output_boundary.py`, prompt threat model, honest badges, repair
  feedback, benchmark protocol, journal/resume.
- Critical: cross-format/arch structural verification not rejected (PE32
  i386 target compiled as ELF64 x86-64 and scored 0.459); model output written
  without C/symbol validation (JSON fragment in `helpers.c`, duplicate
  `indirect_call_thunk`); vulnerability erasure ranks below behavior and is
  absent from the badge.
- High: no compiler preflight (90 min/$0.26 on a run that could never
  compile); evidence chain self-referential; reconstruction bypasses
  `output_boundary` (cross-function prompt injection via shared header);
  selection picks 3-9 byte thunks/CRT; PE/i386 behavioral/symbolic/trace
  unsupported but CLI claims PE; silent model fallback; no cost/latency
  budget; `is_main` picks `___tmainCRTStartup`; PE globals not recovered;
  security review sees reconstructed code, not binary.
- Verdict: do not adopt as a reconstruction/verification oracle; constrained
  Linux x86-64 ELF pilot only.

## Preliminary Android findings (Android agent)

Full report: `docs/EXPERT_REVIEW/WAVE1_ANDROID.md`. Score **6/10**.

- Strong: immutable APK snapshot, DEX semantic reconciliation (exact
  class/method/code-unit/smali round-trip), DEX relationship index, APK member
  conservation, runtime DEX provenance, AVD/Frida lifecycle, anti-theatre
  attestation, AI read-receipt ledger.
- Critical: any APK with a native library returns `status="error"` and is
  barred from AI review without a signed ownership manifest/universe/lane
  epoch that is not generatable in-repo; dynamic lane requires an absent
  root-owned containment controller; global coverage gating poisons the whole
  report; finding explosion makes AI closure mathematically unreachable;
  AI inventory triplicates code and truncates.
- High: manifest cleartext gated on TLS-stack guess; NSC XML never parsed;
  packer DB wrong labels/loose substrings/no manifest heuristics; Windows
  `fcntl` import fails; `--no-rules` still runs dex_semantic; smali corpus
  loses file attribution/truncates; split APK/AAB unsupported; resolver tables
  mislabelled as exported; cert registry only Signal; REFUSAL/
  NOT_APPLICABLE never emitted; no real-APK evidence.
- Verdict: conditional pilot as an evidence bundle, not a primary mobile
  scanner.

## Preliminary offensive-security findings (Offensive Security agent)

Full report: `docs/EXPERT_REVIEW/WAVE1_OFFENSIVE_SECURITY.md`. Score **4/10**
(3/10 vulnerability discovery, 6/10 evidence-first workbench).

- **8 sinks / 0 reachable is a false negative**: import nodes have
  `imports`/`references` edges, not `calls`; BFS follows only `calls`. The
  main installer's 215 `_sprintf`, 337 `_memcpy`, 64 `_strncpy`, 5
  `wsprintfA/W` calls are invisible because `_normalize_name` does not strip
  leading `_` and the catalog lacks those names.
- **PoV oracle confirms reachability as CONFIRMED**: angr "reached" or any AFL
  crash -> confirmed; input deleted; `_claimd_vuln` takes the first `0x`.
- **ASan proxy never calls the function**: malformed harness regex, appends
  empty main, `(void)func;`, unsandboxed, tautological crash_confirmed.
- **PE32 i386 has no behavioral/symbolic/trace verification** (Unicorn, GDB,
  CLI, SymDec are 64-bit or ELF-only), while the CLI claims PE.
- **Evidence chain circular**: `verified_count=0` hardcoded; corroboration
  against the LLM's own reconstructed code.
- **Blocking gates false-positive** on backticked API names, code snippets, and
  "command injection"; correct reports fail.
- **Behavioral ladder is compile-only**: no reference, `behavior_ok` always
  false; `bequiv.behavioral_check` has no auto-main.
- **Sink analysis is name-only**, no taint/arguments/exploitability; slice
  status can be "confirmed" from prose.
- Verdict: do not adopt as a vulnerability scanner; WSL/ELF pilot only.

## Preliminary security-systems findings (Security Systems agent)

Full report: `docs/EXPERT_REVIEW/WAVE1_SECURITY_SYSTEMS.md`. Score **6.5/10**.

- **Agent FS sandbox fails open** when bwrap is missing on the normal
  supervisor/worker path (`isolation_required` false); run contract records the
  requested value, not the effective one.
- **Default path has unrestricted egress**; prompt injection can exfiltrate the
  sample/corpus/paths.
- **Output boundary quarantines legitimate prose**: "Bypass the license policy
  check...", "Ignore the context switch...", "System: Windows GUI...",
  "Reviewer must verify..." all rejected; whole report replaced.
- **`Config.runs_dir` missing** crashes `reconstruct` without `--output-dir`.
- **Windows broken**: cp1252 `--help`, `fcntl` import, `os.open(dir)`, Unix
  analyzeHeadless.
- **Authoritative state in model-writable run root** (`audit_state`,
  `raw/audit_budget`, `raw/.leases`).
- **Parser sandbox weaker** than agent sandbox (`--ro-bind / /`).
- **`capture_tree` can kill the run** at 1 GiB/100k files.
- **Supply chain**: no lockfile/hashes, no pip-audit/SBOM/Dependabot,
  unpinned frida-tools, tests as root with `sudo -E`.
- **netns path untested**; `lo` may be down in a fresh netns.

## Wave 1 synthesis (12 reviewers)

Reviewers: AIxCC/SOTA research, RE-competition research, product/adoption,
data/graph/ML infrastructure, Android/mobile RE, AI decompilation research,
security systems/sandbox/supply chain, offensive security/vulnerability
research, CTF/time-pressure, DFIR/malware analysis, Solana/SBF, principal
binary RE. Reports live in `docs/EXPERT_REVIEW/WAVE1_*.md`.

### Scores

| Reviewer | Score | Verdict |
|---|---:|---|
| Product / adoption | 5/10 | Pilot only; do not standardize |
| Data / graph platform | 4/10 | Do not adopt as data layer |
| Android | 6/10 | Conditional pilot as evidence bundle |
| AI decompilation | 4/10 | Do not adopt as verification oracle |
| Security systems | 6.5/10 | Conditional Linux pilot, disposable VM |
| Offensive security | 4/10 | Do not adopt as vulnerability scanner |
| CTF | 4/10 (6/10 Linux batch) | Hold as primary; sidecar only |
| DFIR | 5/10 | Conditional static deep-dive |
| Solana | 4/10 | Hold; secondary evidence layer |
| Principal binary RE | 5/10 | Pilot only |
| AIxCC/SOTA research | n/a | Verification breadth is the bottleneck |
| RE competitions research | n/a | Winners win by orchestration/experimental loops |

Mean of numeric scores: **~4.8/10**. The spread is informative: every reviewer
rates the evidence/audit architecture 8-9/10 and the core analysis/data layer
2-4/10.

### Consensus strengths

1. **Evidence and audit engineering is best-in-class for OSS RE tooling.**
   Hash-chained external ledger, content-addressed artifacts, target snapshots,
   resume receipts, signed replay bundles, secret redaction, untrusted child
   spools. Multiple reviewers said they would borrow these patterns.
2. **Deterministic bulk export works at real scale.** 21,982 functions,
   21,828 decompiled, per-function C, call summary, strings/imports/symbols,
   manifest and ledger. This is the strongest product artifact.
3. **Honest failure semantics.** DRAFT badges, `strict_link_failed`,
   `incomplete`, partial manifests, explicit limitations. Reviewers repeatedly
   contrasted this with the overclaims elsewhere.
4. **Android DEX work is genuinely novel.** Per-DEX semantic reconciliation
   (class/method/code-unit/smali round-trip), byte-exact relationship index,
   APK member conservation, runtime DEX provenance, AI read-receipt ledger.
5. **Agent trust boundary is strong where wired.** Output boundary, typed
   terminal verdicts, untrusted envelopes, sealed memfd handoff, run isolation
   prompts, adversarial reviewer.
6. **Network guard/sandbox design is strong when engaged.** Exact endpoint
   allowlist, SNI pinning, DNS pinning, metadata deny, seccomp, dir-fd
   confinement, sealed FDs.
7. **Itanium C++ RTTI/vtable recovery is unusually rigorous.**
8. **Benchmark protocol is well-designed** (preregistration, paired test,
   power analysis, unevaluable in denominator) even though the candidate was
   never run.
9. **Documentation is unusually candid** about Linux-first, partial Android,
   unqualified Solana, unmeasured live-model quality.

### Consensus critical findings (ranked)

1. **Windows first-run is broken or falsely "ready".** `--help` cp1252 crash,
   `fcntl`/`resource` imports, `os.open(directory)`, `O_DIRECTORY`, Unix
   `analyzeHeadless`, `Config.runs_dir` missing, PATH separator `:`, JDK 17
   reported ready for Ghidra 12.1.3. Every reviewer who touched Windows found
   it. The real export required harness shims.
2. **There is no instruction-level analysis.** Full Ghidra/IDA exports contain
   no disassembly; `AnalysisGraph` has zero instruction/block nodes; `CFGSpine`
   parses decompiled C as if it were assembly and fabricates addresses. CFG,
   indirect-flow, stack-frame, pseudocode, taint and slices are therefore
   empty or fictional.
3. **Sink reachability was broken and the catalog misses real APIs.** Import
   nodes had no caller `calls` edges, so the real stub reported 8 sinks/0
   reachable; the main installer's 215 `_sprintf`, 337 `_memcpy`, 64
   `_strncpy`, 5 `wsprintf` sites were invisible because normalization did not
   strip `_` and the catalog lacked Windows CRT names.
4. **Reconstruction output was not a buildable project.** 5 functions, 0
   compiled, all DRAFT, `strict_link_failed`; JSON fragment in `helpers.c`;
   duplicate `indirect_call_thunk`; CRT startup labeled `main`; missing PE
   globals; no compiler preflight; 90 minutes/$0.26 spent on a run that could
   never compile.
5. **Verification validity was broken.** PE32 i386 was compiled as ELF64
   x86-64 and still counted `compiled=True` with structural score 0.459;
   vulnerability erasure ranked below behavioral equivalence and was absent
   from the badge; evidence chain was self-referential (`verified_count=0`
   hardcoded); behavioral ladder was compile-only.
6. **Data layer: 44.7% duplicate edges, 89 MB write-only JSON, 38.5 h
   similarity ingest, ~45-function query cap, unwired checkpointing, vacuous
   benchmark matrix.** Measured on the real 21,982-function export.
7. **Security defaults fail open.** Missing bwrap silently disables the agent
   filesystem sandbox on the normal path; the run contract records the
   requested value, not the effective one; default egress is unrestricted;
   output boundary quarantines legitimate RE prose ("bypass the license policy
   check", "ignore the context switch", "System: Windows GUI", "reviewer must
   verify").
8. **Android gates make real APKs fail.** Any `.so` -> `status="error"` and AI
   block without a signed ownership manifest/universe/lane epoch; the dynamic
   lane needs a root-owned containment controller that is not shipped; one
   opaque asset or `:remote` process downgrades every finding to
   INCONCLUSIVE; finding floods make the AI closure gate unreachable.
9. **PE32/MSVC support is the weakest configuration.** 8-byte pointers and
   LLP64-incorrect `long` on a 32-bit target; 0 MSVC classes recovered from 889
   `vftable` references; no PE32 Unicorn/StructDiff; Linux-only Makefile and
   global recovery; `is_pie`/stack-protector wrong.
10. **Product/UX/differentiation is unproven.** 48 commands, jargon, no
    one-command install, web defaults to unavailable tools, Cloudflare-only
    sequential reconstruction, no head-to-head benchmark, no SARIF/CI/SSO,
    commercial/legal signals thin.

### Contradictions to resolve

- "Local-first" vs Cloudflare-only reconstruction.
- "Windows IDA extraction tested" vs broken Windows first-run.
- "Whole-project reconstruction" vs 40-function default and 90 min for 5.
- "Verified reconstruction" vs 0 compiled and self-consistency evidence.
- "Evidence corroborated" vs tokens matched against the model's own code.
- "Engine-agnostic graph" vs differing metadata semantics and 200-edge caps.
- "CFG spine / dominators" vs no instruction data.
- "Android runtime containment" vs an absent controller.
- "Independent multi-model security audit" vs one model reading reconstructed
  code, never the binary.
- "Benchmark superiority" vs no Angerona candidate result.

### Adoption verdicts

- **Research lab / consultancy, Linux/WSL, small ELF targets, human verifier:**
  conditional pilot. The audit/evidence value is real.
- **Windows-only IDA shop, air-gapped/local-model requirement, production
  DFIR/AppSec, mobile-as-primary, Solana-as-primary, vulnerability scanner:**
  do not adopt yet.
- **Teams that want the patterns:** borrow `ObservabilityLedger`,
  `similarity_corpus`, resume receipts, DEX semantic reconciliation, output
  boundary, network guard.
- **Product verdict:** 5/10, pilot only; do not standardize.

### Top 20 fixes (consensus, impact-ordered)

1. Windows P0: `runs_dir`, UTF-8 stdio, guarded `fcntl`/`resource`,
   `O_DIRECTORY`/dir-fd fallbacks, `analyzeHeadless.bat`, `os.pathsep`, JDK
   version gate, Windows-safe secure artifacts, Windows CI.
2. Fail-closed agent sandbox; explicit `--allow-unsandboxed`; record effective
   `AGENT_FS_SANDBOX_ACTIVE`/reason in the run contract.
3. Edge dedup + function->import `calls` edges + shared address normalization
   (`ram:`, `addr(...)`, zero-padded).
4. Instruction-level export and real CFG/indirect-flow, or remove synthetic
   CFG and mark it unavailable.
5. Reconstruction preflight: require compatible compiler/format/arch; bind
   `analysis.json` to target SHA-256; write only `drafts/` without a compiler.
6. Validate model output before writing: reject JSON, require the claimed
   symbol, dedupe symbols/addresses, synthesize or quarantine unresolved
   externals, do not emit a Makefile until it builds.
7. Vulnerability erasure as a hard gate above behavior in the rank tuple and
   badge; gate writeback on badge.
8. Security-relevant function selection + explicit `--functions`; PE
   `WinMain`/CRT entry detection.
9. Provider abstraction (Cloudflare, OpenAI-compatible, local), budgets,
   per-call telemetry, fallback attribution.
10. Similarity ingest O(F) and remove/raise the 1M dot-product cap; batch
    cosine as a GEMM; reuse FAISS.
11. Output-boundary calibration + benign RE prose regression corpus.
12. Sink catalog/normalization/call-site addresses; then argument-aware taint
    and exploitability.
13. PE32/LLP64 type model: pointer size and `long` width threaded through
    type recovery, structs, StructDiff, Unicorn.
14. MSVC RTTI/COL parsing and namespace-preserving symbol export.
15. Android: per-lane native refusal instead of `status="error"`; ship a
    containment-receipt mode; per-finding coverage; collapse finding floods;
    parse NSC XML; split APK/AAB support.
16. Wire checkpointing (per mutating stage, real old/new, delete on
    `old=None`) and move audit/budget/lease state outside the model-writable
    root.
17. Graph persistence: schema version, atomic writes, compact JSONL/SQLite or
    DuckDB, indexes, incremental update, multi-binary namespacing.
18. Benchmark rigor: non-empty CFG oracles, address-based one-to-one matching,
    N>=30 binaries, CIs, real engine runs in CI, actual Angerona candidate vs
    LLM4Decompile/SK2Decompile/raw Ghidra/IDA.
19. Head-to-head benchmark and a redacted sample report; publish strict-link
    rate, behavior match, analyst time, cost, false positives.
20. Product/team surface: SARIF 2.1.0, GitHub Action, baseline suppression,
    one-command install, curated five-workflow CLI, `/reversed/` gitignore,
    docs/positioning cleanup, supply-chain hardening (lockfile, pip-audit,
    SBOM, Dependabot).

### What "state of the art" requires

**0-30 days (credibility):** Windows P0, fail-closed sandbox, edge/import/
address fixes, reconstruction preflight + output validation + vuln gate,
security-relevant selection, similarity ingest/query, output-boundary
calibration, `/reversed/` hygiene, honest docs.

**30-90 days (differentiation):** instruction-level export + real CFG,
PE32/LLP64 types + MSVC RTTI, provider abstraction/local models + budgets,
head-to-head benchmark, SARIF/CI, Android per-lane refusal/containment/
per-finding coverage, graph persistence.

**90-180 days (platform):** real data store (SQLite/DuckDB/Neo4j), taint/
exploitability, fuzzing/PoV loop, multi-binary corpus and incremental
analysis, team workflow/SSO, signed releases/SBOM, Android split APK and
real-device fleet, Solana account/CPI/PDA rule pack and runtime qualification.

### Fixes implemented in this wave (verified on Windows)

- `Config.runs_dir`, platform-aware `analyzeHeadless`, JDK-minimum readiness,
  `os.pathsep`.
- UTF-8 stdout/stderr reconfiguration (`--help` now exits 0 under a pipe).
- Guarded `fcntl`/`resource`, Windows branches for workspace directory fsync,
  observability mirror/child spool, secure artifacts, audit state, context
  harness, retry lease; Windows-safe temp names.
- Edge dedup, `ram:`/zero-padded address normalization, function->import call
  edges, sink normalization/catalog additions. Real stub now reports 19 sinks
  / 18 reachable (was 8/0) and surfaces `_memcpy`, `_wcsncpy`, `_strcpy_s`,
  `wsprintfA/W`, `GetProcAddress`, `CreateProcessW`.
- Similarity canonicalization O(1) per file; 200-file ingest measured at
  ~4.0 s (20 ms/file) instead of 6.35 s/file.
- **Instruction-level data for selected exports:** `REDump.java` now emits
  `disassembly` with `operands`/`size` when `maxFuncs > 0`; `AnalysisGraph`
  creates instruction nodes and function→instruction `contains` edges;
  `CFGSpine` infers missing sizes and builds real basic blocks. Real
  `FUN_00402000`: **267 instructions, 47 blocks, depth 36** (was a single
  synthetic block). Full 21k-function exports still omit disassembly to keep
  size bounded.
- **Real CTF corpus (4 public binaries):** language/runtime and protection
  detection are **4/4 correct** — FLARE-On `frog` (Python/PyInstaller),
  `checksum` (Go 1.22.2), `fullspeed` (.NET NativeAOT), and Google CTF
  `x86perm` (C/GCC + encrypted section). Stripping detection is 4/4 correct.
  Corpus: `benchmarks/ctf_corpus/`; report:
  `benchmarks/ctf_corpus/detection_report.md`; writeup gap analysis:
  `benchmarks/ctf_corpus/WRITEUP_GAP_ANALYSIS.md`; real AI reconstruction:
  `benchmarks/ctf_corpus/x86perm_AI_RESULT.md` (`main` compiled 1/1,
  StructDiff 0.757, permutation decryptor recovered).
- **Language-aware reconstruction gate:** Go, Python/PyInstaller, C#/.NET
  NativeAOT (and other non-C runtimes) are refused for C reconstruction unless
  `--allow-non-c-reconstruction` is passed; the tool no longer pretends a Go/
  Python/.NET image is C.
- **PE32/LLP64 type model:** `pointer_size` and `binary_format` thread through
  TypeFlow, TypeRecovery, and pcode struct recovery. Real PE32 stub: **167/209
  fields are 4-byte**, only 3 are 8-byte (was 55 8-byte); `long` is 32-bit on
  Windows, `size_t`/pointers follow the target width.
- **MSVC class inventory:** `CppRecoveryAgent` now recognizes
  `Class::vftable`/`Class::vftable_meta_ptr` names and harvests
  `Class::vftable` text from decompiled functions as low-confidence class
  inventory. Real full installer: **370 classes** recovered (was 0), marked
  `decompiled_vftable_text_only`; method/RTTI proof is still not claimed.
- **Graph persistence:** `AnalysisGraph.save_sqlite()` writes indexed
  `nodes`/`edges` tables for callers/callees/kind queries; the JSON document
  remains the audit artifact. `save_json()` is atomic and versioned.
- **Android `--no-rules`:** DEX semantic reconciliation is now skipped
  (`status="skipped"`, `reason="--no-rules"`) instead of running baksmali/
  smali rebuild/decoding passes anyway.
- **Android native lane:** missing ownership manifest/universe/lane epoch is
  now a per-lane `status="refusal"` instead of `status="error"`; non-native
  static evidence and AI review continue, and the refusal is recorded without
  poisoning the whole report. The AI materializer skips ELF/polyglot bytes with
  `limitation="native-lane-refused"` instead of raising, and partial routing
  inputs are treated as refused.
- Provider abstraction + budgets: `--provider cloudflare|openai-compatible`,
  `--api-base`, `--api-key-env`, `--max-cost-usd`, `--max-wall-seconds`.
  Local/self-hosted OpenAI-compatible endpoints no longer require Cloudflare;
  budgets stop before the next function and leave the run incomplete. See
  `docs/AI_PROVIDERS.md`.
- Reconstruction: compiler/format preflight, analysis-SHA binding, security-
  relevant selection, explicit `--functions`, PE user-entry detection
  (`FUN_004018f0`), code/symbol validation, duplicate rejection, vulnerability-
  erasure hard gate, badge gating, link stubs, PE `windows.h` + `DAT_*` externs.
- Output boundary calibrated; benign RE prose accepted, control directives
  still quarantined; regression tests added.
- Claim verification: backticked API names are no longer treated as string
  literals; code snippets no longer become import claims; "command injection"
  no longer demands process-injection APIs; provenance is checked for factual
  reports.
- PoV oracle: angr reachability and any AFL crash are no longer `CONFIRMED`;
  they are `reached`/crash-only evidence until a replayable sink crash exists.
- ASan proxy: harness regex fixed and the function is actually invoked; a
  non-vulnerability sanitizer signal is no longer labeled `crash_confirmed`.
- `tests/test_agent_output_boundary.py` 24/24 passing on Windows; 12 Wave-1
  regression tests passing.
- **PE32 compile smoke (WSL + i686-w64-mingw32-gcc):** a deterministic stub AI
  reconstructed `FUN_00402000`; `compiled_count=1/1`, `compile_rate=1.0`,
  `link_stubs_used=0`, badge `DRAFT`. The generated `src/core.c` contains clean
  C, no JSON, and the project includes `windows.h` plus `extern uintptr_t`
  declarations for `DAT_*` globals. Whole-project build is `no_entrypoint`
  because the selected function is not the user entry.
- Real-model v8 (one function) produced non-C provider output; the validator
  rejected it before it could enter `src/`. The report is honest:
  `compiled_count=0`, badge `DRAFT`, and the rejected response remains in the
  raw journal for inspection.

### Wave 2 plan

1. Re-run the real IDM core reconstruction in WSL with i686 MinGW and the new
   selection/preflight/validation; verify compiled count, symbol uniqueness,
   and the core five functions (WinMain, unpacker, launcher, file mapping,
   error logger).
2. Implement instruction-level export (Ghidra `disassembly`/`pcode` in full
   mode) and feed `CFGSpine`/`IndirectFlowRecovery`.
3. PE32/LLP64 type model + MSVC RTTI/COL.
4. Provider abstraction/local model + budgets/telemetry.
5. Android native refusal/containment/per-finding coverage/finding collapse.
6. Graph persistence and checkpoint wiring.
7. Head-to-head benchmark and Wave 2 expert reviews.

## Wave 4 review outcomes (agent toolset + campaign methodology)

Two reviews of the newest work (BYO-model agent toolset, whole-program
campaign) landed; both scored **7/10**.

**Agent RE toolset review (7/10)** — verified all 13
RE_METHODOLOGY-referenced tools exist and are wired; no command-injection
path through profile fields; secrets stay in env vars/creds files. Fixes
landed in response:

- **Quota regex sync**: `respawn_policy._QUOTA_RE` now matches the exact
  Codex string ("You've hit your usage limit") and `turn.failed` is a
  trusted event type — a Codex quota refusal in an unpinned swarm now
  classifies as `provider_quota → reroute` instead of
  `runtime_failure → stop` (the 692f357 label was cosmetic for the
  policy layer). Regression test added with the exact provider string.
- **Claude stderr leak closed**: `ClaudeCodeAgent` no longer promotes
  agent stderr as a report (fixed `[agent-error rc=N]` label only, mirroring
  the Codex path), and `ok` now requires non-empty assistant text.
- **Windows `.cmd` shim refused**: `_windows_native_argv` raises instead of
  falling back to a `.cmd` shim (cmd.exe re-parsing of `--system-prompt`/
  `--model` argv is a security boundary, not an inconvenience).
- **Unsandboxed agent runs fail closed**: without bwrap the
  permission-bypass agent requires explicit
  `ANGERONA_ALLOW_UNSANDBOXED_AGENT=1`.
- **redact_secrets extended**: `sk-`, `gsk_`, `xai-`, `AIza`, generic
  `api_key` shapes now redacted in both the Cloudflare and
  OpenAI-compatible error paths.
- **Permission allowlists complete**: the 19 static-lane + memory tools
  from RE_METHODOLOGY are now in `GHIDRA_TOOL_NAMES`/`IDA_TOOL_NAMES`
  (`--permission-mode acceptEdits` no longer denies the documented method).
- **Case notes keyed by content sha256** (path moves keep the notebook),
  **pinned-agent preflight validation**, **`get_profile` TypeError →
  clear ValueError**.
- Remaining (documented, not fixed): CLI chat providers have no default
  wall-clock bound in the injected-client path; Codex usage ledgering
  only reads `turn.completed`.

**Campaign methodology review (7/10)** — verified the 97% power claim
exactly, the dev/eval input disjointness, and honest claim discipline.
Fixes landed:

- **Freeze integrity**: the candidate runner now asserts the evaluation
  suite digest AND count against the frozen plan (previously only target
  bytes were checked) and records the digest of the inputs actually
  executed per row.
- **Resume picks the most complete journal** (entry count, then mtime) —
  a crash right after workspace creation can no longer shadow a fuller
  journal.
- **Status classification**: `not_run_no_compiler` / `no_entrypoint` are
  `unavailable` (infrastructure), not `strict_link_failed`; the held-out
  evaluation step is wrapped so a transient sandbox error cannot drop a
  case from the denominator.
- **`PTR_DAT_*` stub fix**: the link-stub generator now emits a data
  object for relocation-relocated pointer slots instead of a weak
  function stub.
- **Load-bias structural check**: ET_EXEC targets resolve the decompiler
  bias to 0 from the ELF header (vote only for ET_DYN, where the base is
  the decompiler's runtime choice).
- **Pointer-slot memcpy guard**: type-conflict repair never copies raw
  file bytes into pointer-typed objects in relocated sections (those are
  link-time vaddrs from the original binary); relocation recovery
  re-points them instead.
- Remaining (documented, not fixed): protocol asymmetry (candidate
  self-selects compiler/flags vs baselines pinned to `-O2` — needs a
  declared build policy in the plan), SHT_REL/non-PIE pointer slots,
  renamed-global aliasing fixpoint, non-ASCII `.rodata` truncation,
  preregistration multiplicity/interim-look policies.

## Wave 3 review outcomes + flagship capability

Five rate-limited Wave 2 agents were relaunched and all completed:

- **PyInstaller extraction design:** verified `frog.exe`'s CArchive on disk
  (220-entry TOC, CPython 3.8, main script `game`, PYZ present); designed
  the `pyinstaller-extract` lane (clean-room stdlib extractor —
  pyinstxtractor is GPL and must not be vendored into this MIT repo);
  found and fixed the `PYC_MAGICS` table bug (3 magics mislabeled).
- **Go extractor design:** designed `go-summary` — pclntab user scope,
  idiom normalization, XOR/base64/constant-compare pattern mining with key
  bytes read from the file at the referenced VA (`"FlareOn2024"` @
  `0x4c8035`), evidence-addressed pseudo-Go sketches, machine grading on
  checksum.exe.
- **.NET AOT signature design:** designed `dotnet-aot-symbols` — two-tier
  matcher (exact normalized hash on ILC-deterministic bodies + MinHash),
  .pdata-cropped boundaries, compact sigdb format, CoreLib + BouncyCastle
  model DBs, residue ranking. P0 unblocker identified:
  `_normalize_disasm` mangles engine dict-form disassembly.
- **Corpus harness product review (5/10):** found the grading gate red
  while committed reports claimed green (text-artifact classifier had
  moved), missing-file exit-code hole, vacuous protection oracle, and
  single-sourced-tables drift. All fixed: structured expectations,
  missing files fail, crash isolation, PASS x/y summary.
- **Graph/data-layer review (5/10):** found `XrefGraph`'s DiGraph
  destroying 20.4% of parallel edges and `save_sqlite`'s schema dropping
  20.3% more (and never being called). Fixed: MultiDiGraph with per-pair
  kind sets, schema PK includes `address`, `INSERT OR REPLACE`,
  sha256/md5 persisted, snapshot wired into `sota-analyze`.

**Flagship capability landed: `encsec-recover`** — encrypted executable
section quarantine + automated statistical substitution-cipher recovery.
During hardening the tool itself caught its own overclaim — an earlier
5-gate version verified a recovery whose decoded text still contained
semantically impossible branches — which drove the branch-target,
data-ref, and opcode-mix gates now in place.

**Encrypted-section lane deep review (4/10 before fixes — the most
valuable review of the wave):** the reviewer empirically proved the
saved `recovered_verified` artifact on x86perm was a *wrong permutation*
(0 direct calls, 0 rip-references, 234 privileged `in al,dx` renders,
only 5/256 mappings correct) and that the gates could not distinguish
it from truth. Fixes landed in response:

- **`NameError` fixed** — the `recovered_candidate` branch referenced
  undefined names, so every partial recovery crashed with no report.
- **KL gate reinstated** — it had been removed on a mathematically false
  argument ("any bijection preserves the histogram"); the reviewer
  measured true ≈ 0.02 nats vs wrong-but-decodable ≈ 1.85 vs random
  2.6–2.9. G4 now includes KL ≤ 1.0.
- **Independent-evidence gates added**: G7 requires ≥3 in-image data
  references for big sections, G8 requires a direct-call floor —
  "decodes but references nothing and calls nothing" can no longer pass.
- **Direct-only call counting, movabs included in mov-imm**, budget-
  expired climbs capped at `recovered_candidate`, `--no-solve/--no-patch`
  crash fixed, `--no-solve` reports `not_attempted`, suspicious-name
  sections must pass statistical qualification, hard-anchor reporting
  clarified (claims / mappings_resolved / mappings_held).
- **Objective rebuilt**: empirical-dominant frequency model (the prior
  was drowning small same-binary models), sharp KL-fidelity term
  (`exp(-KL/0.05)`, weight 0.45), call-retarget compound moves (a
  rel32 fix needs up to four coordinated swaps), and an opcode-holder
  value sweep (mis-mapped opcode pairs are frequency- and
  decode-neutral in both orders).
- **Rigorous regression test**: the solver must reach certified status
  (`recovered_verified`, or `recovered_candidate` when the residual is
  a few coupled count-1 rel-byte rotations) with all applicable gates
  passing, byte accuracy ≥ 0.5, ≤3 mapping errors that evidence could
  have caught, and ≤3 residual bad branch targets — every other error
  must lie inside a provable frequency-equivalence class.
- **Honest verdict on the real x86perm target: not recovered.** Six
  objective/move-set designs were measured and each lands in a wrong
  basin (frequency-lock or decode-valid garbage); the gates correctly
  refuse to certify every one. The post-mortem
  (`benchmarks/ctf_corpus/x86perm_ENCSEC_RESULT.md`) isolates the root
  cause: the binary's only same-dialect plaintext is a 1.5 KB stub
  `.text` whose distribution mismatches the 12 KB encrypted section, so
  a rank-matched init beats even the true permutation on KL. The
  synthetic benchmark (model == section) proves the machinery correct.
  Next step: a generic x86-64 code model from real compiled corpora.

Text artifacts are now fully classified (`text/yara`, `text/html`,
`text/javascript`, ...) and unrecognized blobs are `raw/unknown`; neither
is ever C-reconstructable. Corpus machine grading is 8/8 with structured
expectations (language + protection families + format/arch).

## Wave 2 review outcomes (focused reviewers)

- **CTF benchmark principal review: 6/10.** Fixed: machine-graded corpus
  report (PASS/FAIL, exit 1 on mismatch), packing gate in reconstruct,
  foreign-arch compiler fallback removed, ELF `is_stripped=None` when
  degraded, ELF overlay false positive removed, runtime clamps conditioned on
  packing evidence, PyInstaller floor requires corroboration, packing score
  aggregation sign fixed.
- **Security review of corpus detection: 6/10.** Fixed: `.dep-v0` zlib bomb
  bounded (8 MiB), Mach-O `LC_SEGMENT_64` size validated before `nsects` read,
  `hardened-triage` wraps each detector and emits `{"error": ...}` instead of
  crashing, extensionless corpus binaries gitignored, entropy analysis sampled
  to 64 KiB per section with a 128-section cap (kills the ~39-minute crafted
  PE/ELF hang), `pyelftools` added as a core dependency, ELF section-header
  overlay false positive removed, runtime clamps conditioned on packing
  evidence, and packing score aggregation sign fixed.
- **AI reconstruction review (x86perm): 6/10.** Remaining: behavioral oracle
  skipped for `main` by design, `STRUCTURALLY_VERIFIED` margin/family scores
  not published, invented `scanf` check not caught, deterministic
  `entry`/`end_of_encrypted` blob extraction missing.
- **FLARE-On 2024 corpus research:** 3/10 clean pass, 1/10 partial, 6/10 fail
  (aray, mememaker3000, sshd, bloke2, clearlyfake, catbert); 5 failures are
  actively harmful (`language="c"` on text artifacts). Next priority: text
  artifact gate.
- **Google CTF 2024 rev corpus research:** 4/7 challenges fully correct
  (`x86perm`, `notobfuscated`, `ilovecrackmes`, `bomberman`), 1/7 mostly
  correct (`rustyschool` — rustc version misattributed to GCC), 1/7 packing
  false positive (`ieee` — high-entropy `.rodata` mistaken for packing), 1/7
  total miss (`arcade` — zip/ROM container). Fixes landed: pyelftools added as
  a core dependency, full-buffer language scan, rustc/go version capture,
  non-executable high-entropy data no longer dominates packing strength.
  Remaining: crypto IOC lane, archive/ROM container routing, DWARF surfacing.
- **Competition historian:** 10 completed competitions inventoried with
  archives + writeups; top 5 next additions: `rustyschool` (Rust),
  `oldschool` (i386 + anti-debug), `HVM` (hypervisor VM), `optinimize` (Nim),
  `skiOS` (Mach-O).
- **PE32/instruction graph reviewer: 5/10 before fixes.** Fixed: REDump now
  emits `operands`/`size`; `CFGSpine` infers missing sizes and parses
  `LAB_`/`loc_` targets; real `FUN_00402000` gives 267 instructions/47
  blocks/depth 36. Nested/arrow struct widths now use `pointer_size`; PE64
  LLP64 (`long=4`) is covered; `_size_from_type_hint` handles
  `size_t`/`qword`/`undefinedN`; edge dedup now keeps distinct xref addresses.
  Remaining: IDA instruction ingestion, full-export disassembly policy,
  SQLite metadata/fsync are improved but not a query service.
- **Provider/budget reviewer: 5/10 before fixes.** Fixed: proxies and redirects
  disabled, non-loopback endpoints refused unless `--allow-remote-ai`, no
  `OPENAI_API_KEY` fallback, API key hidden from repr, bounded response/error
  reads, cost budget fails closed for local endpoints, budget checked before
  every AI call, all preprocessor directives stripped from model code, security
  review must cite a reconstructed function/address, provider recorded in run
  metadata. Remaining: compiler/CLI diagnostics can still contain host paths;
  use a local endpoint for untrusted models.
- **Android native-lane reviewer: 4/10 before fixes.** Fixed: AI materializer
  skips ELF/polyglot bytes with `limitation="native-lane-refused"` instead of
  raising, conservation check is skipped for a refused lane, HOLD remains an
  explicit error, partial routing inputs are treated as refused, and
  `--no-rules` skips DEX semantic reconciliation. Remaining: per-finding
  native-lane caveats and embedded-ELF containment need a deeper pass.

## Wave 2 progress (in flight)

- **PE32/LLP64 type model:** done; 167/209 fields now 4-byte on the real stub.
- **Provider abstraction + budgets:** done; local OpenAI-compatible path and
  `--max-cost-usd`/`--max-wall-seconds`.
- **Instruction-level selected exports:** `REDump.java` emits disassembly for
  `maxFuncs > 0`; `AnalysisGraph` creates instruction nodes; `CFGSpine` builds
  real blocks. Full 21k export remains instruction-light for size.
- **Android native lane:** per-lane refusal instead of global `status="error"`;
  non-native AI review continues; `--no-rules` now skips DEX semantic
  reconciliation instead of running it anyway.
- **Graph persistence:** indexed SQLite snapshot (`save_sqlite`) alongside the
  versioned atomic JSON audit artifact.
- **Next:** full instruction/CFG export policy, MSVC RTTI/COL, Android finding
  collapse/per-finding coverage, benchmark candidate run, Wave 2 expert
  reviews.

## Synthesis (filled after Wave 1 completes)

### Consensus strengths

TBD

### Consensus weaknesses

TBD

### Adoption verdicts

TBD

### Top 20 prioritized fixes

TBD

### Competition evidence -> roadmap

TBD

### Wave 2 scope

TBD
