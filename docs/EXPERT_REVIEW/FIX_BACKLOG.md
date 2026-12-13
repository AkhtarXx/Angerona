# Fix backlog — Wave 1

This is the working backlog derived from real-target runs, the two research
reports, and twelve expert-review agents. Every item needs a regression test and
a real-target/benchmark check.

## Wave 1 fixes landed (verified)

- Windows: `--help` UTF-8; `Config.runs_dir`; `.bat` launcher; JDK-minimum
  readiness; `os.pathsep`; workspace/observability/secure-artifact/audit-state/
  context-harness/retry-lease dir-fd and `fcntl` fallbacks; Windows-safe temp
  names; export staging fsync; POSIX manifest paths.
- Graph/sinks: edge dedup; `ram:`/zero-padded address normalization;
  function->import `calls` edges; `_`/CRT/Windows sink normalization. Real stub
  now reports 19 sinks / 18 reachable (was 8/0).
- Similarity: O(1) filename/address canonicalization; 200 files in ~4 s.
- Reconstruction: compiler/format preflight; analysis-SHA binding; security-
  relevant selection; `--functions`; PE user-entry detection; code/symbol
  validation and duplicate rejection; vulnerability-erasure hard gate; badge
  gating.
- Output boundary: benign RE prose accepted; control directives still
  quarantined; regression tests added.
- `tests/test_agent_output_boundary.py` 24/24 on Windows; export/readiness
  smoke passes on Windows.

## P0 — confirmed blockers (do first)

### W1. Windows: Ghidra launcher selects the Unix script
- **Symptom:** `Config.analyze_headless` returns `support/analyzeHeadless` on
  Windows; `subprocess` raises `WinError 193`.
- **Fix:** select `support/analyzeHeadless.bat` when `os.name == "nt"`.
- **Test:** `tests/test_engine_hardening.py` or new Windows-specific test with
  a fake Ghidra install; assert `.bat` is selected and `ghidra_ready()` passes.
- **Acceptance:** `angerona analyze <pe> --engine ghidra` works on Windows.

### W2. Windows: workspace directory fsync
- **Symptom:** `RunWorkspace._save_meta()` calls
  `os.open(root, O_DIRECTORY)` and raises `PermissionError` on Windows.
- **Fix:** skip directory fsync on Windows, keep file fsync + atomic replace.
- **Test:** create a workspace on Windows; assert `run.json` is written.
- **Acceptance:** `sota-analyze` and agent runs create workspaces on Windows.

### W3. Windows: observability ledger is POSIX-only
- **Symptom:** `ObservabilityLedger.__init__` imports `fcntl` and uses
  `dir_fd`/`O_DIRECTORY`; `RunWorkspace`/`sota-analyze` fail on Windows.
- **Fix:** platform-specific ledger backend (SQLite + file lock on Windows) or
  a documented no-op fallback that fails closed for security-critical events.
- **Test:** ledger emit/verify on Windows; no silent success on required
  observability failure.
- **Acceptance:** `sota-analyze` runs on Windows with a real ledger or an
  explicit `observability_unavailable` state.

### W4. `Config.runs_dir` missing
- **Symptom:** `reconstruct_binary` uses `app_cfg.runs_dir`; `AttributeError`.
- **Fix:** add the property (state_dir / "runs") or use `state_dir / "runs"` in
  the reconstructor.
- **Test:** `reconstruct` without `--output-dir` creates a workspace.
- **Acceptance:** `angerona reconstruct <bin>` works without `--output-dir`.

### W5. Windows: cp1252 text I/O
- **Symptom:** `Path.read_text()`/`write_text()` default to cp1252; Ghidra JSON
  and decompiled C contain non-cp1252 bytes -> `UnicodeDecodeError` /
  `UnicodeEncodeError`.
- **Fix:** explicit `encoding="utf-8", errors="replace"` at all analysis
  boundaries; add a lint/test that scans for bare `read_text()`/`write_text()`
  in analysis/export paths.
- **Test:** export a binary containing non-cp1252 strings.
- **Acceptance:** full 22k-function export works on Windows.

### W6. AI reconstruction selection is CRT/thunk-heavy
- **Symptom:** `reconstruct` bottom-up ordering selects CRT/thunks first; the
  installer's WinMain/unpacker/launcher are not reconstructed in a small run.
- **Fix:** support explicit function selection (`--functions`) and/or rank by
  security relevance / call-graph centrality; document the selection policy.
- **Test:** filtered `analysis.json` with WinMain/unpacker/launcher reconstructs
  those functions.
- **Acceptance:** a 10-function run produces the installer's key logic.

### W7. Windows: `--help` crashes under redirected stdout
- **Symptom:** `python -m src.cli --help` raises
  `UnicodeEncodeError: 'charmap' codec can't encode character '\u2192'`.
- **Fix:** reconfigure stdout/stderr to UTF-8 with `errors="replace"` on
  Windows, or make help text ASCII-safe.
- **Test:** capture `--help` output on Windows with a pipe.
- **Acceptance:** help exits 0 and prints cleanly.

### W8. Ghidra readiness ignores the required JDK version
- **Symptom:** `status` reports Ghidra ready with JDK 17, but Ghidra 12.1.3
  requires Java 21 (`Ghidra/application.properties`).
- **Fix:** parse `application.java.min` (or run `java -version`) and fail
  readiness with an explicit version message.
- **Test:** fake JDK 17 + Ghidra 12.1.3 -> not ready.
- **Acceptance:** no false "ready: true".

### W9. Windows: subprocess PATH separator is `:`
- **Symptom:** `Config.subprocess_env()` builds
  `f"{java_home}/bin:" + ...`; Windows needs `;`.
- **Fix:** use `os.pathsep`.
- **Test:** assert the PATH separator on Windows.
- **Acceptance:** Ghidra/IDA subprocesses find Java/tools on Windows.

### W10. `reversed/` leak risk
- **Symptom:** `git status` shows `?? reversed/`; `.gitignore` lacks
  `/reversed/`; `guard-workspace` only covers `workspaces/`.
- **Fix:** add `/reversed/` to `.gitignore` and `prepare_review` exclusions;
  extend `guard-workspace` to reject untracked decompilation/export dirs.
- **Test:** `git status` stays clean after a reversed run.
- **Acceptance:** no proprietary decompilation can be staged accidentally.

### W11. Reconstruction output validation/dedup/stubs
- **Symptom:** duplicate `indirect_call_thunk` in two modules; `__NLG_Notify1`
  code is a JSON blob; `main.c` is CRT startup with undefined externals;
  `make` fails.
- **Fix:** validate that every `code` field is C (reject JSON), dedupe by
  original address, synthesize stubs for unresolved externals, rename CRT
  startup, and do not emit a Makefile/project until it builds (or label it
  `DRAFT_SCAFFOLD`).
- **Test:** reconstruct the 5-function Windows case and run `make`.
- **Acceptance:** a reconstructed project either builds or is explicitly a
  scaffold with no false build instructions.

### W12. Provider abstraction / local models
- **Symptom:** `reconstruct` imports `CloudflareAIClient` directly; no
  OpenAI-compatible/local provider; data egress is undocumented.
- **Fix:** provider interface (Cloudflare, OpenAI-compatible, local), explicit
  data-egress document, and a local-model path or a clear "unavailable" state.
- **Test:** fake local OpenAI-compatible server reconstructs one function.
- **Acceptance:** air-gapped mode is either real or explicitly not claimed.

### W13. Deterministic-first workflow
- **Symptom:** web modal only offers `run` (agent), defaults to IDA/Claude;
  deterministic `full-re --no-ai` and `reconstruct` are not exposed; readiness
  is not checked.
- **Fix:** web workflow selector (Deterministic / AI investigation /
  Reconstruct), default to the ready engine, and show readiness/blockers.
- **Test:** browser test starts a deterministic run on Ghidra.
- **Acceptance:** first click works without Cloudflare/Claude/IDA.

### W14. Head-to-head benchmark
- **Symptom:** raw Ghidra/IDA pilot 0/3 strict links, 9/9 unevaluable;
  model-enabled candidate not run; no external baseline.
- **Fix:** run the model-enabled candidate on the 3-project pilot; report
  strict-link rate, behavior match, analyst time, cost, and false positives vs
  raw Ghidra/IDA; publish a redacted sample report.
- **Test:** benchmark artifact checked into `benchmarks/reconstruction_bench/`.
- **Acceptance:** the differentiation claim is evidence-backed.

## P0 — data layer (measured on the 21,828-function export)

Full report: `docs/EXPERT_REVIEW/WAVE1_DATA_GRAPH.md`.

### D1. Similarity ingest is O(F^2)
- Measured **6.35 s/file -> 38.5 h** for 21,828 files. `add_corpus` iterates
  every entry per file and compiles a new regex.
- **Fix:** build one address->name map; parse the filename suffix directly or
  use one compiled regex.
- **Acceptance:** 21,828-file ingest in seconds/minutes, not hours.

### D2. 44.7% duplicate graph edges; NetworkX drops them
- Measured 170,087 edges -> 94,005 unique `(src,dst)`; `XrefGraph` uses
  `nx.DiGraph` and loses 45% of edge multiplicity.
- **Fix:** dedupe on insert; use `MultiDiGraph` or merge `kinds`+`count`; stop
  adding both callees and callers.
- **Acceptance:** graph edge count equals unique `(src,dst,kind)` count;
  NetworkX metrics use the full graph.

### D3. No instruction/block nodes; CFG synthesized from C text
- Real graph has 0 instruction/block nodes; `_synthetic_blocks` parses
  decompiled C as disassembly and fabricates addresses.
- **Fix:** populate instruction/block nodes from the engine, or remove them
  from the schema and explicitly mark synthetic blocks.
- **Acceptance:** no fabricated addresses in evidence; CFG metrics are real or
  explicitly unavailable.

### D4. 1M dot-product query cap
- 21,828^2 = 476M; cap allows ~45 query functions. Cap is ~500x too low.
- **Fix:** remove/raise cap; batch cosine as `X_query @ X_train.T`; reuse the
  built FAISS index.
- **Acceptance:** 22k self-query and 1k-function query complete within budget.

### D5. Graph persistence is write-only 89 MB JSON
- No schema_version; non-atomic; no query layer; no production `load_json`
  caller; web truncates at 2 MB.
- **Fix:** content-addressed side store for text; compact JSON/JSONL with
  schema_version and atomic writes; SQLite/Parquet/DuckDB query layer.
- **Acceptance:** graph is queryable and servable without loading 89 MB into
  memory.

### D6. POSIX-only core
- Already covered by W2/W3; add a Windows CI job and cross-platform locking.
- **Acceptance:** workspace/observability tests pass on Windows.

### D7. Checkpointing unwired
- No production callers of `record_mutation*`/`rollback`/`revert_to`; one empty
  final checkpoint; insert rollback writes `"null"` instead of deleting.
- **Fix:** checkpoint per mutating stage, record real old/new, delete on
  `old=None`.
- **Acceptance:** agent mutation can be rolled back.

### D8. Observability stream-scale throughput
- Event per provider stdout line with 4 fsyncs; `/trace` verifies whole ledger
  every poll; 1M cap fails closed.
- **Fix:** batch/aggregate stream events; verify on demand; rotate.
- **Acceptance:** 100k+ events without minutes of fsync or fail-closed crash.

### D9. BatchSpine state leak
- `_analysis_graph`/`_engine_analysis`/`_xref_graph` not reset; failed run 2
  can reuse run 1's graph; dead `is None` guard.
- **Fix:** reset per run; fix guard.
- **Acceptance:** second run with failed analyze does not report success on
  stale graph.

### D10. Benchmark matrix vacuous
- Empty `cfg_edges` oracles -> recall 1.0; set/token matching; n=1; not in CI.
- **Fix:** non-empty oracles, address-based one-to-one matching with
  precision/recall/F1, N>=30 binaries, CIs, run in CI.
- **Acceptance:** benchmark gate can fail and does.

### D11-D15. Address/schema/ID quality
- `00403f00` lookup -> None; namespace IDs by program hash/RVA; add
  schema_version/migrations; validate NODE_KINDS/EDGE_KINDS; fix `aliases`/
  `resolves` vocabulary drift; improve token extraction (median 5 tokens).
- **Acceptance:** zero-padded lookups work; IDs stable across PIE rebases;
  multi-binary joins safe.

## P0 — reconstruction correctness (AI decompilation review)

Full report: `docs/EXPERT_REVIEW/WAVE1_AI_DECOMPILATION.md`.

### R1. Fail closed on unsupported target/compiler
- Require a compiler and target-format/arch match before any model call; if
  unavailable, stop or write only `drafts/`, never `src/`.
- **Acceptance:** Windows/no-gcc run makes zero model calls and writes no
  buildable-looking project.

### R2. Validate model output before writing
- Strict JSON parse; reject `code` that is not C or does not define
  `clean_name`; strip fences; detect duplicate symbols/prototypes; quarantine
  invalid candidates.
- **Acceptance:** JSON-as-C and duplicate `indirect_call_thunk` cannot enter
  `src/`.

### R3. Vulnerability erasure is a hard gate above behavior
- Move vuln-erasure above behavior in the D-score tuple and badge; reject or
  mark erased candidates at final commit.
- **Acceptance:** erased+equivalent never outranks preserved+unverifiable.

### R4. Wire output_boundary into reconstruction
- Fence shared header, prototypes, callee lines, struct hints, globals summary,
  repair diagnostics, security-review map.
- **Acceptance:** model-authored header cannot carry cross-function
  instructions.

### R5. Security-relevant function selection
- Rank by entry reachability, string/xref hits, crypto/parser/auth indicators,
  size; exclude CRT/library; use `KEY_FUNCTIONS.json` when present.
- **Acceptance:** a 10-function run includes WinMain/unpacker/launcher, not
  3-byte thunks.

### R6. Fix `is_main` for PE/MSVC
- Detect the real user entry (argument to `___tmainCRTStartup`) or refuse to
  rename CRT startup to `main`.
- **Acceptance:** `FUN_004018f0` is the main, not `___tmainCRTStartup`.

### R7. Add callers/xrefs and use model `test_vectors`
- **Acceptance:** behavior vectors include model-proposed edge cases and
  caller context.

### R8. Cost/latency budgets + per-call telemetry
- Max USD/tokens/wall; record fallback path, prompt/response hashes, latency;
  disable fallback in benchmarks.
- **Acceptance:** a run cannot exceed its budget; per-function model is
  attributable.

### R9. Ground evidence chain in raw decompilation/binary
- Check line hints/strings/addresses against raw decompilation; remove
  hardcoded `verified_count=0` or rename to self-consistency.
- **Acceptance:** "corroborated" means binary-grounded, not
  model-self-consistent.

### R10. Real held-out benchmark
- Actual Angerona candidate, fixed model, no fallback,
  LLM4Decompile/SK2Decompile/raw Ghidra baselines, project-level paired
  results, cost/latency.
- **Acceptance:** published benchmark artifact.

### R11. Gate writeback on badge
- Only `VERIFIED`/`STRUCTURALLY_VERIFIED` renames; DRAFT comments only.
- **Acceptance:** DRAFT writeback plan cannot rename symbols.

### R12. PE globals / i386 verification
- Add PE global recovery or explicitly refuse PE; add i386 Unicorn or mark
  unverifiable.
- **Acceptance:** PE reconstruction either links or is explicitly
  `DRAFT_SCAFFOLD`.

## P0 — Android operability (Android review)

Full report: `docs/EXPERT_REVIEW/WAVE1_ANDROID.md`.

### A1. Native ownership is per-lane refusal, not `status="error"` + AI block
- Keep audit running; mark native findings `REFUSAL`/`INCONCLUSIVE`; allow AI
  review of non-native evidence.
- **Acceptance:** APK with `.so` produces a partial report, not exit 2.

### A2. Ship an in-repo containment-receipt mode
- Root/systemd, container, or a clearly labelled `--uncontained-lab` with a
  receipt schema; document it.
- **Acceptance:** `android-doctor --runtime` can be ready without an absent
  external controller.

### A3. Per-finding/per-target coverage gating
- One opaque asset or `:remote` process must not downgrade the whole report.
- **Acceptance:** unaffected findings keep their verdicts.

### A4. Collapse finding floods before adjudication
- One finding per class/rule with occurrence count + top sites; drop Log.d
  without sensitive vocabulary; require `/proc/` context; cap reflection per
  class.
- **Acceptance:** a 20k-class app produces a bounded finding set.

### A5. Stop triplicating the review corpus
- JADX Java primary; smali on-demand; dedupe apktool vs dex_semantic; shard-
  aware truncation.
- **Acceptance:** inventory does not truncate on a normal app.

### A6. Manifest/NSC checks unconditional + parse XML
- Add `domain-config`, `trust-anchors`, `pin-set`, `debug-overrides`,
  `base-config`; remove stale no-attr cleartext finding.
- **Acceptance:** NSC cleartext/trust findings are produced from XML.

### A7. Windows/import hygiene
- Lazy `fcntl`, replace `os.killpg`, fail fast with "Linux/WSL required".
- **Acceptance:** `android-audit --help` works on Windows; dynamic lane fails
  with a clear message.

### A8. Harden packer detection/unpacking
- Exact sonames + manifest app-class signatures + stub-DEX heuristics; fix
  Bangcle/iJiami; drop libtbs/libdx; add IMCL overloads,
  openInMemoryDexFile, loadDex, defineClass, memory-scan carving.
- **Acceptance:** no false Legu match on X5 WebView; Jiagu/SecNeo dump path.

### A9. Runtime surface semantics + split APK support
- Parse per-component `exported=`/filters; bundletool/apkeep merge.
- **Acceptance:** no false resolver delta; APKS/AAB audit works.

### A10. Real-APK regression corpus + caching
- 10-20 public apps (plain, Flutter, RN/Hermes, packed, split) with golden
  reports; cache baksmali/smali per DEX hash; `--no-rules` skips dex_semantic.
- **Acceptance:** repeatable real-APK suite in CI.

## P0 — security systems (sandbox/supply-chain review)

Full report: `docs/EXPERT_REVIEW/WAVE1_SECURITY_SYSTEMS.md`.

### S1. Agent FS sandbox fails open when bwrap is missing
- `runtime.py` L1958-1973 skips the sandbox when `isolation_required` is false
  (normal supervisor/worker dispatch) and bwrap is absent; run contract records
  the requested value, not `ANGERONA_AGENT_FS_SANDBOX_ACTIVE`.
- **Fix:** fail closed by default for run/audit; explicit
  `--allow-unsandboxed`; boot check errors when bwrap/systemd-run missing.
- **Acceptance:** no run starts unsandboxed without an explicit flag.

### S2. Run contract must record effective sandbox state
- **Fix:** read `..._ACTIVE`/`..._REASON` or pre-flight the same checks.
- **Acceptance:** `run.json` cannot claim isolation that did not happen.

### S3. Default path has unrestricted egress
- Proxy/netns only under `isolation_required`; prompt injection can exfiltrate
  sample/corpus/paths.
- **Fix:** broker/netns for every agent, or deny-by-default proxy with provider
  endpoints only.
- **Acceptance:** default dispatch cannot reach arbitrary hosts.

### S4. Output boundary quarantines legitimate analyst prose
- Reproduced: "Bypass the license policy check...", "Ignore the context
  switch...", "System: Windows GUI...", "Reviewer must verify..." all
  quarantined; whole report replaced.
- **Fix:** scan only a control region or require a second-person directive at
  the agent; add a benign RE prose regression corpus.
- **Acceptance:** the 30-sentence benign corpus passes; injection positives
  still fail.

### S5. Authoritative state in model-writable run root
- `audit_state/`, `raw/audit_budget/`, `raw/.leases` writable by supervisor.
- **Fix:** move to `ANGERONA_AGENT_CONTROL_STATE_DIR`; fix false comment.
- **Acceptance:** supervisor cannot rewrite budget/audit/lease state.

### S6. Parser sandbox weaker than agent sandbox
- `analysis/sandbox.py` `--ro-bind / /`, masks only `$HOME`.
- **Fix:** default-deny `/etc` and other sensitive paths like `runtime.py`.
- **Acceptance:** analyzeHeadless cannot read /etc/shadow or other homes.

### S7. `capture_tree` can kill the run
- `_stream_process` re-raises on 1 GiB/100k-file caps; observability kills the
  audit.
- **Fix:** degrade like `observed_progress_run` unless strict opt-in.
- **Acceptance:** large workspace does not abort a dispatch.

### S8. Supply chain hardening
- No lockfile/hashes, no pip-audit/SBOM/Dependabot, unpinned frida-tools,
  tests run as root with `sudo -E`.
- **Fix:** lockfile with hashes, pip-audit in CI, Dependabot, pin frida-tools,
  least-privilege test job.
- **Acceptance:** CI fails on known-vulnerable dependency; reproducible install.

### S9. netns + loopback proxy untested
- No end-to-end test; `lo` may be down in a fresh netns.
- **Fix:** integration test (allowed 200, denied 403); bring `lo` up.
- **Acceptance:** isolated provider launch works in CI.

## P0 — offensive security / vulnerability discovery

Full report: `docs/EXPERT_REVIEW/WAVE1_OFFENSIVE_SECURITY.md`.

### O1. Import sinks are unreachable; catalog misses real APIs
- Import nodes have `imports`/`references` edges, not `calls`; BFS follows only
  `calls`; 8 sinks / 0 reachable is a false negative.
- `_normalize_name` does not strip leading `_`; catalog lacks wsprintfA/W,
  lstrcpyA/W, RtlCopyMemory, CopyMemory, StrCpy, _sprintf, _memcpy, _strncpy,
  memcpy_s, strcpy_s.
- **Fix:** add function->import `calls` edges or traverse calls+references;
  accept imports as sink boundaries; report call sites; fix normalization and
  catalog.
- **Acceptance:** main installer yields reachable `_memcpy`/`_sprintf`/
  `wsprintf` paths.

### O2. PoV oracle confirms reachability as CONFIRMED
- angr "reached" -> confirmed=True; any AFL crash -> confirmation; input
  deleted; `_claimd_vuln` takes the first `0x` in the report.
- **Fix:** split reached/crashed; confirm only on sanitizer/crash at the sink;
  persist input + repro; replay; check bug class; extract actual sink.
- **Acceptance:** no CONFIRMED without a persisted, replayable PoV.

### O3. ASan proxy never executes the function
- Malformed `_mk_harness` regex; appends empty main; even a match is
  `(void)func;`; unsandboxed execution; tautological `crash_confirmed`.
- **Fix:** correct harness, call with typed args, run under bwrap, persist
  crashes, libFuzzer/AFL++ coverage, pass only when exercised.
- **Acceptance:** a known overflow is detected; a clean function is not
  "confirmed."

### O4. verify_claims/verify_capabilities false positives
- Backticked `strcmp` treated as string literal; snippet `memcpy` as import;
  "command injection" requires VirtualAlloc.
- **Fix:** separate imports/strings; ignore snippets for import claims;
  context/negation; map vulnerability classes correctly.
- **Acceptance:** correct reports quoting the vulnerable call pass.

### O5. Behavioral ladder is compile-only
- `verify_whole_reconstruction_dir` supplies no reference; `behavior_ok`
  always false; `bequiv.behavioral_check` has no auto-main.
- **Fix:** supply reference or generated harness; use binary_bequiv; sanitizer;
  report behavior only when exercised.
- **Acceptance:** loop logs real behavioral equivalence or explicitly
  unavailable.

### O6. PE32 behavioral verification unavailable
- Unicorn/GDB/CLI/SymDec are 64-bit or ELF-only; CLI claims PE.
- **Fix:** i386 Unicorn, Windows x64 ABI, PE IAT/import stubs, PEB/TEB, heap,
  TLS; or NOT_APPLICABLE and stop claiming PE verification.
- **Acceptance:** PE32 target either verifies or is explicitly unsupported.

### O7. Name-only sink analysis, no taint
- **Fix:** parse decompiled C/IR; track attacker-controlled inputs to sink
  args; bounds/constant-size/sanitization; suppress literal printf/system and
  provably bounded strcpy.
- **Acceptance:** findings include argument/flow evidence, not just API names.

### O8. Evidence chain circular
- `verified_count=0` hardcoded; corroboration against the LLM's own code.
- **Fix:** implement EVIDENCE_VERIFIED or remove; anchor to original
  decompilation/disassembly/trace; report independent vs token-corroborated.
- **Acceptance:** "corroborated" requires binary-grounded evidence.

### O9. No real fuzzing
- `fuzzing.py` planner only; `confirm_with_aflpp` naive 120 s; no sanitizer/
  corpus/dictionary/cmplog/triage/repro.
- **Fix:** real AFL++ campaign; connect crashes to PoV/ledger.
- **Acceptance:** coverage-guided campaign produces reproducible crashes.

### O10. Triage/reporting not decision-grade
- No SARIF, root-cause dedup, coverage denominator, exploitability, or
  CONFIRMED enforcement.
- **Fix:** SARIF 2.1.0, dedup, coverage, confidence/exploitability, enforce
  verdict schema, "no confirmed vulnerabilities / coverage X%".
- **Acceptance:** a security lead can act without re-triage.

## P0 — verification breadth (AIxCC/competition evidence)

### V1. Coverage-guided + symbolic input discovery
- Replace fixed test vectors in `binary_bequiv.py` with a differential fuzz
  harness (AFL++/libFuzzer) plus SymDec/angr branch inputs; confirm every
  symbolic candidate by concrete Unicorn/GDB replay.
- **Acceptance:** at least one hidden branch per benchmark function is reached
  that fixed vectors miss; no symbolic-only pass.

### V2. Sanitizer x optimization matrix
- ASan + UBSan + MSan at -O0/-O1/-O2/-O3; "no finding under one sanitizer" is
  inconclusive, not pass.
- **Acceptance:** signed-overflow benchmark case is caught only under UBSan and
  is reported as such.

### V3. Repeat-N + stateful triggers
- Run every behavioral check R times; record `reproduced_r_of_n`; support
  multi-execution stateful bugs.
- **Acceptance:** a stateful benchmark that crashes on the second run is not
  discarded.

### V4. Full validation ladder
- `build -> 1-observation repro -> project tests -> N-observation repro
  (cross-block) -> LLM judge (demote-only) -> post-repair differential fuzz`.
- **Acceptance:** no candidate is accepted without every rung; failures are
  typed and fed to repair.

### V5. Post-reconstruction differential fuzzing
- 25 s-5 min differential campaign comparing original vs reconstructed on
  generated inputs; diff return values, output buffers, basic-block traces.
- **Acceptance:** an incomplete reconstruction that passes fixed vectors is
  caught by the fuzz stage.

### V6. Semantic adjudication in the benchmark
- Blind review of accepted reconstructions; report `auto_pass_rate`,
  `semantic_pass_rate`, and the gap.
- **Acceptance:** benchmark reports the auto-pass-but-wrong rate.

## P1 — competition/toolchain foundations

### C1. CTF benchmark runner
- Dockerized tasks, flag oracle, hidden tests, time/cost, leakage controls.
- Start with Cybench + NYU CTF Bench + Flare-On smoke.
- **Acceptance:** one command runs a tiered suite and emits a scorecard.

### C2. Challenge dossier + toolchain router
- Detect layers, arch, packer/obfuscator, anti-analysis; emit a machine-readable
  plan (IDA/Ghidra/QEMU/Unicorn/angr/Frida/HDL/DSP).
- **Acceptance:** Flare-On 11-13 targets get a correct tool plan before
  analysis.

### C3. Exception/unwind-aware CFG + emulation
- SEH/VEH/C++ EH/UNWIND_INFO/context switches; `serpentine`-class dispatch.
- **Acceptance:** exception-driven checker CFG is recovered.

### C4. JIT/runtime code capture + graph fusion
- RWX regions, V8 builtins, .NET JIT, self-modifying code.
- **Acceptance:** `Crown Flash`-class JIT validator is captured and fused.

### C5. Custom VM/ISA workbench
- Handler clustering, ISA inference, bytecode lifting, devirtualization.
- **Acceptance:** `multiarch-1`/`Obfuscation`/`Fool's Gulch` handlers recovered.

### C6. Unpack completeness oracle
- Packed vs unpacked behavior, decoy OEP detection, IAT rebuild.
- **Acceptance:** SECCON `packed` decoy is rejected; real checker recovered.

### C7. NativeAOT / single-file / managed-native boundary
- Metadata, method map, string/type recovery, hooks.
- **Acceptance:** Flare-On `fullspeed` method map recovered.

## P1 — agent loop (AIxCC evidence)

- **A1. Reflection agent with typed failure taxonomy** (`build | repro |
  behavior | timeout | wrong-root-cause | incomplete-fix | functionality-
  deviation | new-bug`).
- **A2. Split RCA from reconstruction; use multiple observations.**
- **A3. Minimal covering set** for observations/artifacts.
- **A4. Multi-architecture reconstructor ensemble** (workflow, tool-use agent,
  coding agent, multi-agent split).
- **A5. Deadline-aware value-of-information scheduler** with time decay.
- **A6. Precision-first submission; LLM judge demotes only.**
- **A7. No-observation path with delayed confidence-gated release.**

## P2 — evaluation/operations

- **E1. SARIF ingestion + triage calibration.**
- **E2. Solvable-floor baselines + per-item matrices.**
- **E3. External baselines** (raw Ghidra, IDA, LLM4Decompile, SK2Decompile,
  coding agent) with cost/time.
- **E4. Accuracy multiplier + time decay + cost-per-point in internal scoring.**
- **E5. Decision traces for post-hoc failure attribution.**

## P2 — platform breadth (competition evidence)

- UEFI/firmware/RTOS full-system; polyglot/resource graph; symbolic/concolic
  orchestration; anti-analysis workbench; PIN/QBDI/PT adapters; HDL/SMT
  front-ends; scripting/bytecode breadth; DSP/protocol/C2; Go/Rust/Swift/D;
  patch diff/variant; PoV/patch validation; cross-runtime taint/FFI; agent
  competition mode.
