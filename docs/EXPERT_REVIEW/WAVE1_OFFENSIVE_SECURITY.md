# Offensive Security / Vulnerability Research Review — Wave 1

Reviewer lens: exploit development, fuzzing, symbolic execution, binary code
auditing, AIxCC-style autonomous discovery. Read-only review, 2026-12-13.
[V] = verified from source/artifacts/reproduced behavior; [I] = inference.

## Executive verdict

Angerona is a serious, well-engineered evidence and AI-reconstruction workbench
with a security layer that is currently a dangerous-API inventory plus LLM
triage, not a vulnerability discovery system. It does not demonstrate end-to-end
bug finding on the real PE. The reported 8 sinks / 0 reachable is not a clean
result; it is a reachability modeling failure plus a catalog/coverage failure.

Correct reading: "Eight API names matched the catalog; zero call paths were
linked; zero vulnerabilities were confirmed; coverage is unknown and very low."

**Score: 4/10 overall** (3/10 vulnerability discovery, 6/10 evidence-first
RE/reconstruction workbench). **Do not adopt as a vulnerability scanner.**

## What is done well

- **Evidence/audit spine**: `MemoryImage`/`DynamicEvent`/`ModuleMapping` bind
  captures to SHA-256, canonical event hashes, normalized addresses, module
  identity. Content-addressed artifacts, Ed25519-signable replay bundles,
  explicit `untrusted_child` when unsigned. Real run produced
  `EVIDENCE_LEDGER.json`, `EXPORT_MANIFEST.json`, `RECONSTRUCTION_MAP.json`,
  per-function C, timeline. `reversed/README.md`/`HARNESS.md` are honest.
- **Fail-closed execution/isolation**: `binary_bequiv` distinguishes
  unavailable/unverifiable/diverged/equivalent; matching crashes are not
  equivalence. `sandbox.wrap` uses bwrap with ro-bind, tmpfs home, unshare
  net/pid, cap-drop ALL, die-with-parent. `detonate` uses Docker network none,
  cap-drop ALL, read-only, pids-limit. `bequiv.behavioral_check` refuses
  unsandboxed execution.
- **`binary_bequiv.py` strongest security-adjacent module**: exact
  return/out-buffer comparison, ABI-width masking, type-aware vectors, GDB
  results in debugger-owned file, bounded CLI differential with prlimit and
  bwrap, mismatch records with failing inputs and repair hints. Credible
  reconstruction verification foundation, not a vulnerability oracle.
- **`UnicornHarness`** supports x86/x86-64/ARM/AArch64/RISC-V/MIPS, page
  permissions, Windows x64 arg registers + home area, x86-32 stack args,
  instruction/event/page/capture limits. Good CPU-level foundation, no OS/
  import emulation.
- **Graph/slice architecture** sensible: configurable sink catalog, alias
  grouping, entry/export sources, semantic path collapsing, provenance;
  structured slices with source/sink/path/evidence/reconstruction targets/
  validation requirements.
- **Fuzzing hygiene, loader bounds, reporting honesty**: target validation, one
  `@@`, bounded timeouts/memory, content-addressed seeds, id:* parsing, durable
  manifest; careful PE/ELF/Mach-O bounds and refusal of unsafe PE rebasing;
  honest trust badges; VERIFICATION.md says static candidates/symbolic
  reachability are not certified exploits.

## Critical/high findings

### 2.0 The 8 sinks / 0 reachable is a false negative
[V] Stub imports have exactly eight catalog matches:
- exec_payload HIGH: CreateProcessW, GetProcAddress, LoadLibraryA
- allocation MEDIUM: HeapAlloc, HeapFree, VirtualAlloc
- anti_analysis INFO: GetTickCount, IsDebuggerPresent

VirtualAlloc is classified under allocation because `_DEFAULT_SINKS` is ordered
and allocation precedes exec_payload in `_is_sink_name`.

Why 0 reachable:
- `analysis_graph.py:424-434` creates `program -> import` (`imports`) and
  `import -> local function` (`references`), not caller -> import `calls`.
- `xref_graph.shortest_paths_from` (327-363) traverses only `calls`.
- `sink_hunter.with_reachability` (361-450) uses that BFS; imports have no
  incoming calls edge. Reproduced with a synthetic two-import graph: 2 sinks /
  0 reachable.
- `security_slices._candidate_sinks` (138-157) emits only reachable sinks, so
  0 slices; the 8 are counted as `deferred_unreachable_sinks` and discarded.

Coverage failure is worse: the full installer decompilation contains 215
`_sprintf(`, 337 `_memcpy(`, 64 `_strncpy(`, 5 `wsprintfA/W(` calls, 0 plain
`strcpy/memcpy/sprintf`. `_normalize_name` does not strip a leading underscore
(`sink_hunter.py:277-306`), so `_sprintf` stays `_sprintf`; the catalog lacks
`wsprintfA/W`, `lstrcpyA/W`, `RtlCopyMemory`, `CopyMemory`, `StrCpy`,
`memcpy_s`, `strcpy_s`. The tool cannot enumerate the main installer's static
CRT copy/format sites.

### 2.1 False confirmation: PoV oracle promotes reachability to CONFIRMED — Critical
`pov_oracle.py:223-229`: angr reaches the sink -> `confirmed=True`; the comment
says "reached is a reachability proof, not a sanitizer crash." The docstring
claims a concrete solver input is required, but the code confirms with empty
`crash_input_hex` and failed concretization. The input is written to a
TemporaryDirectory and destroyed; no reproducer. `confirm_with_aflpp`
(237-270) treats any AFL crash as confirmation with no sink check, sanitizer,
bug class, stack hash, or persisted input. `agents/loop.py:976-993`
`_claimd_vuln` extracts the first `0x...` address anywhere in the report, not
the sink; the loop logs CONFIRMED. Contradicts `finding.py:7-12` (CONFIRMED =
runtime/crypto proof). Most dangerous false-verification path in the repo.

### 2.2 ASan proxy never executes the target function — Critical
`asan_proxy.py:97-106` `_mk_harness` regex is malformed
(`r"\b(A-Za-z_|a-zA-Z_][\w]*)\s*\([^)]*\)\s*\{"`); normal definitions match
nothing and it appends `int main(void) { return 0; }`. Even on a match, the
generated main is `(void)func;`, a discarded function-designator expression,
not a call. Reproduced. `run_asan_probe` (169-191) executes the instrumented
binary without bubblewrap (untrusted LLM code); `status = "crash_confirmed" if
any(...) else "crash_confirmed"` is a tautology; `overall` can stay "pass" with
many build_failed/asan_unavailable units. Docstring claims libFuzzer-style
loop; there is no libFuzzer, coverage, corpus growth, or crash persistence.

### 2.3 PE32/Windows behavioral verification unavailable — Critical for this target
Every behavioral oracle is 64-bit-only or ELF-only:
- `binary_bequiv._run_one_unicorn_call` (377-398) only x86_64/amd64/x64 and
  aarch64/arm64; i386 unsupported.
- `insitu_trace_verifier` (147-164) same, uses SysV registers even for PE
  x86-64.
- `symdec_oracle` (121-131) only AMD64/x86-64 and AARCH64.
- `native_runner` (54-62) requires host-compatible ELF.
- `gdb_function_diff` requires GDB + bwrap (Linux ELF).
- `program_cli_diff` requires bwrap + runnable host binary; PE needs Wine,
  not modeled.

Real outputs match: Windows run 5 functions, 0 compiled, 0 behavior evaluated,
0 equivalent, strict_link_failed, all DRAFT; WSL key run 1 compiled
(`zlib_inflate_buffer`, struct=0.459, DRAFT), behav=not_run; stub
`security_properties.json` says `"supported": false`, "Exploit-mitigation
extraction currently supports ELF only." "The binary is the judge" is false for
the exact target.

### 2.4 Evidence chain: EVIDENCE_VERIFIED unreachable; corroborated is circular — High
`evidence_chain_gate.py:437-440` hardcodes `verified_count=0`;
`EVIDENCE_VERIFIED` is never produced. Corroboration (378-417) looks for the
note's line_hint and cited tokens in the LLM's own reconstructed C, not the
original decompilation/disassembly/trace. The module notes the inputs contain
"no independent original-binary evidence for individual claims," then presents
"corroborated" as evidence. The real MEDIUM `unchecked_indirect_call` note is a
conditional hypothesis; the gate corroborates `target();` because the token
exists, not attacker control/reachability/crash. `verified=0` is structural,
not a coverage result.

### 2.5 Blocking verification gates false-positive on correct reports — High
`verify.py`:
- `extract_cited_tokens` (140-157) puts every backticked token into strings;
  a report saying "It calls `strcmp` to compare" is flagged "string not in
  binary: 'strcmp'" even when strcmp is a real import. Reproduced.
- A code snippet `memcpy(dst, src, n)` is added to imports; statically linked
  memcpy -> "import/call not in binary: memcpy". Reproduced.
- `verify_capabilities` (86-122) substring-matches without context/negation;
  "command injection vulnerability" triggers `inject` and demands
  VirtualAlloc/WriteProcessMemory/CreateRemoteThread. Reproduced.
- `specific_factual_claims` includes payload/shellcode/password/encryption with
  no negation; "No hardcoded password" can be a claim.
`loop.py:691-730` makes these blocking; a false positive forces NEEDS_WORK and
can prevent convergence, training the agent to avoid naming the vulnerable API.

### 2.6 The "behavioral ladder" is compile-only in the loop — High
`differential_runtime.verify_whole_reconstruction_dir` (210-244) calls
`runtime_differential` with no `reference_c` and no `twin_dir`; with no
reference `behavior_ok=False` and `reference="no reference available
(compile-level structural smoke only)"` (181-190). Aggregate verdict can never
be "behaviorally-equivalent"; always "compile-only" or "compile-failures".
`loop.py:643-659` logs `runtime-differential: compile-only (0/N behaviorally
equivalent)`. `bequiv.behavioral_check` compiles reconstructed/reference files
directly with no auto-main wrapper, so units without main fail to link.
`_synthesize_reference` (105-117) is dead code; test_inputs are CLI arguments,
not function arguments.

### 2.7 In-situ trace verification overclaims equivalence — High
- Only x86-64/ARM64, SysV registers even for PE x86-64, no import/OS emulation.
- `insitu_breakpoint_trace_diff` compares return values/out_buffers, not
  recorded basic-block traces, despite "lockstep"/"basic-block trajectory"
  claims; `all_dyn_blocks` only for TraceDis coverage.
- Heap writes compared only if return/out buffers differ (324-362); different
  write sequence with same final buffer passes.
- Basil violations non-empty can still yield status="equivalent",
  equivalent=True (378-390), only `basil_assumptions_passed=False`.
- `fuzzflesh_stress_vectors` (99-131) keeps size_len <= buffer length; cannot
  synthesize an overflow.
- `build_prd_function_slice` (407-446) emits `int64_t callee(void)` stubs
  regardless of real signature.

### 2.8 Sink analysis is name-only; no taint/arguments/exploitability — High
- `find_sinks` (310-344) matches normalized names only; no arguments,
  decompiled code, or dataflow.
- `with_reachability` is call-graph reachability from entry/export, not
  attacker-controlled data; "source" is an entry point, not an input.
- `compute_stack_buffer_offsets` (477-509) frame-gap heuristic, unused by run,
  no buffer/copy-size/destination correlation.
- `find_sinks` allows export/symbol nodes; a binary exporting its own memcpy is
  a "sink."
- `_normalize_name` misses leading underscores/Windows APIs.
- `total_sinks` counts unique (category, name), not call sites.
- Catalog includes malloc/free/VirtualAlloc/VirtualProtect/GetProcAddress/
  LoadLibrary/printf: capability/allocator indicators, not vulnerabilities.
- `security_slices._candidate_sinks` drops unreachable sinks and, if any
  high-risk reachable sink exists, ignores all other reachable sinks.
- `validation.required_checks` are strings; no executor. Slice status starts
  not_started and is never updated by a machine verifier.
- `SupervisorLoop._slice_status_from_report` sets confirmed if the worker
  report contains "CONFIRMED:" — prose, not proof.

### 2.9 Symbolic and fuzzing depth far below SOTA — High
- SymDec: 5 s/50 steps/8 paths default, 60 steps max; buffers 8/12 bytes;
  `size_len` set to buffer length or half (168-170) so it cannot synthesize an
  overflow; cstr printable ASCII or NUL; no binary/high bytes/embedded NULs;
  no magic-constant extraction despite docstring; x86-32 unsupported; Windows
  x64 uses SysV registers; in-process angr with no hard timeout around a single
  simgr.step() (186-219).
- `fuzzing.py` is a planner; never runs a campaign.
- `pov_oracle.confirm_with_aflpp` naive 120 s invocation: no instrumentation
  check, sanitizer, corpus, dictionary, cmplog, triage, reproducibility,
  persisted crash.
- `asan_proxy` no-op.

### 2.10 Differential/variant/red-team modules weak — Medium
- `differential.py:127-201` nearest-address matching with no distance
  threshold; character-level SequenceMatcher; diff_sinks compares counts only.
- `variant_analysis.py` keyword search; bounds_loop matches almost any for
  loop; deref_pointer almost any pointer assignment; noisy ranking.
- `redteam.py` static posture checklist from caller booleans; can report
  "strong" without testing sandbox/egress/prompt injection/tool output.
- `evidence_chain_gate.queryx_sink_slice_audit` line regex, not AST/dataflow;
  flags system() with constant arg, strcpy with constant source, malloc+
  memcpy regardless of relation; QX-UAF-FREE-USE only checks the name appears
  later; `compute_dafl_backward_slice` regex def-use, array/struct aliasing
  wrong.
- `deduplicate_security_findings` keys address/kind/sink and keeps longest
  detail, not strongest evidence; no-address findings collapse to "global."

### 2.11 Triage/reporting/coverage not decision-grade — Medium
- No SARIF, CI integration, baseline/diff mode.
- No root-cause dedup; no exploitability (ASLR/DEP/canary/CFG, heap layout,
  write primitive, constraints, CVSS); `security_properties.json` ELF-only.
- No coverage denominator; sinks.json says 8 total/0 reachable without saying
  how many functions/call sites were examined.
- `SECURITY_AUDIT_GUIDE.md` 11 notes mostly INFO boilerplate, one speculative
  MEDIUM, one LOW; no summary/priority/"no confirmed vulnerabilities."
- `findings.md` duplicates the guide; `review.md` empty.
- `finding.py` clean five-tier schema unused by the security path; slice status
  parsed from prose.

### 2.12 Windows portability/stability — High for daily use
- `agents/runtime.py:33 import fcntl`; `scratch_quota.py:18 import resource`;
  core agent modules fail to import on Windows.
- Real run needed a wrapper with shims (analyze_headless, `_save_meta`
  O_DIRECTORY, observability fcntl/dir_fd).
- Windows test run: 217 failed, 942 passed, 62 skipped, 30 errors; some
  environment-specific, but POSIX imports and a hard access violation in
  `constructor_pre_emulator.py` (Unicorn mem_map) are code-level.
- `binary_bequiv`/`insitu` do not isolate Unicorn in a subprocess; `mem_map`
  can raise a native access violation Python cannot catch, killing the process.
- `backend_selector.py:95-179` routes PE to `bochs_pe`, but
  `probe_runner.py:19-26` registers only unicorn/native/symbolic; `bochs_pe`
  has no runner; available_backends advertises Bochs/QEMU capabilities not
  implemented. Selector unused for dispatch (`probe_runner.py:44-60` uses
  `probe.expected_backend or "unicorn"`).
- `UnicornHarness`/`load_pe` do not resolve imports/IAT, relocations, TLS,
  PEB/TEB, heap; a real PE entry fails at CRT/import access.

## Daily / big-project verdict

**No, not as a vulnerability discovery tool.** Reasons: PE32 i386 has no
behavioral verification; 8/0 is a false negative; false-confirmation paths are
unacceptable; blocking gates false-positive on normal report language; no
coverage-guided fuzzing/sanitizer matrix/triage/reproducer/SARIF; Windows
requires WSL + shims.

Usable on a small ELF target in WSL for decompilation/reconstruction drafts and
evidence packaging, with `binary_bequiv` on leaf functions and a human verifying
every claim.

## Teammate recommendation

Not to product security, IR, or pentest teams — labels (CONFIRMED, verified,
corroborated, STRUCTURALLY_VERIFIED) are too easy to misread; a junior analyst
could treat them as proof. Yes, with strong caveats, to an RE research teammate
who runs WSL/ELF, reads the code/evidence ledger, treats findings as SUSPECTED,
and independently reproduces any PoV. Recommendation: "Use it to draft C from
Ghidra and package evidence; do not use it to decide whether a bug is real."

## Top 10 fixes

1. **Link import sinks to callers + call-site nodes.** Add function->import
   `calls` edges (or traverse calls+references); accept imports as sink
   boundaries; report call-site addresses. Strip leading `_`/`__`; add
   wsprintfA/W, lstrcpyA/W, RtlCopyMemory, CopyMemory, StrCpy, _sprintf,
   _memcpy, _strncpy, memcpy_s, strcpy_s. Very high, low-medium.
2. **Make PoV truthful/reproducible.** Split reached from crashed; confirm only
   on sanitizer/crash at the sink; persist input + repro command; replay on
   original; check bug class; remove reach=confirmed; `_claimd_vuln` must
   extract the actual sink, not the first 0x. Very high, medium.
3. **Fix the ASan proxy.** Correct `_mk_harness`; call the function with
   generated typed args; run under bwrap; preserve crash inputs; libFuzzer/AFL++
   with coverage; pass only when a harness executed; never pass with build
   failures. Very high, medium.
4. **Fix verify_claims/verify_capabilities false positives.** Keep imports and
   strings separate; don't treat backticked API names as string literals;
   ignore code snippets for import claims; context/negation; command injection
   must not require VirtualAlloc. High, low-medium.
5. **Wire the behavioral ladder to a real reference/harness.** Supply a
   reference or generated harness calling the function with typed args; don't
   call compile-only "behavioral"; use binary_bequiv for ELF; add sanitizer;
   report behavior_ok only when exercised. High, high.
6. **Support PE32/Windows or explicitly mark unsupported.** i386 Unicorn,
   Windows x64 ABI, PE IAT/import stubs, PEB/TEB, heap, TLS; or return
   NOT_APPLICABLE and stop claiming behavioral verification for PE. High, high.
7. **Add taint/argument-aware sink analysis.** Parse decompiled C/IR; track
   attacker inputs to sink args; check bounds/constant sizes/sanitization;
   suppress printf("literal"), system("constant"), provably bounded strcpy.
   High, high.
8. **Make the evidence chain real.** Implement EVIDENCE_VERIFIED or remove the
   tier; anchor claims to original decompiled lines/disassembly/trace; don't
   corroborate against the LLM's own code; report "0 independently verified; N
   token-corroborated." Medium-high, medium.
9. **Integrate real fuzzing.** AFL++ campaign with instrumentation check,
   corpus, dictionary, cmplog, sanitizer build, crash triage, minimization,
   reproducibility; connect crashes to PoV/evidence ledger. High, high.
10. **Decision-grade triage/reporting.** SARIF, root-cause dedup, coverage
    denominators, confidence/exploitability, CONFIRMED only with runtime proof,
    remove INFO boilerplate, "no confirmed vulnerabilities / coverage X%".
    Medium, medium.

Also: differential nearest-address threshold; variant keyword noise; redteam
static booleans; insitu equivalent-with-Basil-violations; asan overall pass
logic; fuzzing `-S`/`-p explore` semantics.

## Competitive gap

| Dimension | Angerona | CodeQL/Semgrep | AFL++/libFuzzer | AIxCC winners |
|---|---|---|---|---|
| Input | Binary, Ghidra/IDA export | Source/SARIF | Binary/source harness | Source+build+binary |
| Dataflow/taint | Name catalog + call graph | Interprocedural taint | Coverage-guided mutation | Fuzzing+LLM+sanitizers |
| Reachability | Entry/export call graph; imports broken | Path queries/dataflow | Dynamic coverage | Dynamic+static |
| PoV | angr reach or any AFL crash; no repro | N/A | Crash+sanitizer+repro | Required PoV/repro/dedup |
| Fuzzing | Planner only; 120 s naive | N/A | Mature | Core module |
| Sanitizers | ASan proxy no-op | N/A | ASan/UBSan/MSan | ASan/UBSan |
| Symbolic | Shallow angr 5 s/50 steps | N/A | Hybrid optional | Hybrid |
| Patch loop | None | N/A | N/A | Full patch+validation |
| Dedup/triage | Naive token/address | SARIF/baselines | Crash dedup | ATLANTIS |
| SARIF/CI | None | Native | Integrations | Submission pipeline |
| Evidence/audit | Strong | Good | Good | Strong |
| Reconstruction verification | Unique Unicorn/GDB/CLI for ELF | N/A | N/A | Not focus |
| Real bug yield | 0 confirmed; 8 imports/0 reachable | Mature | Mature | 54/63 synthetic, 18 0-days |

Honest positioning: not a CodeQL/Semgrep competitor and not an AIxCC CRS.
Closest to LLM4Decompile/SK2Decompile/ReSym/D-Helix in intent, plus an
evidence/audit spine. Differentiator is evidence ledger + reconstruction
verification, not vulnerability discovery. The claim of "better verification
honesty than any AIxCC team" is not supported: better evidence packaging and
some fail-closed statuses, but also false confirmations and a structural
verified=0.

## Score: 4/10

- 3/10 vulnerability discovery.
- 6/10 evidence-first RE/reconstruction workbench.

Verdict: do not adopt as a vulnerability scanner. Limited pilot only: WSL +
ELF + small scope + human verifier, for decompilation/reconstruction drafts and
evidence packaging. Do not trust CONFIRMED/verified/corroborated/
STRUCTURALLY_VERIFIED without independent reproduction.

## Verified facts

- Stub has exactly 8 catalog matches (CreateProcessW, GetProcAddress,
  LoadLibraryA, HeapAlloc, HeapFree, VirtualAlloc, GetTickCount,
  IsDebuggerPresent).
- Import nodes have imports/references edges, not calls; BFS follows only
  calls; synthetic two-import graph reproduces 2/0.
- `_mk_harness` does not match a normal definition and appends an empty main;
  even a match is referenced, not called.
- `pov_oracle` confirms on angr reached and any AFL crash; inputs deleted.
- PE32 i386 unsupported by binary_bequiv/insitu/symdec/native/gdb;
  security_properties ELF-only.
- `evidence_chain_gate` hardcodes verified_count=0; EVIDENCE_VERIFIED
  unreachable.
- verify_claims flags backticked strcmp and snippet memcpy; verify_capabilities
  flags "command injection" as inject.
- `verify_whole_reconstruction_dir` supplies no reference, so behavior_ok is
  always false.
- Main installer has 215 _sprintf, 337 _memcpy, 64 _strncpy, 5 wsprintfA/W;
  catalog/normalizer misses them.
- Real run: 5 functions, 0 compiled, 0 behavior evaluated, 0 verified, 11
  token-corroborated, 0 queryx hits, all DRAFT; WSL 1 compiled, DRAFT,
  behav=not_run.
- Windows test run: 217 failed, 942 passed, 62 skipped, 30 errors;
  fcntl/resource imports; Unicorn access violation in constructor_pre_emulator.
