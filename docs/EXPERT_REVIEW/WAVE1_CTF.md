# CTF / Time-Pressure Review — Wave 1

Reviewer lens: CTF reverse engineering champion, timed events, pwn/mobile/
crypto/firmware/custom-VM workflows. Read-only review, 2026-12-13.
[Verified] = read exact code or observed output; [Inference] = judgment.

## What is done well

- **Deterministic export/evidence packaging**: `export_analysis` writes
  `analysis.json`, `all_decompiled.c`, per-function `.c`, strings/imports/
  exports/symbols, `functions.csv`, `CALL_SUMMARY.json`, `EXPORT_MANIFEST.json`,
  `EVIDENCE_LEDGER.json`; atomic promotion; prompt-injection scanning. Real
  stub: 272 functions/271 decompiled/338 strings/104 imports, manifest status
  partial.
- **Batch spine is a real pipeline**: eight stages, per-stage status/timing/
  errors, `batch_report.json`, final checkpoint.
- **Resume/evidence authority**: target SHA-256 + engine + every artifact bound
  to an external audit ledger event.
- **Engine adapters solid on Linux**: Ghidra cache completeness/project
  receipts/headless; IDA host locking, idle/wall timeouts, RSS/process limits,
  cache receipts. Real Ghidra export: 21,982 functions/21,828 decompiled in
  ~15 minutes.
- **Honest failure semantics**: DRAFT when uncompiled; real report 0 compiled,
  all DRAFT, strict_link_failed, behavior not_run.
- **Safety engineering**: MCP read/write separation, untrusted wrapping, deny
  unknown tools; web loopback/Host/Origin/token; Docker detonation with
  network none/cap-drop/read-only/pids/memory/cleanup; bequiv refuses
  unsandboxed execution.
- **Fast triage**: `hardened-triage` on notepad.exe 1.02 s, build profile,
  Go/Rust/unwind/Mach-O sections; real `.gopclntab`, Rust `.dep-v0`, PE
  `.pdata`, ELF `.eh_frame`, Mach-O metadata parsing.
- **Decompiled-C cleaning**: stub 337,173 -> 289,693 chars (14.08%), 111
  warning comments removed.
- **MCP surface** best integration point: list/decompile/disassemble/xrefs/
  search/bindiff/verify.
- **Claim verification** good anti-hallucination intent.

## Critical/high findings

### Critical: analysis graph is function-only; CFG/indirect-flow/pseudocode/
### sink reachability are not grounded in instructions
`src/scripts/REDump.java::functionsArr` (282-334) emits only function metadata
+ decompiled C in full mode; `ida_dump.py::_function_entry` (676-711) only
emits disassembly when Hex-Rays times out; `analysis_graph.from_engine_json`
(236-434) creates no instruction/block nodes.

Concrete on the shipped IDM analysis:
- `CFGSpine.build_function_cfg(FUN_00402000)` -> 1 block, 119 "instructions"
  parsed from decompiled C comments/declarations, not a CFG.
- `IndirectFlowRecovery.find_switch_tables()` -> 0 on a 272-function PE.
- `PseudocodeGenerator.generate(FUN_00402000)` -> empty body.
- `FunctionSummarizer.summarize` -> "calls 8 function(s)" with no purpose.
- `SinkHunter.run()` -> 8 sinks, 0 reachable; 181 callee-name import matches,
  0 call edges to imports.

### Critical: AI reconstruction too slow/cloud-dependent for timed events
Real run: 5,403.73 s (90 min), 5 functions, 0 compiled, all DRAFT,
strict_link_failed; 10 AI calls, 126,171 completion tokens, $0.257; ~23 min/
function. Defaults: thinking=max, max_rounds=3, verify_behavior, security
review, symbolic seeds.

### High: Windows not usable out of the box
`python -m src --help` UnicodeEncodeError cp1252 (`→` in analyze-any help);
`export.py`/`agents/runtime.py` top-level fcntl; `_save_meta` O_DIRECTORY;
`analyze_headless` Unix script; 217 failed/942 passed/62 skipped/30 errors.

### High: reconstruction selects wrong functions and calls CRT startup main
`order_functions_bottom_up` (502-536) sorts by fewest deps/size; 5-function run
selected 3-byte thunks, CRT startup, zlib wrapper; real logic
`FUN_004018f0`/`FUN_00402000` never selected. `detect_main_function_name`
(482-499) has no PE/WinMain logic; `_text_section_bounds` (410-427) ELF-only.

### High: `--analysis-json`/`--resume-workspace` not bound to target hash
`reconstruct_binary` (1092-1126) loads preexported analysis without comparing
`analysis.metadata.sha256` to target SHA; mismatched analysis yields plausible
but wrong reconstruction.

### High: sink reachability broken
On stub: 181 callee-name import matches, 0 function->import call edges;
SinkHunter 8 imported sinks, 0 reachable. `from_engine_json` only adds
program->import and import->local function.

### High: batch pipeline can report success on empty analysis
`BatchSpine._stage_analyze` (564-739) does not fail on function_count == 0;
export writes status "empty"; return code only checks stage status/checkpoint.

### High: many advanced modules unreachable from CLI/MCP
`unicorn_wx_oep_hunt`, `api_micro_execute_trampoline`,
`emulate_decrypt_strings_unicorn`, `diff_evasion_traces`,
`packhero_entry_graph_signature`, `packgenome_synthesize_yara` have no
CLI/MCP callers; `unpacking.py` MemoryDumpReconstructor/CapeReportAdapter no
callers; pov_oracle only agents/loop; interproc_taint/canonical_ir no IR
builder; firmware_extract only agent orchestrator/re_analysis.

### Medium: gadget-find is not a pwn tool
`_cmd_gadget_find` hardcodes pointer_size=8 (cli 1675); GadgetFinder uses only
CS_ARCH_X86 (92-109). On 64-bit notepad.exe emitted 32-bit mnemonics at file
offsets (0x0004034f), not image VAs; scans whole file, not executable
sections; no --base, ARM/MIPS, dedup; 4.84 s/200KB, 289KB JSON.

### Medium: indirect-flow --function ignored
`_cmd_indirect_flow` (1689-1714) never reads ns.function; scans all functions;
0 switch tables anyway.

### Medium: pseudocode/function-summary low-value
On FUN_00402000 (2,104 bytes) pseudocode 4 lines (header/signature/braces)
because no block/instruction nodes; --structured renders C lines as `// asm:`;
summarizer generic.

### Medium: PE reconstruction lacks MSVC/cl.exe and mislabels PIE
`_detect_pe_details` (220-235) never sets is_pie; real report is_pie true,
compiler_family unknown. `candidate_profiles` (287-379) only mingw gcc/clang;
no cl.exe/clang-cl/MSVC.

### Medium: CLI ergonomics/reliability inconsistent
48 subcommands overlapping; no --version/completion/global timeout; exit codes
vary (full-re 0/2/3, reconstruct 0/2, analyze-any 0/3, android-audit 0/2/3/4);
gadget-find missing file traceback because main catches only RuntimeError/
ValueError.

### Medium: no multi-target batch manifest, no writeback CLI, no live sync
sota-batch one binary; ida_writeback.py exists and writeback_plan.json is
generated but no `angerona writeback`; decompile re-opens Ghidra per call.

### Medium: test health Linux-qualified only
README 1,851 passed Linux; Windows 217 failures/30 collection errors.

## Daily/competition verdict

**Daily: no.** IDA/Ghidra/Binary Ninja faster/interactive; Angerona's unique
value is batch orchestration, evidence packaging, AI reconstruction research.

**Big competition: no, not primary.** Need sub-second file/checksec/strings,
interactive decompiler, debugger, ROPgadget/ropper/pwntools, z3/angr,
Frida/jadx, binwalk/unsquashfs. Angerona is a slow batch wrapper around
IDA/Ghidra plus a function-level graph that cannot answer decisive questions.
Fast paths (hardened-triage, analyze-any, compiler-detect) useful as a
background sidecar.

## Teammate recommendation

Not as a CTF primary tool. Linux batch malware triage/audit: yes with caveats
(sota-analyze --engine ghidra --json; read all_decompiled.c, functions.csv,
CALL_SUMMARY.json, strings, ledger; sink_report is imported APIs not
vulnerabilities; reconstruct --analysis-json only hand-picked functions). Pwn/
mobile/crypto/firmware/custom-VM: no. Windows: no out of the box.

## Top 10 fixes

1. Add function->import call edges with alias normalization (`__imp_`, `j_`,
   `thunk_`, `@plt`). S, very high.
2. Fail closed on empty/partial analysis in BatchSpine._stage_analyze and
   sota-analyze (function_count > 0, valid manifest, minimum decompile ratio).
   S, very high.
3. Bind --analysis-json/--resume-workspace to analysis.metadata.sha256, engine,
   producer contract; fail on mismatch. S, high.
4. Add `--fast`/`--budget-seconds` competition preset: 10-20 key functions by
   string xrefs/security sinks, thinking low/medium, max_rounds 1, no behavior/
   symbolic/security review, hard wall budget. M, critical.
5. Export per-function disassembly/basic blocks in full mode and build
   instruction/block nodes; CFGSpine consumes them. M-L, critical.
6. Windows portability: guarded fcntl, analyzeHeadless.bat, skip O_DIRECTORY
   fsync, UTF-8/ASCII help, Windows smoke. M, high.
7. Expose dead advanced modules: unpack, decrypt-strings, anti-debug,
   crypto-scan, vm-unfold, pov. M, high.
8. Fix PE reconstruction: .text bounds, WinMain/wWinMain/CRT detection,
   DllCharacteristics PIE, mingw/clang-cl/MSVC profiles. M, high.
9. Fix/rename weak CLI features: gadget-find pointer size/arch/base/section;
   indirect-flow --function; real graph-backed pseudocode/summary or remove;
   catch FileNotFoundError. S-M, medium.
10. Batch ergonomics: --input-list multi-target manifest, NDJSON progress,
    global --timeout, consistent exit codes, --version, completion, writeback.
    M, medium.

## Competitive gap

IDA/Ghidra: interactive decompiler/graph/type editor/xrefs/debuggers/plugins/
scripting; Angerona is headless batch wrapper, no live sync/type editing/
debugger/plugin ecosystem. Binary Ninja: no support. angr: only narrow
symbolic-probe/bounded SymDec; no general symbolic execution/constraint output/
exploit synthesis. z3: only opaque-predicate pruning; no solve/key recovery/
constraint export. Frida: Android runtime extraction only; no native scripts/
iOS/interactive instrumentation. Top CTF workflow covers triage/export/
orchestration but not decisive interactive/exploit-development steps.

Missing competition-critical: anti-debug bypass/patch generation, GDB/x64dbg
attach, ScyllaHide/TitanHide; automatic VM handler extraction/lifting/symbolic
execution; crypto key/IV recovery/algorithm ID/z3/Sage; firmware SquashFS/
UBIFS/JFFS2/QEMU; pwn heap/libc/ROP quality/one_gadget/pwntools/exploit
synthesis; iOS/native Frida; web automation/JS deobfuscation/proxy.

## Score: 4/10 timed CTF; 6/10 Linux batch triage/audit

Verdict: hold as CTF primary; conditional pilot as Linux batch triage/evidence
sidecar. Adopt only after fixes 1-6. Not on Windows; not primary for pwn/mobile/
crypto/firmware/custom-VM/anti-debug.
