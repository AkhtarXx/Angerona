# Principal Binary RE Review — Wave 1

Reviewer: principal binary reverse engineer (decompilers, types, C++ RTTI,
binary diffing, PE/MSVC, verification). Read-only review, 2026-12-13.
Verified = read code/artifacts or ran a read-only in-process check.

## What is done well

- **Evidence integrity/fail-closed engineering is genuinely strong.**
  Full SHA-256 binary keys; `_dump_is_complete` requires schema/mode/metadata
  SHA-256; project receipts bound to the target; decompile evidence records raw
  bytes/hash/exporter/JDK/return code/attempt receipt; staged export with file
  and directory fsync, atomic rename, rollback, symlink refusal, lock file;
  content-addressed evidence ledger.
- **The real bulk export is useful.** 21,982 internal functions, 21,828
  decompiled, 7,382 strings, 634 imports, PE32 x86; 20 MB/602k lines of
  pseudocode; 188 overlay payload files including `IDM5.tmp`; the unpacker was
  reversed to recover the `!--END FILE--!` marker, record format, and static
  zlib 1.1.4.
- **Itanium RTTI/vtable recovery is unusually rigorous.** type-name string ->
  `type_info` -> vtable header -> address point; callable first slot; primary
  vs secondary tables; VTT candidates; virtual-base prefixes; base-typeinfo
  closure and `this`-adjustment validation; explicit rejection when the
  structural conjunction fails.
- **Failure semantics are honest in the deterministic path.** `empty`/
  `partial`/`ok`; DRAFT/PARTIAL/STRUCTURALLY_VERIFIED/BEHAVIORALLY_VERIFIED/
  VERIFIED; docs repeatedly say pseudocode is not source and parity fails.
- **Verification ladder has the right shape.** compiler/optimization sweep,
  native StructDiff, optional BinDiff/BinExport, Unicorn/GDB/CLI differential,
  symbolic seeds, vulnerability-erasure guard, lexicographic D-score, evidence
  chain/QueryX/DAFL checks.
- **Operational hardening.** IDA per-function decompiler watchdog/soft cancel;
  IDA host lock; bwrap sandbox; prompt-injection scan; untrusted binary-data
  fencing.

## Critical findings

### PE32 type/struct model uses 8-byte pointers and LLP64-incorrect `long`
- `type_flow_unifier._normalize_c_type` maps every pointer to 8 bytes
  (112-129); `_TYPE_TO_C99["long"] = ("int64_t", 8)` (59-60).
- `type_recovery._likely_pointer_size()` always returns 8 (210-212);
  `_width_for_c_type` maps `long` to 8 (540-549).
- `pcode_struct._infer_width` maps `long`/`ptr` to 8 (62-71).
- Real PE32 stub: 87 structs/209 fields, **55 fields** are `void *` or
  8-byte-width; `RecoveredStruct_2` has `void *` at +0xc/+0x10 then int32 at
  +0x14; reconstructed `STARTUPINFOA` and `z_stream_t` use 8-byte pointers on a
  32-bit target. Wrong offsets, overlapping fields, failed compile/link,
  invalid behavioral comparison.

### MSVC C++ RTTI/vtable recovery is effectively absent
- `cpp_recovery._extract_class_from_vtable_name` only handles `vtable for`,
  `_ZTV`, `??_7` (332-352); no MSVC Complete Object Locator parser.
- Real MFC PE: 889 `vftable` references in decompiled text, **0 classes**
  recovered; full installer 3 vtable-like nodes, `find_vtables()` 0.
- `REDump.symbolsArr` exports only `getName()`, no namespace, cap 8,000; the
  full installer has exactly 8,000 symbols, losing vftable labels.

### PE verification is mostly ELF-only
- `structdiff._load_elf_context` returns `format="unknown"`/empty sections for
  PE; real PE32 fingerprint returned `None`; `diff_function_binaries` returns 0
  and `verified=False`.
- `binary_bequiv._run_one_unicorn_call` only x86_64/AArch64; i386 unsupported.
- `insitu_trace_verifier` same, and uses SysV registers even for PE x86-64.
- `symdec_oracle` only AMD64/AArch64.
- `program_cli_diff` requires bwrap + runnable host binary; a GUI PE is
  unevaluable.
- The "267 input pairs/11 GDB calls" result is a toy `add`, not PE/MSVC
  evidence.

### Ghidra full export has no instruction-level data; CFG spine is synthetic
- `REDump.functionsArr` (282-334) emits metadata/decompiled C/callees/callers/
  xrefs/body ranges/params, no disassembly; only single-function mode emits
  `disassembly`/`pcode`.
- Real `analysis.json`: **0** `"disassembly"`/`"instructions"` keys.
- `cfg_spine.build_function_cfg` falls back to `_synthetic_blocks`, which reads
  `properties["disassembly"] or properties["decompiled"]` and parses C lines as
  assembly; addresses are fabricated by incrementing from the entry.
- `indirect_flow` expects instruction nodes; none. `stack_frame_recovery`
  falls back to decompiled text. `canonical_ir` is not wired.
- The README "CFG spine/dominators/loops/control-dependence" feature map is not
  matched by the code.

### Trust badges/evidence chain overclaim
- `compute_trust_badge` makes `VERIFIED` from compile + 16 vectors + heuristic
  structural score >= 0.72; `behavioral_equivalent` for a no-arg function uses
  a single `[]` vector.
- `validate_evidence_chain` only checks line hints/token presence and address
  > 0; it explicitly says there is no independent original-binary evidence;
  `verified_count=0` is hardcoded.
- Real `SECURITY_AUDIT_GUIDE.md` presents a MEDIUM `unchecked_indirect_call` on
  `FUN_0040aca0` whose exported callers are `__local_unwind2`/`__local_unwind4`;
  the "attacker-controlled EAX" claim is unsupported.
- `writeback_plan.json` includes DRAFT renames; the applier does not filter
  badges.

### Windows native pipeline is broken
`export.py` top-level `fcntl` and `O_DIRECTORY`; Unix `analyzeHeadless`;
`RunWorkspace._save_meta` O_DIRECTORY; observability `fcntl`/`dir_fd`; the real
output required a shim.

### Call graph is truncated/name-based/namespace-lossy
`REDump.nameSetArr` and IDA `_callers`/`_callees` cap at 200 and emit names
only; many real rows have exactly 200 callers; `analysis_graph` resolves by
simple name; `symbolsArr` drops namespaces. MFC overloads collide; reachability
and security slices are based on false edges. `CALL_SUMMARY.json` calls itself
"authoritative" but is an undercount.

### AI fallback stores raw decompilation as reconstructed source
`reconstruct_binary` evaluates raw decompilation if the provider fails
(1700-1703); real journal has `model_used="raw-decompilation"`,
`compiled=false`; `_assemble_and_write_project` writes `fn.code` anyway.

### PE main detection is systematically wrong
`detect_main_function_name` returns `___tmainCRTStartup` on the real installer;
the prompt forces `int main(int argc, char **argv)`; `main.c` hardcodes
0x400000, calls `FUN_004018f0` without `nCmdShow`, and omits the real WinMain
signature. It wastes the default 40-function budget on CRT helpers.

### Type/struct recovery is regex-heavy and ignores engine types
`pcode_struct` claims p-code but only regexes C; 135 "structs" for 272
functions, many one-field; `reconstructor` does not ingest Ghidra/IDA params/
types, PDB, or DWARF; `debug_symbols.py` has no callers.

### Function-boundary recovery is mostly delegated
`reconcile_and_stitch_engines` has no callers; `recover_unwind_metadata` is used
only for triage, not to create/repair boundaries.

### Cross-engine parity is not achieved
Ghidra `function_count` includes externals (376 vs 272 internal); IDA counts
internal; IDA `_xref_type` collapses conditional/unconditional; full exports
lack disassembly; call caps/namespace loss differ.

### Structural/behavioral verification rigor is below claims
Native StructDiff is a weighted similarity over CFG/WL block signatures,
mnemonic bigrams, calls, constants, strings; ELF-only in practice; greedy
matching inflates matched_count; BinDiff optional. Unicorn executes original by
address and recompiled by ELF symbol; no relocations/imports/TLS/syscalls; only
x86-64/AArch64; 16 deterministic vectors; return/out-buffers only; no global/
heap/file/network/concurrency equivalence. Evidence chain is self-consistency.

### PE project build path is not a PE build path
Makefile uses `gcc`, `mkdir -p`, `rm -rf`; `recover_binary_globals` ELF-only;
PE globals undefined; `infer_required_headers` returns no headers; strict link
cannot succeed.

### Research credits overstate integration
QBinDiff/LENA/BINREX have tests but no main-pipeline callers;
`unified_structural_diff` exists only in a docstring; PDB/DWARF not wired;
hybrid C+disassembly prompting is inert because full exports lack disassembly;
`reconcile_and_stitch_engines` dead.

### Smaller issues
Go `filetab` parsed as null-terminated strings (wrong); lexicographic Go
version compare; MBA Z3 proofs default 32-bit; `verified_{idx}_{name}.c` written
even when verification failed; export ignores decompilation truncation;
`R2I` gives raw pseudocode 0.72-0.94; DRAFT writeback.

## Daily/big-project verdict

**Daily: no, not as a primary RE workspace, and not on Windows.** On
Linux/WSL the deterministic export is useful, but IDA/Ghidra/Binary Ninja do
export/interactive analysis better; no instruction-level data means no CFG/
dataflow/stack/indirect-flow work; call graph/types too lossy for vulnerability
triage. Use as a sidecar: bulk Ghidra export, content-addressed evidence,
prompt-injection-safe LLM context, narrow leaf-function rewrite.

**Big real project: no.** Wrong target class (PE32 MSVC C++), scale (40-function
default; 22k functions infeasible), verification does not cover PE32, type/C++
regression vs Ghidra, trust risk in security guide.

## Teammate recommendation

Conditionally yes as a research beta/pilot, not a standard tool. Recommend to:
ELF x86-64 LLM-assisted decompilation research; Itanium stripped C++ RTTI;
bulk Ghidra export/evidence. Do not recommend to production Windows malware/
installer teams, MSVC C++ class recovery, teams treating VERIFIED/security guide
as confirmed, or teams that cannot send binaries to Cloudflare. Rules: treat
badges/findings as hypotheses; use ELF x86-64 first; keep raw engine export as
source of truth.

## Top 10 fixes

1. Pointer-size/ABI-aware type model across type_flow_unifier, type_recovery,
   pcode_struct, structdiff, binary_bequiv; LLP64 on Windows. Critical, M.
2. Windows portability or honest gating. Critical, S-M.
3. MSVC RTTI/COL + namespace-preserving symbol export. High, M.
4. Instruction-level full export + wire CFGSpine/IndirectFlow/StackFrame/
   canonical_ir. High, M.
5. Call-graph fidelity: addresses + namespaces, address-based edges, remove/
   flag 200 cap, stop calling CALL_SUMMARY authoritative. High, M.
6. Harden trust semantics: rename VERIFIED, require original-binary dataflow/
   bytes for corroboration, gate DRAFT writebacks, caveat security guide.
   High, S.
7. PE structural diff + PE32 Unicorn + correct PE x64 ABI. High, M-L.
8. PE entry/main detection + CRT filtering (entry -> CRT -> WinMain/main).
   High, S-M.
9. Ingest engine types/PDB/DWARF; one type source of truth. High, M-L.
10. Qualify verification/benchmark: held-out candidate vs Ghidra/IDA, report
    unevaluable rates/cost, coverage-guided vectors. High, L.

## Competitive gap

IDA: stronger x86 decompiler/types/PDB/TIL/C++ RTTI/boundaries/interactive/
debugger/plugins. Ghidra: free, strong decompiler, p-code IR, types, RTTI,
boundaries, BinExport; Angerona hides p-code/instructions and its C++ agent is
worse on MSVC. Binary Ninja: best IL/type propagation/HLIL/UI/plugins; large
gap. BinDiff/Diaphora: mature graph matching; Angerona native StructDiff is a
heuristic, ELF-only, greedy. rev.ng: real decompiler/DLA/IR; Angerona's DLA2
credit is regex type flow. Research (LLM4Decompile, Agent4Decompile,
SK2Decompile, ReSym, TypeForge, RecStruct, D-Helix, SymDec): learned/constraint/
interprocedural/symbolic; Angerona borrows ideas but implements lightweight
approximations. Genuine differentiation: auditable bulk export, fail-closed
provenance, Itanium RTTI, verification-ladder design, honest docs. Not:
decompiler quality, types, MSVC C++, PE32, boundaries, formal equivalence,
scale, Windows.

## Score: 5/10

| Dimension | Score |
|---|---:|
| Evidence/provenance engineering | 8/10 |
| Bulk export coverage | 7/10 |
| Decompiler output quality | 3/10 |
| Type/struct recovery | 2/10 |
| C++ RTTI/vtables | 3/10 |
| Stripped-binary support | 3/10 |
| PE support | 2/10 |
| Function boundary recovery | 3/10 |
| Cross-engine parity | 3/10 |
| Structural/behavioral verification rigor | 4/10 |
| Windows usability | 2/10 |
| Honesty of documentation | 7/10 |
| **Overall** | **5/10** |

Verdict: pilot only; not a primary RE platform or production security tool.
Use for Linux/WSL ELF bulk export/evidence, narrow leaf-function LLM rewrite,
Itanium RTTI research, prompt-injection-safe LLM sidecar. Not for Windows
PE/MSVC production RE, "clean whole-project C", security findings without
independent validation, VERIFIED as proof, or 22k-function reconstruction.
