# Solana / SBF & Blockchain RE Review — Wave 1

Reviewer lens: Solana/SBF, Anchor, account model, CPI/PDA, multi-engine fusion.
Read-only review, 2026-12-13. [V] verified; [I] inference; [U] unverified (no
real Solana `.so` in checkout).

## Hard limit

No real Solana binary in the checkout: `samples/lbuz_program.elf` absent
(`samples/README.md:3-5`); all three real-adapter tests skipped
(`tests/test_solana_adapter_behavior.py:14,25-100`);
`docs/verification-results.json` records "real Solana sample not present".
Docs say deployed Solana targets are unqualified (`docs/VERIFICATION.md:114`,
`README.md:122-126`). Real-program accuracy is unverified.

## What is done well

- **SBF/ELF identification and routing**: `SOLANA_ELF_MACHINES` 0x00F7/0x0107;
  `is_solana_elf` reads e_machine; `select_engine` keeps IDA primary when SBF
  loader available, Ghidra otherwise with reason; Ghidra pins
  `eBPF:LE:64:default`/`eBPFSol` and includes processor tag in project/cache
  key; IDA producer contract includes Solana loader hash.
- **Adapter detection/probes**: detects Ghidra/IDA/Binary Ninja/r2/
  llvm-objdump/anchor-cli/solana-cli with env overrides and hints;
  `ghidra_solana_language` prefers eBPFSol; `probe_solana_adapter_runtime`
  runs a 5-function analysis and checks observed Ghidra processor.
- **Multi-engine fusion**: sequential engines, failure isolation, merge by
  normalized address, `_sources`/`_decompiled_source`/`_decompiler_kind`,
  ELF header as architecture truth, metadata policy against calling SBF
  pseudocode Hex-Rays evidence.
- **Anchor IDL strongest module**: duplicate-key/NaN/Infinity/oversize/depth/
  duplicate name/discriminator/base58/8-byte validation; streaming identity and
  read-only snapshot; auto-association refused unless 32-byte program ID occurs
  in binary; multiple matching IDLs fail closed; dispatcher vs handler
  evidence/confidence/truncation/shared helpers; markdown fences IDL names as
  untrusted; orchestrator caveat "dispatcher evidence is not handler proof".
- **Solana-aware touches**: IDA extern-segment syscall names as imports;
  bequiv/bindiff tolerate undefined sol_log_/rust_panic; compiler personality
  solana_rust_c; indirect_flow 8-byte BPF entries; similarity_corpus bpf/sbf;
  sink_hunter Solana CPI/PDA/memory/abort categories activated from graph
  metadata; utilities optional evidence, stdout files, timeouts, no implicit
  network.
- **Evidence honesty**: export ok/partial/empty + Anchor counts; audit_readiness
  partial decompilation limitations; processor maturity/coverage_notes;
  `function_model: synthetic_single_function`; docs say unqualified.

## Findings

### High: IDA Solana route unusable out of the box
Repo does not ship `loaders/solana_sbf.py`; `IdaEngine._run_idat_dump()` raises
if missing (`src/engines/ida.py:371-373`). On this host IDA Professional 9.1
has no `loaders/solana_sbf.py`; engine-hardening receipt records path with
bytes 0/sha256 "". Preferred route fails; fallback is generic eBPF Ghidra; no
docs on obtaining/installing the loader.

### High: no deterministic account/CPI/PDA security analysis
IDL parser stores only account_count/arg_count (`anchor_idl.py:177-199`);
Solana sink catalog is syscall names + advice (`sink_hunter.py:93-134`); no
code checks signer/owner/writable/PDA seeds. Repo-wide grep for
is_signer|is_writable|has_one|pda|invoke_signed finds no Solana account logic.
Core audit surface left to ad-hoc AI/manual review.

### High: cross-engine address normalization inconsistent
`fusion._address_key` handles `ram:` (`fusion.py:402-420`), but
`AnalysisGraph._norm_addr` does not (`analysis_graph.py:100-116`). Local probe:
fused IDA+Ghidra analysis -> 0 call edges, sol_invoke_signed_c unreachable, 0
high-risk sinks. Default IDA-primary route silently guts reachability/security
slices whenever a call edge exists only in Ghidra output. `XrefGraph.
_normalize_address` has the same mismatch (`ram:00000100` -> `00000100`,
`0x100` -> `100`), so entry lookup degrades to fallback_call_root.

### Medium: Anchor auto-discovery misses target/idl, sota-batch lacks --anchor-idl
`anchor_idl.py:216-230`; `cli.py:2525-2538` (sota-batch) vs `:2566` (full-re).
Normal Anchor projects need manual path plumbing; deterministic pipeline cannot
use an IDL.

### Medium: discriminator fallback uses IDL name verbatim; legacy camelCase wrong
`anchor_idl.py:111-118,458-481`; `depositTokens` -> c511... vs
`deposit_tokens` -> b053...; hex constants with LL/UL/u suffixes not matched.

### Medium: Anchor mapper scales poorly
O(instructions × functions) regex, MAX_PATTERN_SEARCHES=100_000,
MAX_PATTERN_SEARCH_CHARS=256 MB (`anchor_idl.py:21-37,662-692`); 100k/5k
functions = 20 IDL instructions before truncation. Large programs get partial
maps with most instructions unresolved.

### Medium: pure-Python SBF decoder/CFG correctness bugs
`solana_bpf.py:174-181,256-267,286-304,324-334`; `loader.py:200-208`;
`cfg_spine.py:165-190`: le16 -> be16; JMP32 ja target wrong; callx -> call
0x0; negative-offset rendering `[r100x8]`; internal calls become helper
imports; exit not CFG terminal. Local probes confirmed all five.

### Medium: no Solana runtime qualification
No real .so fixture; three real-probe tests skipped; probe not wired to CLI/
pipeline; docs say deployed Solana unqualified. No evidence path works on real
program; no CI gate.

### Medium: generic eBPF presented as Solana adapter; no SBF version detection
On this host `ghidra-solana-ebpf` available=True with generic
`eBPF:LE:64:default`; no e_flags/.sbpf_version handling. Users may overtrust
generic eBPF decompilation; SBFv2 ISA differences invisible.

### Medium: SBF gets Linux ELF mitigation semantics
`binprops.py:46-59`; `orchestrator.py:223-227,273`; local SBF fixture returned
"Weak mitigations: no stack canary, none RELRO". Misleading AI context.

### Medium: no Solana security rubric in AI prompts
`prompts.py:86-88`; analyst_system_prompt (180-226) has no account/CPI/PDA
checklist. AI findings depend on model prior; coverage inconsistent.

### Medium: no dynamic/symbolic Solana validation
Execution ELF map lacks 0x0107 (`execution/loaders.py:168-177`); fuzzing is
AFL++ native only; no solana-program-test/Trident/SBF emulator. Findings cannot
be confirmed; no PoV/runtime differential.

### Low-Medium: Binary Ninja detected but never used; utility evidence not parsed
`ENGINE_ORDER=("ida","ghidra")` (`fusion.py:16`); adapters 434-467; utilities
36-114; batch_spine 652-663. Third engine and r2/objdump cross-checks are
decorative.

### Low-Medium: IDA processor detection false-positive; triage arch unknown
`adapters.py:375-380,524-528`; `triage_profile.py:40-62`; SBF fixture
arch=unknown.

### Low: fused metadata inconsistent; EVM/custom ISA toy
processor=EBPF, language_id=EBPF:LE:32, bits=64, pointer_size=8; merge prefers
primary decompilation contradicting "Ghidra is SBF decompiler"; decompiler_kind
conflates Hex-Rays with loader disassembly; EVM sparse opcode table, no
JUMPDEST/PUSH0/DELEGATECALL, no ELF/hex loader, generic passes assume x64;
Windows utility timeouts use POSIX os.killpg.

## Daily/big-project verdict

Daily: no. Setup brittle (proprietary IDA + third-party loader + Ghidra
extension); out-of-box generic eBPF; Anchor map heuristic; account/CPI/PDA
absent.

Big project: only as secondary evidence/reporting layer if team already runs
Decurity IDA plugin + Ghidra eBPF. Adds deterministic workspace, evidence
ledger, fused IDA/Ghidra export, Anchor instruction index, AI report drafting.
Not a substitute for Anchor IDL/build/test, Trident/solana-program-test, manual
account/CPI/PDA review, real SBF decompiler with Solana types/syscalls. For a
50-instruction lending protocol with thousands of functions, Anchor mapper
truncates, account model missing, AI reads generic eBPF pseudocode.

## Teammate recommendation

Not to Solana-only teammates today. To mixed RE team already using Angerona for
native/Android: yes with caveats — Solana path experimental; don't trust
ghidra-solana-ebpf available=True unless reason says Solana-specific extension;
pass IDL explicitly; Anchor map is a hint not handler proof; ignore Linux
mitigation summary for SBF; verify every finding manually; no runtime
confirmation. After P0 fixes, recommend as reporting/evidence layer, not
primary engine.

## Top 10 fixes

1. Normalize addresses end-to-end (`ram:`/`addr(...)`/zero-padded), one shared
   normalizer in fusion/AnalysisGraph/XrefGraph, fusion->graph regression test.
   High, low (1-2 days).
2. Ship/document IDA loader + Ghidra extension; `doctor`/`solana-status` runs
   probe and prints install steps; exact plugin/version. High, medium (2-5
   days + docs).
3. Implement Anchor account model: accounts[].name/isMut/isSigner/pda/
   relations, args[].type, types, events, errors; account/event discriminators;
   map to deserialization sites/handlers. High, high (1-2 weeks).
4. Fix Anchor discovery/batch plumbing: target/idl/*.json, target/deploy/*.so,
   Anchor.toml; sota-batch --anchor-idl. High, low (1-2 days).
5. Fix SBF decoder/CFG: le/be, JMP32 ja, callx, internal vs syscall calls,
   negative-offset rendering, exit terminal; regression tests. Medium-high,
   medium (3-5 days).
6. Solana security rule pack + AI rubric: signer/owner/writable,
   invoke_signed seeds, PDA bump/canonicalization, discriminator checks,
   realloc/close, token-program CPI; adjudication categories/prompt checklists.
   High, high (2-3 weeks).
7. SBF version detection + type/syscall enrichment: e_flags/.sbpf_version; gate
   Ghidra language; Solana types/syscall prototypes. Medium, medium (3-5 days).
8. Runtime qualification: real .so fixture/fetch script, unskip adapter tests,
   probe in CI, persist result. High, medium (3-5 days).
9. Scale Anchor mapper: single pass/constant index, adaptive budgets, precise
   per-instruction coverage. Medium, medium (3-5 days).
10. EVM/custom-ISA honesty and basics: JUMPDEST validation, PUSH0, full opcode
    table, ELF/hex loader, SBF/EVM terminal semantics; or label experimental and
    remove "runs unchanged on any VM". Medium, medium/low.

Honorable mentions: stop Linux mitigation summaries for SBF; per-engine
agreement metrics (IDA-only/Ghidra-only/both); `--solana` setup guide; Windows
os.killpg timeout.

## Competitive gap

- Decurity solana-ida: de facto SBF RE standard, account/syscall-aware
  disassembly/decompilation. Angerona orchestrates but does not ship/document/
  enrich.
- OtterSec Binary Ninja plugin: LLIL, Solana memory map, SDK types, Anchor
  helpers. Detected but excluded from ENGINE_ORDER.
- Ghidra eBPF/Solana extensions: Angerona pins language, no Solana semantics,
  generic eBPF, no SBF version.
- Anchor workflow: target/idl, build/test. Angerona no auto target/idl,
  sota-batch no IDL, no build/test.
- Sec3/Soteria/Certora/Kani/Semgrep: Solana-aware account/CPI/arithmetic/
  access-control rules, formal properties. Angerona generic sinks, no account
  model.
- Trident/solana-program-test/honggfuzz/solana_rbpf: instruction/account
  fuzzing, runtime assertions, PoV. Angerona none.
- solana-ledger-tool/program dump/rbpf trace: Angerona no SBF emulation.
- AIxCC agents: general RE; Angerona Solana rubric one decompiler note.

Differentiation is horizontal: evidence ledger, transactional export/readiness,
IDA+Ghidra fusion with provenance, hostile-input-safe Anchor IDL, LLM
untrusted-data fencing. Vertical Solana semantics are the gap.

## Score: 4/10

| Dimension | Score |
|---|---:|
| SBF/ELF detection & routing | 7/10 |
| Adapter integration | 6/10 |
| Multi-engine fusion | 6/10 |
| Anchor IDL | 5/10 |
| Account/CPI/PDA security | 2/10 |
| Custom ISA / EVM | 3/10 |
| Runtime qualification | 2/10 |
| Usability & docs | 3/10 |
| **Overall** | **4/10** |

Verdict: hold/conditional pilot; not a primary Solana audit tool. Use as
secondary evidence/reporting layer for teams with IDA Pro + working SBF loader,
Ghidra Solana extension, Anchor IDL, manual/dynamic verification. P0s before
calling it a Solana audit tool: ship/document loader, normalize addresses,
implement Anchor account model + rule pack.
