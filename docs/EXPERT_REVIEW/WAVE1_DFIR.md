# DFIR / Malware Analysis Review — Wave 1

Reviewer: DFIR/malware analysis (triage, unpacking, anti-analysis, evidence
handling). Read-only review, 2026-12-13. [V] verified; [I] inference.

Target evidence: IDM installer export (SHA-256 7ae9a65a..., 12,334,264 bytes,
12,239,032-byte overlay, 188 extracted files, 45 PEs).

## Executive summary

Static export and evidence plumbing are genuinely strong: 21,828 decompiled
functions, 20.2 MB combined C, 54.6 MB analysis.json, 19.6 MB content-addressed
ledger; analyst can find the overlay unpacker, driver paths (idmtdi.sys,
idmwfp.sys), and OpenSCManagerA. As a malware triage/detonation platform it is
not ready: the legitimate IDM installer is labeled VMProtect because
`IDMVMPrs.dll` contains `vmp`; packing scores 1.0 from one overlay signal;
28/45 extracted PEs >=0.5, 7 >=0.8, none named; analyze-any sees no children;
the 12.2 MB overlay/188 files are not extracted by the product (harness only);
PE32 dynamic/unpacking unsupported; detonate runs Ubuntu Docker + strace and
can report ok=True on ENOEXEC; core deterministic workflow needs Windows shims.

**Score: 5/10. Conditional Linux/WSL static deep-dive pilot; not a primary
DFIR triage/system-of-record platform.**

## What is done well

- **Deterministic large-scale decompiler export**: complete evidence tree,
  atomic staging, directory/file fsync, symlink rejection, content-addressed
  ledger. Real: stub 272/271; installer 21,982/21,828; 21,828 .c files; 20.2 MB
  combined C; 54.6 MB analysis JSON; 19.6 MB ledger.
- **Navigation/call-graph context**: per-function callers/callees headers,
  CALL_SUMMARY.json/functions.csv; real FUN_0041c7d0 shows idmtdi.sys/
  idmwfp.sys, FUN_0051aa10 shows OpenSCManagerA/OpenServiceA/
  QueryServiceStatusEx, FUN_00402000 shows overlay unpacker.
- **Evidence/observability**: content-addressed manifest bound to target
  SHA-256; SQLite ledger with sequence/trace/span IDs, predecessor SHA-256,
  synchronous=FULL, WAL, mirror; authoritative ledger outside model workspace;
  fsync logs; target snapshot single fd, size/inode/mtime/ctime stability,
  atomic, 0444/0555.
- **Android runtime containment**: root-owned hash-pinned receipt, systemd
  scope IPAddressDeny=any/IPAddressAllow=localhost/MemoryMax/TasksMax, verified
  cgroup membership; guest iptables deny + verification; cold boot -wipe-data;
  private ADB; random Frida port/token/loopback; version/handshake smoke;
  APK pull-back SHA-256.
- **Android DEX extraction/coverage gates**: hooks DexFile/BaseDexClassLoader/
  InMemoryDexClassLoader; validates magic/version/checksum/size; hook plan
  categories; explicit transport/semantic coverage; downgrades static findings.
- **Honest verdict semantics**: completed/partial/refusal/error; CONFIRMED/
  LIKELY/INCONCLUSIVE/NOT_APPLICABLE/REFUSAL; packed/runtime-incomplete
  downgrades; reconstruction 0 compiled/DRAFT/strict_link_failed/not_run.
- **Safety guards**: archive depth/byte/cycle/fan-out caps; CapeReportAdapter
  traversal/hash checks; cycle-safe recursive analyzer; Docker network none/
  cap-drop/read-only/pids; injection scan; MCP UNTRUSTED_DATA.
- **Documentation honesty**: Linux-first, unqualified Android execution,
  partial APK coverage, known Windows P0s.

## Findings

### High: legitimate installer labeled VMProtect/evasion resistant
`malware_triage.py:45-52` defines vmprotect with `b"vmp"`; `:122-125` searches
arbitrary strings. `strings.txt:433` has `IDMVMPrs.dll`; triage returned
packer_detected=vmprotect, evasion_resistant=True, confidence=medium. [V]

### High: packing score mathematically wrong, saturates on benign overlay
`packing_detect.py:216-218` weighted average of signal values; one signal at
1.0 -> strength 1.0. Real analyze-any: strength 1.0, family "", only
overlay-anomaly (12,239,032 bytes). 28/45 PEs >=0.5; 7 >=0.8; 0 named. A
synthetic benign PE with 19 KB overlay also scored 1.0. [V]

### High: whole-file entropy misclassifies overlay as packed code
`triage_profile.py:502-540` whole-file entropy; real packed_entropy=7.997,
"high file entropy". PE sections: .text 6.62, .rdata 5.28, .data 2.65, .rsrc
4.50, .reloc 4.04; overlay ~8.0. Per-section entropy + overlay ratio is the
right signal; tool computes per-section internally but does not expose table.
[V]

### High: product does not extract PE overlay; analyze-any sees no children
`format_detector.py:171` container false for PE; `cli.py:1084-1106` routes only
when container and --recursive; `archive_router.py:144-152` only ZIP. Real
analyze-any: container false, children 0, l2_lift null. 188-file extraction is
`scripts/angerona_autore.py:189-258`, not product. [V]

### High: PE32 dynamic/unpacking unsupported
`packed_crypto_analyzer.py:111-121` x86-64/ARM64 only; `:252-253` API-Xray
x86-64 only; `:416-428` string emulation x86-64/ARM64 only. Target
x86:LE:32:default, pointer 4, image base 0x400000. HARNESS.md confirms
x86-64/ARM64 Unicorn. [V]

### High: detonate cannot execute PE, can report success, captures little
`detonate.py:100-108` runs /work/s in Ubuntu under strace; no Windows/Wine/QEMU
path; `:128-138` ok=True if EXIT= and === STRACE === appear; `:107` strace cap
12,000 bytes; `:143-156` removes container without exporting dropped files. PE
returns ENOEXEC/126. [V/I]

### High: core deterministic workflow unusable on Windows without shims
`export.py:29 import fcntl` -> ModuleNotFoundError; `workspace.py:401-402`
O_DIRECTORY; `observability.py:445` fcntl; `target_snapshot.py:17-25`
directory fsync -> PermissionError; `config.py:456-459` Unix analyzeHeadless;
ghidra_ready() returned (True,'ok') while file is bash; subprocess WinError
193; `cli.py:1293-1299` refuses full-re on nt. [V]

### High: rebuild_pe drops unpacked bytes in virtual-only sections
`unpacking.py:289-299` skips segment.file_size == 0 and clamps writes to
file_size; `:306-313` only patches OEP/imports. UPX0/VMProtect-style
raw_size=0 or vsize>raw_size not written back. Test only covers normal .text.
[V]

### High: PE security properties/Authenticode/build profile missing or wrong
`export.py:152-154` calls elf_security_properties; `binprops.py:50-55`
supported false for PE; real security_properties says ELF only.
`compiler_matcher.py:220-231` only machine/MSVC markers; real is_pie=True,
has_stack_protector=False despite __security_check_cookie; DllCharacteristics
0x8140 (ASLR+DEP) not reported. [V]

### High: malware triage not in deterministic pipeline; no family DB/YARA/capa/
### IOC/ATT&CK
`orchestrator.py:1589` calls malware_triage only in AI run;
`batch_spine.py:545` uses MultiSourceTriager; full-re --no-ai never runs
malware_triage. `rule_scanners.py:69-94` YaraAdapter/CapaAdapter no production
callers. `sink_hunter.py:29-91` lacks OpenSCManagerA/CreateService/
RegSetValueEx/NtLoadDriver/C2/credential APIs. Real sink_report 8/0;
OpenSCManagerA not flagged. [V]

### Medium/High: Android replay bundles unsigned; APK snapshot ephemeral
`android_audit.py:1588-1598` build_replay_bundle without emitted_at_utc;
`finding_evidence.py:149-154` unsigned when timestamp empty;
`android_audit.py:348-356` TemporaryDirectory unless audit_input_snapshot_dir;
`cli.py:284-288` only with --ai-review; report mode ephemeral. [V]

### Medium: workspace/evidence tamper-evident not tamper-proof; loose perms
`workspace.py:83-87` code/docs/raw default 0755, run.json 0644; save_raw/
update_findings non-atomic; observability hash chain no signature/MAC;
evidence ledger no timestamp/tool version/signature; target_snapshot 0444/0555
but owner can chmod. [V/I]

### Medium: injection scanning URL noise; provenance shallow
`scan_injection.py:38-45` any https?:// -> medium; full installer 7,009
strings, 0 high, 56 medium all URLs; stub 1 medium URL.
`provenance.py:91-123` verified=True for zero/one claim; `loop.py:997-1025`
generic {tool,function:"report"} provenance instead of byte ranges. [V]

### Medium: headline packed/obfuscated and firmware capabilities shelfware
`unicorn_wx_oep_hunt`, `api_micro_execute_trampoline`,
`emulate_decrypt_strings_unicorn`, `packhero_entry_graph_signature`,
`packgenome_synthesize_yara` no production call sites; README advertises them.
`firmware_extract.run_binwalk` no production caller; archive_router only ZIP;
orchestrator firmware block searches adjacent *.bin/img/elf/exe and usually
finds nothing. [V]

### Medium: Android runtime Linux/root-controller-only; physical path less
### contained; authorization honor-system
`android_runtime_manager.py:161-162` root-owned receipt; `:794-797`
systemd-run; managed path Linux-only. `runtime_dex_extractor.py:1058-1080`
accepts explicit physical serial without containment receipt.
`android_audit.py:340-342` runtime_authorized=bool(authorization_ref), any
non-empty string. [V]

### Medium: JSON-first reporting; no deterministic DFIR report/IOC/ATT&CK
`cli.py:293-300` raw JSON; AuditReport.as_dict large nested; docs/findings.md
agent-written (real 71 bytes); reconstruction honest but 5 CRT/thunk
functions, 0 compiled, 5,403 s, $0.257. [V]

## What a DFIR analyst actually gets on IDM

Works: static export excellent; FUN_0041c7d0 driver strings; FUN_0051aa10
service APIs; FUN_00402000 overlay unpacker; ledger binds tree to SHA-256;
manifest partial honest.

Does not: analyze-any container false/children 0; 188-file extraction not
product; malware_triage VMProtect false positive; packing strength 1.0 false
positive; PE security_properties unsupported; no Authenticode/ASLR/DEP/CFG/
rich header/PDB/resources/driver signature; sink_report 8/0 and misses
OpenSCManagerA/RegSetValueExA/driver install; detonate cannot run PE; reconstruct
spent 90 min/$0.257 on CRT/thunks not WinMain/unpacker/launcher.

Section entropy table: .text 6.62 (47,104), .rdata 5.28 (14,336), .data 2.65
(8,192), .rsrc 4.50 (18,432), .reloc 4.04 (6,144), overlay ~8.0 (12,239,032).
Code is not packed; whole-file entropy is the wrong signal.

## Safety note

No host-escape/RCE primitive found in reviewed paths. Archive zip-bomb/depth/
cycle guards, unpacking size caps, CapeReportAdapter traversal check, recursive
analyzer cycle guard, detonate Docker isolation, target_snapshot no-follow are
reasonable. Risks are analytical correctness, evidence integrity, platform
availability.

## Daily/big-project verdict

Daily: no. Windows blocked by fcntl/O_DIRECTORY/dir fsync/Unix launcher/
full-re refusal; real output needed harness shims. Linux/WSL weekly for static
deep-dive/export, not daily triage. False VMProtect/packing flags erode trust.

Big project: yes as a secondary static evidence workspace (complete Ghidra
export, per-function files, call graph, hash-addressed ledger, reproducible
record), not primary platform/system of record until overlay children are in
the ledger, bundles signed/durable, PE security/signature facts present,
triage false positives fixed, real PE sandbox.

## Teammate recommendation

- RE/decompiler teammates: yes with caveats — Linux/WSL Ghidra export/
  navigation/evidence workspace; research beta; verify every triage/packing
  claim.
- DFIR/malware triage: no, not yet — will label legitimate installers
  VMProtect, cannot detonate PE, no YARA/capa/IOC/ATT&CK, Windows-blocked. Use
  CAPE/MobSF/Volatility/YARA + Ghidra/IDA.
- Android malware: maybe as deep-dive supplement; managed runtime Linux/root-
  only and unqualified; use MobSF/frida-dexdump/BlackDex for turnkey triage.
- Leadership: pilot only as R&D static RE/evidence workspace, not production
  DFIR.

## Top 10 fixes

1. Kill triage false positives: remove short substring packer markers (vmp,
   petite, aspack), detect from PE section names/magic, require exact markers,
   add IDM installer regression. High, small.
2. Rebuild packing scoring: evidence accumulation/noisy-OR, cap overlay signal,
   overlay ratio + per-section entropy, negative weights actually negative,
   section table, ELF support. High, small/medium.
3. Add generic PE overlay/record carver to archive_router/analyze-any; footer
   markers, record headers, zlib streams; cumulative output budgets; hash
   manifest; recurse into extracted PEs. High, medium.
4. Fix Windows P0s: analyzeHeadless.bat, skip directory fsync, cross-platform
   ledger lock, remove top-level fcntl in export.py, Windows-safe
   target_snapshot, UTF-8, Windows CI. High, medium.
5. Implement PE security properties + Authenticode: DllCharacteristics
   (ASLR/DEP/CFG), load config, resources, debug/PDB, rich header, signature
   table; fix compiler_matcher PE profile. High, small/medium.
6. Make detonation honest or real: refuse non-ELF with ok=False and reason, or
   add Windows-capable path (CAPE API, QEMU+Wine, Windows VM); capture dropped
   files/PCAP/memory/sample hash/image digest; pin image; non-root. High,
   medium/high.
7. Fix unpacking for virtual-only sections and PE32: expand raw size/add
   section for vsize>raw_size and raw_size=0; update headers; x86-32 Unicorn or
   Unipacker/Qiling. High, medium/high.
8. Wire YARA/capa/IOC/ATT&CK/behavior sinks into deterministic pipeline; family
   DB; extract URLs/IPs/domains/hashes/mutexes/registry/services; add service/
   driver/persistence/C2/credential APIs to sink_hunter. High, medium.
9. Make Android evidence durable/signed: always snapshot APK into durable
   workspace; pass emitted_at_utc; require signing key or mark unsigned;
   validate authorization_ref; default managed AVD. High, small/medium.
10. Add deterministic DFIR report (Markdown/HTML: executive summary, IOCs,
    evidence table, verdicts, limitations, child hashes); label OEP/API-Xray/
    PackHero/PackGenome/firmware experimental until wired. Medium/high, medium.

Quick win: stop calling injection scanner on every URL; split IOC extraction
from prompt-injection detection.

## Competitive gap

- FLOSS: mature string decryption, more architectures; Angerona's module is a
  heuristic hint, unwired, x86-64/ARM64 only.
- CAPE/Cuckoo/commercial: real VM/API-hook sandboxes, dropped files/PCAP/
  memory; Angerona detonate is Ubuntu Docker + strace, different class.
- Volatility: memory acquisition/plugins; Angerona is a reconstruction library.
- MobSF/frida-dexdump/BlackDex: turnkey mobile triage; Angerona deeper DEX/
  native audit but Linux/root-only and unqualified.
- pefile/LIEF/pe-sieve/hollows_hunter: PE parsing/security/injection scan;
  Angerona minimal PE structs, ELF-only security, no Authenticode/rich header/
  PDB/resources/live process scan.
- YARA/capa: Angerona adapters unused, optional extra, no built-in rules.
- Ghidra/IDA: Angerona orchestrates and adds navigation/evidence; engines still
  decompile.
- Evidence/custody: Angerona better than typical FLOSS, short of court-grade
  (no signature/WORM, overlay children not in ledger, unsigned Android).
- Reporting: JSON dumps, no deterministic DFIR report/IOC/ATT&CK.

## Score: 5/10

| Dimension | Score |
|---|---:|
| Static decompiler export/navigation | 8/10 |
| Evidence integrity/observability | 6/10 |
| Malware triage | 3/10 |
| Packed/obfuscated handling | 3/10 |
| Anti-analysis detection | 3/10 |
| Safe detonation | 2/10 PE, 5/10 ELF |
| Android workflow | 5/10 |
| Reporting | 3/10 |
| Reproducibility/platform | 4/10 |
| **Overall** | **5/10** |

Verdict: conditional pilot. Adopt now for Linux/WSL static deep-dive/evidence
export on a bounded target with human reviewer and separate sandbox. Do not
adopt on Windows, as a PE detonation sandbox, or as sole evidence system until
top five fixes. Post-fix realistic 7/10 for static RE/evidence; still not a
CAPE replacement.
