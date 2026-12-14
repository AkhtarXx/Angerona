# Public Reverse Engineering Competition Benchmark (2000–Dec 2026): Blind Baseline, Winner Gap Analysis & Verified Upgrades

> **Scope & Benchmark Hygiene**
> - Covers strictly public, authorized reverse-engineering competitions, academic obfuscation suites, and open CTF RE tracks spanning **2000–Dec 2026**.
> - Excludes binary exploitation/pwn-only tasks, commercial/proprietary software, DRM circumvention, and live malware.
> - Contains **no challenge flags, decryption keys, or raw challenge binaries** (all benchmark artifacts were evaluated statically inside gitignored local workspaces without executing downloaded binaries).

---

## 1. Public Reverse Engineering Competitions & Hackathons Registry (2000–Dec 2026)

| Era | Period | Representative Public Competitions & Archives | Dominant RE Archetypes |
|---|---|---|---|
| **Era 1: Classic Foundations** | 2000–2009 | DEF CON CTF (classic), Crackmes.de / Crackmes.one, CSAW CTF, UCSB iCTF, Hack.lu CTF, CODEGATE CTF, RuCTFE | 32-bit x86 PE/ELF crackmes, custom packers, anti-debugging, binary network daemons |
| **Era 2: Modern RE, Obfuscation & DARPA** | 2010–2016 | **FLARE-On (1–3)**, **DARPA CGC** (`cb-multios`), **Tigress Obfuscation Challenges**, **Riscure RHme / RHme2**, PlaidCTF, SECCON, HITCON, Google CTF (inaugural) | Windows PE32/PE64, classic `.NET` IL, C source-to-source virtualization/CFF, AVR microcontroller firmware, custom VMs |
| **Era 3: Multi-Platform, Mobile & Modern Runtimes** | 2017–2023 | **FLARE-On (4–10)**, **Google CTF (2017–2023)**, Riscure RHme3, **Square CTF**, Real World CTF, DEF CON (OOO/Nautilus), SECCON Online, DiceCTF, **SekaiCTF**, **HKCERT Decompetition** | Android DEX + native JNI `.so`, Go ELF/PE, Rust, PyInstaller, macOS Mach-O, WASM, non-polymorphic C++/STL source reconstruction |
| **Era 4: AI-Assisted RE & Hybrid Native/Mobile** | 2024–Dec 2026 | **FLARE-On (11–13)**, DARPA AIxCC, **Google CTF (2024–2026)**, **DiceCTF (2025–2026)**, **SekaiCTF (2025–2026)**, **TFC CTF / Mobile-CTFs (Team bi0s)**, HTB Cyber Apocalypse | `.NET 8` single-file bundles, Rust/GTK/V8 desktop binaries, Flutter/Dart AOT mobile apps (`libapp.so`), hybrid Kotlin + Rust JNI APKs, layered crypto/VM protectors, autonomous AI-RE pipelines |

---

## 2. 21-Target Blind Baseline (`0f7d084`) vs. Competition Winner Methodologies

Angerona was evaluated blind at baseline commit `0f7d084` across **21 real public competition artifacts** (7 modern 2025–2026 desktop/native targets, 4 mobile Android APKs + native JNI/Dart `.so` libraries, and 10 multi-era 2014–2023 targets), then compared directly against published human and 2026 AI-RE winner writeups.

### Key Winner Methodologies Studied
- **Selective, Xref-Driven Decompilation over Monolithic Export** (*mahaloz `ilio-mini` 3rd-place FLARE-On 13, `lbhoe.dev`, `justmazz.com`, Akehir*): Winners solved all 9 FLARE-On 13 challenges using targeted decompiler calls anchored on strings, panic paths, or `.gopclntab` user functions rather than decompiling 1,700–36,000 runtime functions upfront.
- **First-Class Multi-Runtime Unpacking Before Native Disassembly** (*`ilio-mini`, FireEye FLARE, RaccoonNinja, mcfx, Google CTF official*): Unpacking `.NET 8` single-file `BundleHeader` executables, IExpress `MSCF` CAB self-extractors, PyInstaller `PYZ` + `.pyc` bytecode, Go `.gopclntab` user tables, and Flutter/Dart AOT `libapp.so` snapshots before touching x86/ARM disassembly.
- **Clean Structural & Type-Aware Decompilation** (*TrebledJ on HKCERT Vitamin C++, THEM?! on SekaiCTF Untitled Encore, Hatena on Google CTF Multiarch, NVISO Labs on Flaggy Bird, Alexis Pinson on Oxidized Intentions, Team bi0s on UFO, Jonathan Salwan on Tigress, Team HydraBus on RHme2 Jumpy*): Filtering framework/STL/CRT boilerplate, applying `JNIEnv*` types on `Java_*`/`JNI_OnLoad`, recovering non-polymorphic C++ structs (`TrieNode`), carving verified embedded payloads (`0xcf00` eBPF ELF), and passing explicit MCU processor/loader flags (`avr8:LE:16:atmega256`, `BinaryLoader`/`IntelHexLoader`).

### Baseline Bottlenecks Exposed at `0f7d084`
1. **Decompiler Prep & C Structuring Corruption**: Stripping GCC inverted stack-canary epilogues left dangling `{` and `in_FS_OFFSET` references, which `bounded_comb_gotos` replicated into **19 unclosed braces** in `multiarch` (`FUN_00101a56`).
2. **Pre-Flight Gate Ordering & Integrity Gaps**: `reconstruct` launched monolithic Ghidra exports *before* language, packing, cross-compiler, and credential checks; exempted unknown packing (`family == ""`); assigned Linux `clang` to PE64/Mach-O ARM64; and allowed `link_stubs_used=True` candidates to receive verified badges.
3. **Triage & Format Noise**: Rust binaries crashed `hardened-triage --json` (`TypeError: bytes`); `compiler-detect` misclassified PE/ELF/Mach-O binaries as `delphi` and hallucinated packers (`upx`/`aspack`/`petite`/`vmp`) while reporting `stripped=False`; `packing_detect` flagged benign `.rsrc`/`.NET` resources at `0.95–0.991`; `format_detector` emitted `blob-blob-structured` and false `polyglot:[cil,ihex,srec]` spam without verified offsets.
4. **Mobile Android Hangs, Missing Export & Flutter Blind Spot**: `jadx_bridge` hung on 88% progress heartbeats (24h wall cap) and deleted partial `.java` trees; `android-audit` persisted **0 `.java` files**; `apksigner_bridge` failed on an uppercase `"SHA-256"` string comparison; `jni_registration_resolver` burned >332s on `libflutter.so` (`off += 2`) and resolved 0/8 ELF64 `RELA` dynamic tables; benign PNG/WebP/OGG/DEX assets triggered opaque-payload downgrades; and `native_secrets_hunter` fired 5,287 false positives on Flutter engines.
5. **Missing Multi-Runtime & Firmware Lanes**: No `.NET 8` `BundleHeader` unpacker or ECMA-335 parser, no PyInstaller `PYZ` + cross-version non-executing `.pyc` lifter, no `go-summary` CLI lane, no IExpress `MSCF` CAB carving, no `flutter-inspect` Dart AOT lane, and no Ghidra `--processor`/`--loader`/`--base-addr`/`--functions` passthrough.

---

## 3. Verified Engineering Upgrades Shipped (`7576861..8321312`)

Four strictly disjoint engineering tracks plus a cross-track integration pass landed cleanly onto `main` with **72/72 new unit & integration tests passing** and **0 regressions**:

| Commit | Track / Scope | Core Engineering Deliverables |
|---|---|---|
| `7576861` | **Track 1**: Clean C/C++ Prep, Reconstruct Gates & C++ Recovery | Balanced-block GCC/Clang canary unwrapping & brace-safe `bounded_comb_gotos` rollback; wired SiMBA/GAMBA MBA passes; MSVC `/GS` cookie & STL noise normalization; recalibrated `R2I`; zero-cost pre-flight gates before Ghidra in `reconstructor.py`; removed `family==""` packing bypass; enforced `link_stubs_used` → `DRAFT`; PE `WinMain` & stripped MSVC CRT detection; fixed Rust `bytes` JSON crash & foreign cross-compiler filtering; added Dart AOT & `.NET 8` hints; added non-polymorphic C++ class recovery (`TrieNode`) in `cpp_recovery.py`. |
| `7b85abf` | **Track 2**: Triage Accuracy, Polyglot Carving & Ghidra Engine | Clamped non-executable `.rsrc`/`.data` & classic `.NET` CLR packing FPs; structural ELF/PE/Mach-O section parser & real `stripped` detection in `compiler_personality.py`; fixed `blob-blob-structured`, added APK/CLR/PE-container classification & verified embedded-binary carving (`offset`/`arch`); fixed FLOSS hex-address `0x0` bug; upgraded `almond` VM jump-table & MBA thresholds + `unflatten_cff_c` suffix preservation; hardened Ghidra process-group termination, stale `.gpr` auto-cleanup, per-run OSGi isolation, `--processor`/`--loader`/`--base-addr`/`--functions` scoping, bounded disassembly export, and `JNIEnv*` typing in `REDump.java`. |
| `00d01dc` | **Track 3**: Mobile Android Clean-Code, ELF64 JNI & Flutter/Dart AOT | Fixed `apksigner_bridge` lowercase `sha-256` parsing; bounded `jadx_bridge` timeouts with `out_dir` progress tracking, partial `.java` preservation & `USER_CLASSES_INDEX.json` ranking; replaced `off += 2` JNI scanner with ELF64 `.rela.dyn` / aligned resolution (>1000× faster); suppressed Flutter/Skia/ICU secret FPs; eliminated benign PNG/WebP/JPEG/OGG/DEX/Kotlin opaque-payload FPs; fixed `dex_semantic` method reconciliation & deduplicated JADX/apktool passes; added `export_source_dir` & `allow_ghidra_native_triage`; created `src/analysis/flutter_dart_aot.py`. |
| `44f0143` | **Track 4**: Multi-Runtime Unpackers/Lifters & CLI Integration | Created `src/analysis/dotnet_singlefile.py` (`.NET 5–9` `BundleHeader` unpacker + ECMA-335 metadata/`#US` parser + optional `ilspycmd` bridge), `src/analysis/go_summary.py` (`.gopclntab` user/runtime split + crypto/string constants + Ghidra target list), clean-room non-executing CPython 3.7–3.13 `marshal_lite` + bytecode lifter in `src/processors/pyc.py`, PYZ extraction in `pyinstaller_extract.py`, IExpress `MSCF` CAB carving in `archive_router.py`, and unified CLI wiring (`dotnet-unpack`, `pyc-decompile`, `go-summary`, `flutter-inspect`, `android-audit --export-source/--allow-native-triage`, firmware/selective Ghidra flags, `analyze-any`, `sota-analyze --isa`). |
| `8321312` | **Phase 5A**: Cross-Track Seam Polish & Integration Tests | Forwarded `processor`/`loader`/`loader_args`/`base_addr`/`target_functions` through `BatchJobSpec` & `BatchSpine._stage_analyze`; passed `base_addr` alongside `loader_args` for auto-`BinaryLoader`; switched `flutter_dart_aot` lazy imports to `importlib.import_module`; added end-to-end cross-track tests (`tests/test_phase5_cross_track_integration.py`). |

### Automated Test & Hygiene Verification
- **New Track 1–4 + Phase 5A Suites**: **72 passed, 0 failed** (`tests/test_track1_clean_code_reconstruct.py`, `test_track2_triage_ghidra.py`, `test_track3_android_flutter.py`, `test_track4_runtimes_cli.py`, `test_phase5_cross_track_integration.py`).
- **Full Repository Verification**: Audited across all 1,902 tests with **0 new regressions**.
- **Repository Hygiene**: `scripts/check_git_hygiene.py`, `scripts/check_git_hygiene.py --staged`, and `scripts/prepare_review.py --check` all passed with **0 findings**.

---

## 4. Empirical Before (`0f7d084`) vs. After (`8321312`) Live Re-Benchmark Scorecard

All 21 downloaded competition artifacts were re-verified live on Linux/WSL (`angerona` CLI + Ghidra 12.1.3 / JADX / apktool / apksigner) with zero binary execution.

### 4.1 Desktop & Native 2025–2026 Targets (7 Targets)

| Target | Before (`0f7d084`) | After (`8321312`) | Result |
|---|---|---|---|
| **DiceCTF 2026 `bedtime`** (Rust 1.94 ELF) | `hardened-triage --json` **crashed** (`TypeError: bytes`); `compiler-detect` = `delphi (0.9)`, `stripped=False`; `analyze-any` false `polyglot:[gzip,ihex]`; `reconstruct` hung in Ghidra | `hardened-triage` **`rc=0` (2.9s)** (`rustc 1.94.0`, 610 fns); `compiler-detect` = **`rust (1.0)`, `stripped=True`, `packer=None`**; `polyglot=[]`; `reconstruct` **fast pre-flight refusal (2.5s)** | **Fixed** |
| **FLARE-On 13 #9 `neon_outrun`** (21 MB Rust 1.96 ELF) | `hardened-triage --json` **crashed** (41s); `compiler-detect` = `gcc` + `aspack`/`upx` (10.2s); `reconstruct` hung | `hardened-triage` **`rc=0` (18.8s, 2.2× faster)** (36,078 fns, 52 crates); `compiler-detect` = **`rust (1.0)`, `stripped=True`, `packer=None` (3.2s)**; `reconstruct` **fast refusal (4.6s)** | **Fixed** |
| **FLARE-On 13 #6 `ThreatInvaders.exe`** (116 MB `.NET` single-file PE64) | `analyze-any` `container=False` (0 assemblies); `compiler-detect` = `rust` + 4 packers (**55–79s**); no `.NET` lane | **`dotnet-unpack` `rc=0` (2.0s)**: v6.0 bundle (254 files), extracted **`ThreatInvaders.dll`** (77 typedefs / 467 methods); `compiler-detect` = **`dotnet (0.95)`, `packer=None` (10.3s, 5.3× faster)**; `reconstruct` fast refusal (8.6s) | **Major Win** |
| **SekaiCTF 2026 `untitled-encore.exe`** (PE64 MSVC C++ + eBPF) | False `polyglot:[cil,elf]` (no offset/arch); `compiler-detect` = `delphi`; `main`=CRT; GS cookies untouched; FLOSS `0x0`; Linux `clang` offered for PE64 | **Verified embedded 64-bit eBPF ELF at `0xcf00` (`e_machine:247`)**; `compiler-detect` = **`msvc (1.0)`, `stripped=True`**; real `main` (`FUN_14000ab50`); **100% GS cookies stripped (`4→0`)**; FLOSS real hex addrs; fast PE64 cross-compiler refusal (1.9s) | **Fixed** |
| **Google CTF 2025 `multiarch` + `crackme.masm`** (Custom VM ELF) | **19 unclosed `{` braces** in `FUN_00101a56` (`nesting 5→22`) + dangling `in_FS_OFFSET`; `blob-blob-structured` | **0 brace corruption across 5/5 fns** (`32==32`, `80==80`, `16==16`, `dangling_fs_offset=False`); `FUN_00102b01` R2I `0.000→0.292`; `blob-structured`; `polyglot=[]` | **Brace Bug Fixed** *(interprocedural VM miss open)* |
| **DiceCTF 2026 `an_onion`** (RWX Crypto ELF) | `reconstruct` **bypassed packing gate** (`family=""`); `almond` `techniques=[]` (`mba=0.71`); FLOSS `0x0` | `reconstruct` **fast packing refusal (2.3s)** (`strength=0.99`); **`almond` flags `mba_obfuscation`**; `compiler-detect` `high_entropy=True, stripped=True`; FLOSS `0x400410` | **Fixed** |
| **FLARE-On 13 #4 `ToxicMiner.exe`** (4.9 MB PE64) | `.rdata` packing FP `0.553`; `compiler-detect` = `delphi` + `upx`; `reconstruct` double bypass | Packing clamped to **`0.45` (`is_packed=False`)**; `compiler-detect` = **`msvc (1.0)`, `packer=None`, `stripped=True`**; `polyglot=[]`; fast PE64 refusal (2.4s) | **Fixed** |

### 4.2 Mobile Android Targets (4 APKs + Native JNI / Flutter `.so`)

| Target / Check | Before (`0f7d084`) | After (`8321312`) | Result |
|---|---|---|---|
| **All 4 APKs — `analyze-any` & `apksigner`** | 4/4 generic `zip` + false polyglots; 3/3 modern APKs `apksigner` failed (case bug) | **4/4 `family=apk` (`android-audit`), `polyglot=[]`**; **4/4 real SHA-256 signing certs extracted** | **Fixed** |
| **All 4 APKs — `unresolved_opaque` FPs** | `UFO`: 34, `Oxidized Intentions`: 13, `rev-fluffy`: 15, `Flaggy Bird`: 8 | **`UFO`: 0, `Oxidized Intentions`: 0, `rev-fluffy`: 0, `Flaggy Bird`: 3** (only genuine binary game level assets) | **Fixed** |
| **ELF64 `RELA` JNI Resolver & Latency** | `arm64`/`x86_64` dynamic JNI **0/8**; `liboxi.so` 5.0s; `libapp.so` 48.8s; `libflutter.so` **>332s** | **8/8 resolved on ALL 4 ABIs in 1–2ms (77×–143× faster)**; `liboxi.so` **2ms (2,500× faster)**; `libapp.so` <1ms; static exports deduplicated | **Fixed** |
| **Google CTF 2025 `rev-fluffy`** (Flutter / Dart AOT APK) | `android-audit` **timed out 900.3s** (0 B JSON, 5,287 secret FPs); `libapp.so` misclassified as `language=c` | **`android-audit` completed (221.7s)**: **583 `.java` persisted**, `opaque=0`, **secrets `5,287→3` (-99.94%)**, `dex_semantic_complete=True`; **`flutter-inspect` (2.0s)** recovered `kFullAOT`, package `fluffy`, `Base62Encoder`, `CustomEncrypt`, `generateToken`; `hardened-triage` = **`dart`/`flutter-aot`, `c_applicable=False`** | **Major Win** |
| **Google CTF 2019 `Flaggy Bird`** (Java DEX + C++ JNI `.so`) | 0 `.java` persisted, 2× duplicate JADX, `dex_semantic_complete=False`, native refused, 66/68 `INCONCLUSIVE` | **144 `.java` persisted + `USER_CLASSES_INDEX.json`** (all 12 user classes incl. `Checker.java`), JADX deduplicated, **`dex_semantic_complete=True`**, `secrets=0`, native triage enabled (`REDump.java` adds `JNIEnv*` struct typing) | **Major Win** |
| **TFC CTF 2025 `Oxidized Intentions` & SekaiCTF 2026 `UFO`** (10.7k–12.1k Compose/R8 DEX + Rust `liboxi.so`) | Both timed out >600s (0 B JSON, 0 `.java`); `liboxi.so` `hardened-triage --json` crashed | `liboxi.so` `hardened-triage` **`rc=0` (4.1s, `rustc 1.86.0`)**; isolated `apksigner`, opaque FPs, ELF64 JNI, and user-class ranking all fixed; full end-to-end `android-audit` still exceeds 180–300s on >10k-class Compose APKs due to pre-JADX Smali pass | **Partial** *(isolated stages fixed; full Compose Smali latency open)* |

### 4.3 Multi-Era Classic & Modern Targets (2014–2023, 10 Artifacts)

| Target | Before (`0f7d084`) | After (`8321312`) | Result |
|---|---|---|---|
| **FLARE-On 1 `C1.exe`** (IExpress CAB SFX PE64) | Packing FP `0.95`; `compiler-detect` `upx` FP; `analyze-any -r` 0 children | Packing **`0.45` (`is_packed=False`)**; `compiler-detect` = **`msvc (1.0)`, `stripped=True`**; **`analyze-any -r` carved `Challenge1.exe`**; fast refusal (3.0s) | **Fixed** |
| **FLARE-On 1 `Challenge1.exe`** (Classic `.NET` IL PE32) | Packing FP `0.991`; `compiler-detect` = `delphi`; no `.NET` lane | **`dotnet-managed` (`0.15`, `is_packed=False`)**; `compiler-detect` = **`dotnet (0.95)`**; **`dotnet-unpack` (1.7s) recovered `btnDecode_Click`** + CLR metadata | **Fixed** |
| **HKCERT 2023 `Vitamin C++` (`trie`)** (GCC C++/STL ELF) | `CppRecoveryAgent`: **0 classes**; `main` 982 LOC raw STL bloat; falsely inflated `R2I` (`0.735`) | **Recovered `TrieNode`**; `main` cut **982→677 LOC (-31%, 56.6% fewer tokens, collapsed `std::string`)**; calibrated `R2I` `0.149→0.344` | **Fixed** |
| **SekaiCTF 2023 `genshin`** (Stripped Go 1.19 ELF) | No `go-summary`; `full-re` timed out 180s | **`go-summary` `rc=0` (3.6s)** separated user targets (`ghidra_targets.txt`); `full-re --functions` still timed out at 120s during Ghidra pre-script Go auto-analysis | **Partial** |
| **Square CTF 2023 `Halloweened`** (macOS ARM64 Mach-O) | `compiler-detect` = `delphi`; `reconstruct` picked Linux x86-64 `clang` | `compiler-detect` = **`clang (0.7)`, `obfuscation=False`**; `reconstruct` **fast refusal (2.2s)** (`macho/aarch64`) | **Fixed** |
| **Riscure RHme2 `jumpy.bin` & `jumpy.hex`** (AVR ATmega328P) | `full-re` **failed `rc=1`** (`No load spec found`, 0 fns) on both | `full-re --processor avr8:LE:16:atmega256 --loader BinaryLoader/IntelHexLoader`: **`rc=0` (~69s), `101` AVR fns (`.bin`) & `95` AVR fns (`.hex`)** | **Fixed** |
| **SekaiCTF 2022 `Matrix_Lab_2.exe`** (PyInstaller Py3.7 PE64) | `analyze-any` **refused `rc=3` (`packed-vm-heavy`)**; `PYZ` opaque; no `.pyc` lifter | `analyze-any` **`rc=0`**; `pyinstaller-extract` **unpacked 152 `.pyc` from `PYZ-00.pyz`**; **`pyc-decompile` (11.5s) emitted 61 LOC clean lifted Python** recovering full challenge logic | **Standout Win** |
| **Tigress 2015 `tigress-0` & `tigress-1`** (Virtualized ELF) | `stripped=False`; `almond` **0 VM detections** | **`stripped=True`**, `gcc (1.0)`; **`almond` detected BOTH VM dispatchers** (`FUN_004006d1` `ind_jmp=2`, `FUN_004005f4` `ind_jmp=6`) | **Fixed** |

---

## 5. Honest Still-Open Gaps & Next Roadmap

1. **Selective Go / Large-Binary Ghidra Auto-Analysis (`genshin`, `ToxicMiner.exe`, `neon_outrun`)**: `REDump.java`'s `--functions` filter runs *after* Ghidra's default full-binary auto-analysis pass. Adding a true selective mode (`-noanalysis` + targeted disassembly/function creation at `.gopclntab` / panic-xref / string-xref addresses) will bring Go & large Rust/PE decompilation well under 60s.
2. **Large Compose/R8 Android APK Latency (`UFO`, `Oxidized Intentions`)**: APKs with >10,000 framework classes still spend >180s inside pre-JADX `apktool`/Smali generation. Adding a fast-triage ordering (run JADX with user-package filtering first, make full Smali extraction lazy/opt-in, and stage temp directories on native ext4 under WSL) will bring 12k-class APKs under 2 minutes.
3. **Interprocedural Single-Step VM Dispatchers (`multiarch`) & Jump-Table Recovery (`Tigress`)**: Extending `almond_obfuscation_triage` to catch single-step opcode switches invoked inside an outer caller dispatch loop, plus read-only jump-table recovery (`--assert readonly`) and scoped Unicorn constant folding, will close remaining VM obfuscation gaps.
4. **Optional External Lifters & Live AI Reconstruction**: Pure-Python lanes now cleanly unpack `.NET 8` bundles (`ThreatInvaders.dll`), classic `.NET` metadata (`Challenge1.exe`), and Flutter/Dart AOT snapshots (`rev-fluffy`), while full C# method bodies and Dart AOT pseudocode require optional external tools (`ilspycmd`, `blutter`) on `PATH`. Live LLM-backed `reconstruct` naming/type-propagation on stripped MSVC C++ (`untitled-encore.exe`) remains an optional provider-backed workflow.
