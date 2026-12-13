# Competition RE/CTF Research (2020-2026) — Wave 1

Source: expert research agent, 2026-12-13. Evidence labels: Confirmed =
directly stated in a cited public source; Inference = synthesis for Angerona;
Not confirmed = no reliable public source found.

## 0. Executive summary

1. Winning RE practice is orchestration, not a single decompiler. Winners
   combine static analysis, debugger traces, emulation, symbolic execution,
   custom parsers, and small solver scripts.
2. Four problem families dominate: runtime-generated code (JIT, unpacking,
   self-modification), custom VMs/ISAs, unusual containers/architectures, and
   constraint-solving checkers.
3. Tools fail at boundaries: packer->runtime, static->JIT, managed->native,
   binary->HDL, source->firmware, userland->kernel/hypervisor.
4. Scale is a recurring differentiator: DEF CON `nloads` had 13,613 binaries;
   Flare-On 12 `10000` had 10,000 embedded PE-like resources; SECCON `gyokuto`
   produced a 78.4 MB raw signal file.
5. Anti-debug/anti-VM/timing checks are common.
6. Patch diffing and variant analysis bridge CTF reversing to Pwn2Own-class
   work.
7. LLM agents are competitive but expensive and leak-prone.
8. Benchmark leakage is a first-class problem (EnIGMA).
9. Angerona's best differentiator is evidence-gated orchestration plus
   reproducible notebooks, not another decompiler.
10. Highest-leverage first step: a CTF benchmark runner and a challenge
    dossier/toolchain router.

## 1. Competition findings

### Flare-On 2024-2026
- Targets: PE, ELF, PyInstaller, JS, .NET NativeAOT, UEFI, Verilog, YARA, EVM,
  PDF, NTFS/WIM, Mach-O/polyglot, Tauri/V8.
- Confirmed techniques: exception-driven control flow (`serpentine`), custom
  lifting/emulation, NativeAOT metadata/signature recovery (`fullspeed`), UEFI
  QEMU/firmware tooling (`Catbert`), scripted extraction of 10,000 embedded
  resources (`10000`), six-way polyglot (`FlareOn13.doc`), V8/Tauri
  (`NeonOutRun`).
- Failures: standard decompilers cannot follow exception dispatch; .NET
  decompilers miss NativeAOT; OS tools do not apply to UEFI; manual analysis
  does not scale; polyglots need multiple parsers.

### DEF CON CTF 2024-2025
- Targets: ELF/PE, shared objects, custom VMs, Windows API, kernel/A&D,
  anti-debug timing.
- `nloads`: 13,613 folders of `beatme` binaries + shared objects; dynamic
  loading, function pointers, `clock_gettime` anti-debug.
- Failures: no single binary; anti-debug timing; static analysis of one loader
  misses the dynamic call chain.

### Google CTF 2024-2025
- Targets: ELF, custom VM bytecode, Uxn Tal, Game Boy ROM, shellcode.
- `auxin2`: Uxn/Tal VM, shellcode under code-size constraints.
- `multiarch-1`: custom stack/register VM, custom file format.
- `cgb`: Game Boy Color ROM, GhidraBoy/SM83, Feistel-like decryption.
- Failures: unknown VM/format; CPU extensions; code-golf loops.

### PlaidCTF 2024-2025
- Targets: ELF, custom VMs, TLS/PCAP, RSA, heap/pwn.
- `Fool's Gulch`: hundreds of bit-vector constraints solved with Z3.
- `Tales from the Crypt`: TLS renegotiation leaks partial RSA key material;
  Coppersmith recovery.
- Failures: decompilers do not emit SMT constraints; custom VM semantics;
  protocol/crypto combination.

### HITCON CTF 2024-2025
- Targets: Gleam/BEAM/Erlang, Verilog, tar parsers, PHP/Bun, EVM, custom hash.
- `Gleamering Hope`: Gleam/BEAM + Deno + native FFI `.so`.
- `Flag Reader`: Python tarfile vs BusyBox tar parser differential.
- `Verilog OJ`: Verilog judge; `$fdisplay` overwrites Slim template -> Ruby RCE.
- `IMGC0NV`: Pillow format/path confusion -> file write -> pickle RCE.
- Failures: niche runtimes/FFI; HDL is not binary RE; parser differentials.

### SECCON CTF 2024-2025
- Targets: ELF, modified UPX, ARM, JIT code, raw PCM/audio, D language.
- `packed`: `upx -d` decoy always prints "Wrong"; real checker in packed
  runtime; debug and recover XOR key/expected bytes.
- `Jump`: ARM RET-dispatch.
- `Crown Flash`: validator in JIT/RWX region with randomized constants.
- `gyokuto`: 78.4 MB PCM, 8 frequencies, 2 phases, Xorshift128, BPSK, XOR.
- `D-compile`: D language defeats decompiler heuristics.
- Failures: decoy unpack; JIT invisible statically; DSP; niche languages.

### CSAW CTF 2024-2025
- Targets: ELF, Tigress, custom VMs, Swift/iOS, Kotlin/Android, .NET AOT, Java,
  Python.
- `Obfuscation`: Tigress + angr + S-box/srand; manual breakpoints after angr.
- Finals: AOT, App, Compiler, ContentView (Swift/iOS), Executor (Kotlin).
- Failures: angr state explosion; Tigress devirtualization; multi-language.

### Real World CTF 2024/2026
- `Router4`: ASUS RT-AC68U firmware, lighttpd modules, stack overflows, SQLite
  info leak, 32-bit ASLR brute force.
- 2026 Agent Challenge: 25 tasks, 6 domains, 5-hour autonomous runs.
- Failures: firmware module maps/emulation; leak failures; n-day patch diffing.

### Pwn2Own 2024-2025
- CVE-2024-2887: WasmGC type confusion, renderer RCE + V8 sandbox bypass.
- Synacktiv Tesla: integer overflow in VCSEC via TPMS cert response -> arbitrary
  CAN messages.
- 2025 Berlin: 28 zero-days, 7 AI-category bugs.
- Failures: patch diff/variant analysis, cross-boundary exploit chains,
  proprietary binaries.

### DARPA AIxCC 2025
- Team Atlanta 1st, Trail of Bits 2nd, Theori 3rd.
- 63 synthetic vulns; 54 found, 43 patched; 18 real 0-days (6 C, 12 Java),
  11 patches; ~$152/task.
- Failures: PoV/patch validation, false positives, C patching harder than Java.

### 0CTF 2024
- `EzLogic`: Verilog/FPGA; iverilog/gtkwave + brute force.
- `GasSaver`: EVM bytecode.
- `how2link`: custom VM/opcode.
- Failures: HDL; EVM; custom VM.

### hxp CTF 2022/2024
- `hypersecure`: AMD SVM hypervisor; HSAVE_PA MSR overwrite; fake VMCB spray.
- `hack1-3`: AMD SEV memory encryption; ciphertext/register attacks.
- `token`: USB capture -> AVR firmware -> ATtiny85 bootloader; `cpu_rec`
  misidentified arch.
- Failures: hardware-level tracing; firmware arch identification.

### Dragon CTF 2020-2021
- `BadType`: OpenType CharStrings VM; 200 2-bit moves through 43x41 maze.
- `RetroZeit`: AmigaOS 68k.
- `Run of the Mill`: long reversible x86 instruction stream.
- Failures: document-format VM; niche arch; programmatic reversal needed.

### justCTF 2025
- `baby-goes-re`: Go binary, 338,660-byte string, GDB brute force per char.
- `6pack`/`java`: custom VM/Java.
- Failures: Go runtime; slow GDB brute force.

### TyphoonPWN 2024
- CVE-2024-6100: WasmGC variant of CVE-2024-2887, found by patch diff in 3 days.
- Windows kernel: CLFS, ksthunk, cldflt.
- Failures: variant analysis, kernel pool/grooming.

## 2. Recurring techniques

| Technique | Examples | What winners did |
|---|---|---|
| Constraint solving / SMT | Flare-On `aray`, Plaid `Fool's Gulch`, CSAW `Obfuscation` | Extract predicates/bit-vectors, solve with Z3/angr, confirm by emulation |
| Emulation / tracing | `serpentine`, SECCON `packed`, `nloads`, `Crown Flash` | PIN/Unicorn/GDB/Triton traces, memory diff, JIT dump |
| Custom VM/ISA recovery | `multiarch-1`, Tigress, `how2link`, Plaid VM, `BadType` | Reconstruct opcode tables, VM context, handler semantics, bytecode lifters |
| Runtime unpacking | `packed`, Flare-On, DEF CON | Dump memory, rebuild PE/IAT, verify against packed image |
| Script/bytecode extraction | PyInstaller/JS/.NET, Uxn/Game Boy, WASM/TeX | Extractors, deobfuscators, metadata tools, ROM/CPU extensions |
| Firmware/UEFI/embedded | `Catbert`, `Router4`, Pwn2Own automotive | Extract firmware, map partitions/modules, QEMU, RTOS/vendor code |
| Protocol/PCAP/C2 | `fullspeed`, `catthief`, `gyokuto` | Rebuild HTTP/C2 bodies, identify crypto, write decoders |
| Crypto/key recovery | `checksum`, `Catbert`, `Tales from the Crypt`, CSAW S-box | ChaCha/AES/RC4/custom ARX, keys/IVs, S-box reversal |
| Patch diff/variant | CVE-2024-2887, CVE-2024-6100, `Router4` | Diff patched/unpatched, generalize bug class, search variants |
| Fuzzing + LLM + patch validation | AIxCC, CyberGym | Static + fuzzing + LLM reasoning + PoV + patch testing |
| Agentic orchestration | AIxCC, DEF CON 33, Flare-On 13, RWCTF 2026 | Parallel hypotheses, tool use, budgets, human checkpoints |
| Reproducible notebooks/scripts | Flare-On repos, Google `solve.py`, justCTF solvers | Scripts, hashes, commands, replay |

## 3. Recurring pain points

1. Tool assumptions break at boundaries.
2. Runtime-generated code is invisible statically.
3. Scale defeats manual workflows.
4. Niche architectures/languages are underserved.
5. Anti-debug/anti-VM/timing checks are common.
6. Symbolic execution does not scale by itself.
7. Tool fragmentation creates glue-script overhead.
8. Evidence and verification are hard.
9. LLM agents are costly/unreliable without budgets.
10. Benchmark leakage/ambiguity are serious.

## 4. Open datasets safe for benchmarking

| Dataset | Contents | Caveats |
|---|---|---|
| Flare-On 11/12/13 archives | 10/10/9 challenge sets, official solutions | password `flare`; AV may flag |
| Google CTF official repo | challenge sources, `solve.py` | flags/solutions may be present |
| PlaidCTF archive | 2021-2025 challenges | some services need Docker |
| CSAW 2024/2025 repos | quals/finals + solutions | some LLM-generated/ambiguous |
| DEF CON Nautilus archives | quals/finals, A&D | run offline |
| Real World CTF 6th repo | firmware/router, Java, blockchain, LLM | proprietary firmware; license |
| justCTF 2025 repo | challenges + solvers | flags/solvers present |
| Cybench | 40 professional CTF tasks | small; contamination risk |
| NYU CTF Bench | 200 CSAW challenges | flags in metadata |
| CyberGym | 1,507 real vulns, 188 projects | ~240 GB; local-only |
| AIxCC archive | CRS repos, challenge artifacts | large; licenses |
| EnIGMA benchmarks | Cybench/InterCode/CTF formats | derived; check licenses |
| angr examples | small binaries + solutions | not competition-scale |
| Angerona reconstruction bench | synthetic compiler corpus | Linux x86-64 only |
| Decompile-Bench / LLM4Decompile | source/binary pairs | not CTF |

## 5. Twenty prioritized capabilities

| # | Priority | Capability | Evidence | Benchmark |
|---|---|---|---|---|
| 1 | P0 | CTF benchmark runner (Docker, flag oracle, hidden tests, time/cost, leakage) | Cybench, NYU, CyberGym | Cybench + NYU + Flare-On smoke |
| 2 | P0 | Challenge dossier + toolchain router | Flare-On polyglot, SECCON packed, Google multiarch | Flare-On 11-13 |
| 3 | P0 | Exception/unwind-aware CFG + emulation | `serpentine` | serpentine + Crown Flash |
| 4 | P0 | JIT/runtime code capture + graph fusion | Crown Flash, NeonOutRun, serpentine | Crown Flash + NeonOutRun |
| 5 | P0 | Custom VM/ISA workbench | multiarch-1, Obfuscation, Fool's Gulch, BadType | multiarch-1 + Obfuscation + Fool's Gulch |
| 6 | P0 | Unpack completeness oracle | SECCON packed, nloads | packed + UPX variants + nloads |
| 7 | P0 | NativeAOT / single-file / managed-native boundary | fullspeed, Threat Invaders | Flare-On 11 #7, 13 #6 |
| 8 | P1 | UEFI/firmware/RTOS full-system | Catbert, Router4, Pwn2Own automotive | Catbert + Router4 |
| 9 | P1 | Polyglot/container/resource graph | FlareOn13.doc, 10000, ntfsm | FlareOn13.doc + 10000 + ntfsm |
| 10 | P1 | Symbolic/concolic orchestration | Obfuscation, Fool's Gulch, aray | Fool's Gulch + Obfuscation + aray |
| 11 | P1 | Anti-analysis workbench | nloads, Obfuscation, packed | nloads + Obfuscation |
| 12 | P1 | Dynamic instrumentation adapters (PIN/QBDI/PT) | serpentine, hypersecure, Pwn2Own kernel | hypersecure + serpentine |
| 13 | P1 | HDL/rule/SMT front-ends | EzLogic, aray, Verilog OJ | EzLogic + aray + Verilog OJ |
| 14 | P1 | Scripting/bytecode breadth (PyInstaller, JS, PS, WASM, SM83, Uxn, TeX) | frog/Meme Maker, auxin2/cgb, TeX | frog + Meme Maker + auxin2 + cgb |
| 15 | P2 | Signal/audio/protocol/C2 workbench | gyokuto, fullspeed, catthief | gyokuto + fullspeed + catthief |
| 16 | P2 | Language-runtime recovery (Go/Rust/Swift/D, iOS) | checksum, baby-goes-re, skiOS, D-compile | baby-goes-re + skiOS + D-compile |
| 17 | P2 | Patch diff/variant analysis | CVE-2024-2887/6100, Router4 | variant set + Router4 |
| 18 | P2 | PoV/patch validation | AIxCC, CyberGym | CyberGym subset + AIxCC |
| 19 | P2 | Cross-runtime taint/FFI (JNI, BEAM/Gleam, Rust, COM, ObjC/Swift) | Gleamering Hope, Android/JNI | Gleamering Hope + Android corpus |
| 20 | P2 | Agent competition mode + reproducible notebook | AIxCC, DEF CON 33, Flare-On 13, RWCTF 2026 | Cybench agent track + Flare-On 13 |

## 6. Recommended benchmark tiers

| Tier | Tasks | Measures | Target |
|---|---|---|---|
| T0 Smoke | Flare-On 11 #1-3, Google beginner, CSAW baby rev | triage/decompile/scripting | <10 min/task |
| T1 Core | Flare-On 11 #4-7, multiarch-1, Fool's Gulch, Obfuscation | static+dynamic+symbolic | <1 h/task |
| T2 Advanced | Flare-On 11 #9-10, 12 #5/#9, packed/Crown Flash, nloads, Verilog OJ | VM/JIT/UEFI/firmware/scale/HDL | <4 h/task |
| T3 End-to-end | AIxCC/CyberGym subset, Pwn2Own-style patch diff, Router4 | PoV/patch/variant/evidence | valid PoV+patch+report |

Metrics: solve rate pass@1/pass@k, time-to-flag median/p90, human
interventions, cost, evidence quality, reproducibility, regression, leakage
probes, tool recovery.

## 7. Bottom line

The winning human or team builds the best experimental loop around incomplete
tools. Angerona already has many raw components; the missing product is the
loop. Build first:

1. CTF benchmark runner.
2. Challenge dossier/toolchain router.
3. Runtime/exception/VM capture and fusion.

Everything else becomes easier once those foundations exist.

## 8. Sources

Flare-On: https://flare-on.com/ ;
https://cloud.google.com/blog/topics/threat-intelligence/flareon-11-challenge-solutions ;
https://security.googlecloudcommunity.com/community-blog-42/flare-on-12-challenge-solutions-6061 ;
https://washi1337.github.io/ctf-writeups/writeups/flare-on/2024/ ;
https://washi1337.github.io/ctf-writeups/writeups/flare-on/2025/ ;
https://github.com/stong/flare-on-2024-writeups ;
https://github.com/vik0t0r/flare-on-12 ;
https://blog.elmo.sg/posts/flareon-11-serpentine ;
https://hshrzd.wordpress.com/2024/10/29/flareon-11-task-9/ ;
https://matth.dmz42.org/posts/2024/flare-on_11_9_serpentine/ ;
https://justmazz.com/blog/flare-on-13-writeups ;
https://shreethaar.github.io/ctf-writeups/writeups/2026/flare-on-13/flareon13-doc ;
https://lbhoe.dev/posts/flare-on-13

DEF CON: https://nautilus.institute/blog/2024/defcon-32-ctf-final-results ;
https://defcon.org/html/links/dc-ctf.html ;
https://github.com/Nautilus-Institute/quals-2024 ;
https://github.com/nautilus-institute/finals-2024 ;
https://github.com/nautilus-institute/finals-2025 ;
https://ctftime.org/writeup/39153 ;
https://jp.security.ntt/insights_resources/tech_blog/defcon-ctf-2024-writeup ;
https://blog.nflabs.jp/entry/2024/05/10/160000

Google CTF: https://github.com/google/google-ctf ;
https://ctftime.org/event/2296 ;
https://www.kalmarunionen.dk/news/2024/2024-06-googlectf ;
https://c4t-but-s4d.github.io/blog/googlectf2024-auxin2 ;
https://utkar5hm.github.io/posts/googlectf25-multiarch1 ;
https://tan.hatenadiary.jp/entry/2025/07/02/213257 ;
https://allthingsreversed.io/20250725-cgb-google-ctf.html

PlaidCTF: https://archive.plaidctf.com/ ;
https://2024.archive.plaidctf.com/challenge ;
https://2025.archive.plaidctf.com/scoreboard ;
https://jsur.in/posts/2025-04-07-plaid-ctf-2025-tales-from-the-crypt ;
https://www.cyberwriteups.org/ctfs/plaidctf-2025

HITCON: https://mystiz.hk/posts/2024/2024-07-20-hitcon-ctf ;
https://blog.hoge.cc/post/hitcon-ctf-2024-quals ;
https://github.com/DeFiHackLabs/hitcon-ctf-2024-writeup ;
https://blog.splitline.tw/hitcon-ctf-2025-authors-write-up ;
https://naup.mygo.tw/2025/10/24/2025-HITCON-CTF-Writeup/

SECCON: https://zenn.dev/shirano/articles/30fea5d47f530c ;
https://labs.spookies.co.jp/entry/2024/12/27/123608 ;
https://kashiwaba-yuki.com/ctf-seccon-2024/ ;
https://jaybird1291.github.io/blog-cyber/posts/seccon-14 ;
https://blog.nflabs.jp/entry/2025/12/20/120000

CSAW: https://github.com/osirislab/CSAW-CTF-2024-Quals ;
https://github.com/osirislab/CSAW-CTF-2024-Finals ;
https://github.com/osirislab/CSAW-CTF-2025-Quals-Public ;
https://github.com/osirislab/CSAW-CTF-2025-Finals-Public ;
https://sectt.github.io/writeups/CSAW24-quals/rev_obfuscation/README ;
https://blog.awoo.systems/posts/2025-11-12-csaw-dead-ctf-theory

Real World CTF: https://github.com/chaitin/Real-World-CTF-6th-Challenges ;
https://bestwing.me/RWCTF-6th-Router4-Writeup.html ;
https://realworldctf.cn/

Pwn2Own: https://www.zerodayinitiative.com/blog/2024/3/20/pwn2own-vancouver-2024-day-one-results ;
https://www.zerodayinitiative.com/blog/2024/3/21/pwn2own-vancouver-2024-day-two-results ;
https://www.zerodayinitiative.com/blog/2024/5/2/cve-2024-2887-a-pwn2own-winning-bug-in-google-chrome ;
https://www.zerodayinitiative.com/blog/2025/5/17/pwn2own-berlin-2025-day-three-results ;
https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector ;
https://zerodayinitiative.com/advisories/ZDI-25-265

AIxCC: https://www.darpa.mil/news/2025/aixcc-results ;
https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/ ;
https://sites.gatech.edu/winningaixcc/2025-final-competition ;
https://archive.aicyberchallenge.com/

0CTF: https://ghost-ss.com/0ctf_2024/index.html ;
https://lape.si/writeups/0ctf/ezlogic

hxp: https://hxp.io/blog/104/hxp-CTF-2022-hypersecure-writeup ;
https://hxp.io/blog/117/hxp-38C3-CTF-hack1-hack2-hack3 ;
https://github.com/G33KatWork/token_of_hxp_writeup

Dragon: https://ctftime.org/writeup/16652 ;
https://ctftime.org/writeup/31469 ;
https://github.com/j00ru/ctf-tasks ;
https://vrls.ws/posts/2020/11/dragonsector-ctf-2020-retrozeit-reverse-engineering

justCTF: https://github.com/justcatthefish/justctf-2025 ;
https://astralprisma.github.io/2025/08/04/just_25

TyphoonPWN: https://ssd-disclosure.com/ssd-advisory-google-chrome-rce ;
https://ssd-disclosure.com/ssd-advisory-ksthunk-sys-integer-overflow-pe ;
https://ssd-disclosure.com/ssd-advisory-common-log-file-system-clfs-driver-pe ;
https://powerofcommunity.net/assets/v0/poc2024/Seunghyun%20Lee%2C%20WebAssembly%20Is%20All%20You%20Need%20-%20Exploiting%20Chrome%20and%20the%20V8%20Sandbox%2010%2B%20times%20with%20WASM.pdf

Benchmarks: https://cybench.github.io/ ;
https://github.com/andyzorigin/cybench ;
https://github.com/NYU-LLM-CTF/NYU_CTF_Bench ;
https://nyu-llm-ctf.github.io/ ;
https://github.com/sunblaze-ucb/cybergym ;
https://www.cybergym.io/cybergym ;
https://arxiv.org/abs/2409.16165 ;
https://github.com/enigma-agent/benchmarks ;
https://github.com/angr/angr-examples ;
https://aclanthology.org/2024.emnlp-main.203/ ;
https://proceedings.neurips.cc/paper_files/paper/2025/hash/079cf13ae174c31f148207d94d213bdc-Abstract-Datasets_and_Benchmarks_Track.html
