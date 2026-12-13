# Android / Mobile RE Review — Wave 1

Reviewer: Android/mobile RE expert (APK, DEX/smali, packers, Frida, JADX,
apktool, mobile malware). Read-only review, 2026-12-13.

## What this subsystem is

Not a mobile scanner. A fail-closed evidence engine around apksigner, apktool,
jadx, IDA, a managed AVD/Frida lane, and an optional LLM swarm that must
produce cryptographic read receipts. The deterministic order is professional:
immutable snapshot -> container validation -> provenance -> packer triage ->
DEX inventory -> binary/native inventory -> runtime escalation -> TLS layer ->
manifest rules -> per-DEX semantic reconciliation -> JADX -> runtime surface ->
layered rules -> attestation -> chains -> replay bundles.

## What is done well

- Input integrity/replayability: one immutable APK snapshot; traversal/zip
  bomb/ratio/member validation; per-finding replay bundles; crash-resumable
  stage markers.
- DEX semantic reconciliation: independent class-data parse, baksmali, smali
  rebuild, second DEX parse, exact equality of class/method/code-unit/code-
  shape hashes, semantic smali tree hash, signed receipt. Strongest feature.
- Structural DEX relationship index: byte-exact class/superclass/interfaces/
  annotations/fields/methods/calls/overrides with byte ranges. Hidden in the
  clean-audit lane, not wired into `run_android_audit`.
- APK member conservation: every zip member dispositioned (code/archive/text/
  media/Hermes/Kotlin-builtins) with archive-byte accounting and signed
  routing.
- Runtime DEX extraction provenance: magic/size/endian/SHA-1/Adler32 checks,
  only this run's agent events, packaged baseline rejection, explicit workload
  ledger and claims_excluded.
- Managed AVD/Frida lifecycle: per-job AVD, private ADB, cold boot checks,
  egress deny with post-config verification, systemd-run containment, Frida
  version match, loopback + bearer token via 0600 file, authenticated smoke
  test, token redaction.
- Anti-theatre attestation: documents prior false claims; binds Frida witness
  to specific anti-tamper category; non-tautological syscall probes.
- AI evidence ledger: worker must invoke `ANGERONA_EVIDENCE_READ.py`; path/
  inventory/hash/line-range/receipt checks; reader script hash checked.
- False-positive engineering in `native_secrets_hunter` (entropy filters,
  symbol-shape filters).
- Honest docs (`docs/ANDROID_RUNTIME.md`, README "partial/unqualified").

## Critical/major issues

### S1. Any APK with a native library returns `status="error"` and is barred from AI review
`android_audit.py` L560-589: if native ownership manifest + native universe +
lane epoch are absent, `native_static.launch_blocked=True` -> `status="error"`;
`android_ai_audit` raises "native ownership routing prevents Android AI
launch". Flutter/React Native/SDK `.so`/banking RASP apps exit 2 without a
signed manifest that is not documented/generatable in-repo.

### S1. Dynamic lane unreachable without an absent controller
`verify_host_containment_receipt` requires a root-owned JSON receipt with
`controller="angerona-worker-controller"`, isolated worker, IMDS denied, egress
policy. No producer exists in-tree; the test monkeypatches `os.fstat` to fake
uid 0. `android-doctor --runtime` is permanently not ready for normal users.

### S1. Global coverage gating poisons the whole report
One opaque asset / incomplete DEX inventory / incomplete native evidence /
skipped binary member / secondary process (`:remote`) sets
`runtime_complete=False`, and step 9 downgrades every non-structural
LIKELY/CONFIRMED to INCONCLUSIVE. A 200-finding report becomes 200
INCONCLUSIVE rows.

### S1. Finding explosion makes AI closure mathematically unreachable
- JADX reflection/loader lines: one medium finding per line, cap 100,000.
- `logcat_sensitive`: one finding per Log.v/d/i/w/e/wtf; high for v/d
  regardless of sensitive vocabulary.
- `dex_security_rules`: info per `/proc/` line; weak-crypto per token.
Every finding needs two adjudication receipts (analyst + reviewer) inside one
worker with 1800s wall. Thousands of findings -> impossible.

### S1. AI inventory triplicates code and truncates
`android_artifacts/` contains apktool smali, jadx Java, dex_semantic smali
(second full tree), binary payloads, native evidence. `_source_inventory`
walks all text up to 50,000 files; `_MAX_SOURCE_SHARDS=63`; each shard ~800
files; same worker must fully read in analyst and reviewer roles. Truncation ->
coverage_complete=False -> always INCOMPLETE.

### S2. Manifest cleartext check gated on fragile TLS-stack guess
`usesCleartextTraffic` is manifest-deterministic but only checked when
`tls_layer in ("java","hybrid")`; TLS stack scans only first 2 MiB of each DEX.
Missing markers -> finding lost. `tls_stack_identifier` cannot select OkHttp as
primary.

### S2. Network security config not parsed
Only regexes `android:usesCleartextTraffic` and presence of
`android:networkSecurityConfig`; never opens XML. Missing `domain-config
cleartextTrafficPermitted`, `trust-anchors`, `pin-set`, `debug-overrides`,
`base-config`. Also emits a stale low "manifest-cleartext" finding when attr
absent (since targetSdk 28 default is false) — false positive by construction.

### S2. Packer handling is triage, not unpacking; DB defects
- Bangcle labelled `(爱加密)` = iJiami; iJiami also labelled `(爱加密)`.
- Loose substring matching: `libtbs` (Tencent X5 WebView), `libdx`,
  `libshield`, `libmain` are generic -> false packer matches.
- No manifest/application-class signatures (`com.stub.StubApp`,
  `com.secneo.apkwrapper.*`, `com.tencent.StubShell.TxAppEntry`, etc.).
- No stub-DEX heuristic; OLLVM section detection rarely fires; samples first
  16 libs for strings, first 4 for sections, zip order.
- Frida hooks only DexFile(String), one BaseDexClassLoader overload, one
  InMemoryDexClassLoader(ByteBuffer[], ClassLoader). Missing single-ByteBuffer
  IMCL (API 26-27), `openInMemoryDexFile`, `loadDex`, `DexPathList`,
  `ClassLoader.defineClass`, memory-scan DEX carving.

### S2. Windows import fails
`src/agents/runtime.py:34 import fcntl` at module top; `android_ai_audit`
imports ClaudeCodeAgent/CodexAgent -> `ModuleNotFoundError` on Windows.
`os.killpg` and systemd-run/root receipt make the dynamic lane Linux-only; CLI
does not say so.

### S2. `--no-rules` does not skip dex_semantic
DEX reconciliation (baksmali + smali rebuild + second decode per DEX) runs
outside `if run_rules`; 3-4 full decompilation passes per DEX, no cross-run
cache.

### S2. Smali corpus loses file attribution and truncates
`_load_smali_corpus` concatenates all smali with 64 MiB budget, no file
headers. `Finding.line_no` is a blob line, not a file/class. 200-300 MB APK ->
few percent scanned. Corpus co-occurrence rules (e.g. `http_cache_rule`) become
meaningless.

### S2. Split APK/AAB/APKS/XAPK unsupported
`validate_apk` rejects non-`.apk`; `_prepare_runtime_target` refuses multiple
`pm path` entries. No bundletool/apkeep merge. Base APK from APKS often lacks
native libs -> ABI/native coverage changes.

### S2. `adb_probe` mislabels resolver tables as exported
`dumpsys` resolver tables list components with intent filters, including
non-exported. Pipeline computes runtime-only delta and emits medium/LIKELY
finding; fires on almost every app with a non-exported intent-filtered
activity.

### S2. Provenance anchoring effectively unreachable
Built-in cert registry has one package (Signal). Everything else
`unknown_app` -> partial -> static_complete=False -> overall_complete=False.
No documented `ANGERONA_KNOWN_CERTS_JSON`.

### S3. Verdict tiers partially unimplemented
`REFUSAL`/`NOT_APPLICABLE` defined but never emitted. Janus critical/CONFIRMED
without minSdk gate (only pre-API-21 exploitable). `runtime_corroborated=True`
can coexist with `INCONCLUSIVE`.

### S3. mTLS tier is a token heuristic
Any `KeyManagerFactory`/`X509KeyManager`/`PrivateKeyEntry` token ->
`client_cert_chain_detected=True`; hardware evidence literal "strongbox"/
"android.security.keystore" does not match smali `Landroid/security/keystore/`.
No runtime client-cert observation.

### S3. Dead capability presented as present
`stalker_correlator` never imported by pipeline; `jni_runtime_fusion`/
`jnitrace_provider` no pipeline callers; "hook plan" is one generic agent.

### S3. No real-APK evidence in repo
`samples/` has no APK; `verification/` no Android run logs; fixtures are
synthetic ZIPs with invalid DEX; `test_real_pinned_apk...` uses 116-byte fake
DEX/40-byte fake ELF. AVD E2E requires absent controller.

## Score: 6/10

- Engineering quality of modules: 8-9/10.
- Product usability/real-world coverage: 3-4/10.
- Honesty/self-critique: 9/10.

Verdict: conditional pilot; do not adopt as primary mobile scanner. Use only
on Linux/WSL with KVM, with signed ownership manifest or waiver, as an evidence
bundle (semantic receipts, relationship index, member manifest, read ledger),
paired with JADX/Frida/objection/MobSF.

## Top 10 fixes

1. Make native ownership a per-lane refusal, not `status="error"` + AI block.
2. Ship an in-repo containment-receipt mode (root/systemd, container, or
   labelled `--uncontained-lab`).
3. Make coverage gating per-finding/per-target.
4. Collapse finding floods before adjudication (one per class/rule +
   occurrence count + top sites; drop Log.d without sensitive vocabulary;
   require `/proc/` context; cap reflection per class).
5. Stop triplicating review corpus; JADX Java primary, smali on-demand;
   dedupe apktool vs dex_semantic; shard-aware truncation.
6. Run manifest/NSC checks unconditionally; parse NSC XML
   (`domain-config`, `trust-anchors`, `pin-set`, `debug-overrides`); remove
   stale no-attr cleartext finding.
7. Fix Windows/import hygiene (lazy `fcntl`, replace `os.killpg`, fail fast
   with "Linux/WSL required").
8. Harden packer detection/unpacking (exact sonames + manifest app-class
   signatures + stub-DEX heuristics; fix Bangcle/iJiami; drop libtbs/libdx;
   add IMCL overloads, openInMemoryDexFile, loadDex, defineClass, memory-scan
   carving).
9. Fix runtime surface semantics + split APK support (per-component
   exported/filters; bundletool/apkeep merge).
10. Add real-APK regression corpus + caching + `--no-rules` actually skipping
    dex_semantic.

## Competitive gap

Angerona is not competing with MobSF on breadth or objection on runtime. It
competes on **provability**: bytes, hashes, decode reconciliation, read
receipts. That is a real niche (forensics, regulated audits, AI-assisted
review), but it is gated behind signed manifests/root receipts that are not
shipped. Biggest gaps: split APKs, NSC parsing, pinning/root bypass, network
interception, real-device fleet, day-one usability.
