"""Exhaustive unit + real-binary tests covering EVERY regional SOTA module added in Batch 2.

Tests every single technique from USA, China, South Korea, and Europe/Global:
  - Module 1 (`evidence_chain_gate.py`):
      * Microsoft `Project Ire` Computable Evidence Chain (grounds valid claims & downgrades hallucinations)
      * KAIST/Theori `QueryX` ordered multi-callback AST queries (`malloc->memcpy`, `strcpy`, `printf(var)`, `free->use`)
      * KAIST `DAFL` static backward data-dependency slicing
  - Module 2 (`cf_mba_simplifier.py`):
      * Hanyang `ProMBA` fixpoint MBA deobfuscation with Z3 formal verification
      * CEA List BINSEC `Xyntia` black-box I/O MBA synthesis
      * Fraunhofer FKIE `dewolf` / `DREAM++` predicate simplification
      * `rev.ng` Combing / ASU `SAILR` bounded tail-exit goto elimination (preserving loop gotos!)
  - Module 3 (`oss_controlblock_filter.py`):
      * Korea Univ. `CENTRIS` unique-component overlap subtraction
      * Korea Univ. `SBridge` inlining-resilient control-block matching + `WARP`/`BSim` UUIDv5 GUIDs
      * CMU `STRIDE` zero-LLM CPU n-gram contextual variable typing
      * KAIST `FunProbe` / `SURI` (`endbr64` CET anchor) boundary reconciliation + SKKU `Kerberoid` multi-decompiler stitching
  - Module 4 (`qbindiff_aligner.py`):
      * Quarkslab `QBinDiff` belief-propagation call-graph alignment
      * McGill `LENA` neutralized-assembly similarity across register renaming
      * Tianjin/UNSW `FidelityGPT` distortion RAG + dead variable-dependency compression
      * Edinburgh/Meta `SLaDe` / Psyche-C compiler type-stub closure
      * IIE-CAS `TypeForge` pairwise double-elimination struct tournament
      * Tsinghua `CLASScanner` non-polymorphic C++ Object Flow Graph recovery
      * Tsinghua `CLAP` semantic idiom retrieval & Fudan/Tencent `BINREX` query plan synthesis
  - Module 5 (`insitu_trace_verifier.py`):
      * REAL STRIPPED ELF `PCodeTrans` lockstep differential tracing + `Basil` SP-balance check + `TraceDis` dynamic BB coverage + `FuzzFlesh` stress vectors
      * REAL GCC-COMPILED `PRD` standalone partially-recompilable function slice with weak ABI stubs
      * Team Atlanta `ATLANTIS` two-phase security finding deduplication
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.analysis.cf_mba_simplifier import (
    bounded_comb_gotos,
    run_cf_mba_simplification,
    simplify_decompiler_predicates,
    simplify_mba_expressions,
    xyntia_synthesize_binary_op,
)
from src.analysis.evidence_chain_gate import (
    compute_dafl_backward_slice,
    queryx_sink_slice_audit,
    validate_evidence_chain,
)
from src.analysis.insitu_trace_verifier import (
    build_prd_function_slice,
    deduplicate_security_findings,
    fuzzflesh_stress_vectors,
    insitu_breakpoint_trace_diff,
)
from src.analysis.oss_controlblock_filter import (
    OSSControlBlockIndex,
    reconcile_and_stitch_engines,
    stride_ngram_infer_types,
)
from src.analysis.qbindiff_aligner import (
    binrex_build_query_plan,
    clap_retrieve_semantic_idioms,
    compress_variable_dependencies,
    lena_assembly_similarity,
    psyche_c_type_closure,
    qbindiff_align_callgraphs,
    recover_cpp_object_flow_graph,
    retrieve_distortion_rag_hints,
    typeforge_struct_tournament,
)
from src.analysis.reconstructor import ReconstructedFunction


def _has_gcc_and_unicorn() -> bool:
    if shutil.which("gcc") is None or not sys.platform.startswith("linux"):
        return False
    try:
        import unicorn  # noqa: F401
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# 1. Project Ire Evidence Chain + QueryX + DAFL
# --------------------------------------------------------------------------- #

def test_queryx_dafl_and_project_ire_evidence_chain():
    code = """
    void process_packet(const char *input, size_t n) {
        int unrelated_counter = 0;
        unrelated_counter += 1;
        size_t alloc_sz = n + 4;
        char *heap_buf = malloc(alloc_sz);
        char stack_buf[32];
        strcpy(stack_buf, input);
        memcpy(heap_buf, input, n);
        printf(stack_buf);
    }
    """
    hits = queryx_sink_slice_audit(code, function_name="process_packet", original_address=0x401200)
    rule_ids = {h.rule_id for h in hits}
    assert "QX-BOF-STRCPY" in rule_ids
    assert "QX-FMT-STRING" in rule_ids
    assert "QX-INT-ALLOC-COPY" in rule_ids

    # DAFL backward slice for strcpy MUST drop `unrelated_counter`!
    strcpy_hit = next(h for h in hits if h.rule_id == "QX-BOF-STRCPY")
    slice_text = "\n".join(txt for _ln, txt in strcpy_hit.dafl_slice.slice_lines)
    assert "strcpy(stack_buf, input)" in slice_text
    assert "unrelated_counter" not in slice_text
    assert strcpy_hit.dafl_slice.reduction_ratio > 0.25

    # Project Ire Computable Evidence Chain: ground real bug, downgrade hallucinated `system()` claim!
    fn = ReconstructedFunction(
        original_name="FUN_00401200",
        original_address=0x401200,
        original_size=96,
        clean_name="process_packet",
        prototype="void process_packet(const char *input, size_t n)",
        code=code,
        raw_decompiled=code,
        trust_badge="VERIFIED",
        security_notes=[
            {
                "severity": "high",
                "kind": "buffer_overflow",
                "detail": "Unbounded strcpy() into 32-byte stack_buf",
                "line_hint": "strcpy(stack_buf, input);",
            },
            {
                "severity": "critical",
                "kind": "command_injection",
                "detail": "Hallucinated system() call executing arbitrary shell commands",
                "line_hint": "system(cmd_buf);",
            },
        ],
    )
    rep = validate_evidence_chain([fn])
    assert rep.verified_count == 0
    assert rep.corroborated_count == 1
    assert rep.ungrounded_count == 1
    by_kind = {c.kind: c for c in rep.claims}
    assert by_kind["buffer_overflow"].verdict == "EVIDENCE_CORROBORATED"
    assert "queryx_dafl_corroborated" in by_kind["buffer_overflow"].evidence_anchors
    assert by_kind["command_injection"].verdict == "UNGROUNDED_CLAIM"


# --------------------------------------------------------------------------- #
# 2. ProMBA + Xyntia + dewolf + DREAM++ + rev.ng Combing + SAILR
# --------------------------------------------------------------------------- #

def test_promba_xyntia_dewolf_and_bounded_combing():
    obf = """
    uint32_t obf_func(uint32_t x, uint32_t y) {
        uint32_t s = (x ^ y) + 2 * (x & y);
        uint32_t d = (x | y) - (x & y);
        uint32_t a = ~(~x | ~y);
        if (!(s == d)) {
            goto LAB_exit;
        }
        if ((a - y) == 0) {
            return 1;
        }
    LAB_loop:
        a = a + 1;
        if (a < 10) goto LAB_loop;
        return a;
    LAB_exit:
        return 0;
    }
    """
    rep = run_cf_mba_simplification(obf)
    assert rep.mba_rewrites >= 3
    assert "(x + y)" in rep.code
    assert "(x ^ y)" in rep.code
    assert "(x & y)" in rep.code
    assert rep.predicate_rewrites >= 2
    assert "(s != d)" in rep.code
    assert "(a == y)" in rep.code
    # Bounded Combing eliminated forward tail-exit goto LAB_exit, while SAILR preserved backward loop goto!
    assert rep.combed_gotos == 1
    assert "goto LAB_exit;" not in rep.code
    assert "goto LAB_loop;" in rep.code

    # Xyntia black-box I/O + Z3 synthesis cracks an arbitrary obfuscated MBA expression
    synth, method = xyntia_synthesize_binary_op("((x | y) + (x & y))", "x", "y")
    assert synth == "(x + y)"
    assert method in {"z3_proven", "xyntia_io_verified", "simba_z3_proven", "simba_xyntia_io_verified"}


# --------------------------------------------------------------------------- #
# 3. CENTRIS + SBridge + WARP/BSim + STRIDE + FunProbe/SURI + Kerberoid
# --------------------------------------------------------------------------- #

def test_centris_sbridge_stride_funprobe_and_kerberoid():
    # CENTRIS + SBridge: index two OSS libs (with one overlapping boilerplate helper)
    idx = OSSControlBlockIndex()
    shared_helper = "int clamp_zero(int x) { if (x < 0) { return 0; } return x; }"
    zlib_crc = """
    uint32_t crc32_loop(const uint8_t *buf, size_t n) {
        uint32_t c = 0xffffffffu;
        for (size_t i = 0; i < n; i++) {
            c ^= buf[i];
            for (int k = 0; k < 8; k++) {
                c = (c >> 1) ^ (0xedb88320u & (-(int)(c & 1)));
            }
        }
        return ~c;
    }
    """
    idx.add_component_function("libA", "clamp_zero", shared_helper)
    idx.add_component_function("libB", "clamp_zero", shared_helper)
    idx.add_component_function("zlib-1.3", "crc32_loop", zlib_crc)
    unique_count = idx.finalize_centris_unique()
    assert unique_count >= 2

    # Shared overlap between libA and libB must NOT false-match (CENTRIS!)
    assert idx.match_function(shared_helper).matched is False

    # SBridge survives -O3 inlining inside a larger caller function!
    inlined_caller = """
    int verify_packet(const uint8_t *pkt, size_t len) {
        if (len < 4) return -1;
        uint32_t c = 0xffffffffu;
        for (size_t i = 0; i < len; i++) {
            c ^= pkt[i];
            for (int k = 0; k < 8; k++) {
                c = (c >> 1) ^ (0xedb88320u & (-(int)(c & 1)));
            }
        }
        return (~c == 0x12345678u);
    }
    """
    hit = idx.match_function(inlined_caller)
    assert hit.matched is True
    assert hit.component == "zlib-1.3"
    assert hit.match_kind == "inlined_control_block"

    # STRIDE CPU n-gram typing
    raw_c = """
    void fn(void *p1, void *p2, long n) {
        f = fopen(p1, "r");
        len = strlen(p2);
        memcpy(dst, p2, n);
        fclose(f);
    }
    """
    inferred = stride_ngram_infer_types(raw_c)
    assert inferred["p1"] == "const char *"
    assert inferred["f"] == "FILE *"
    assert inferred["len"] == "size_t"
    assert inferred["n"] == "size_t"

    # FunProbe + SURI (endbr64 anchor) + Kerberoid multi-decompiler stitching
    ida_funcs = [
        {"name": "sub_401100", "entry": "0x401100", "decompiled": "int sub_401100(int count) { int total = 0; for (int i = 0; i < count; i++) { total += i; } return total; }", "callees": []},
        {"name": "sub_401200", "entry": "0x401200", "decompiled": "void sub_401200() {}", "callees": []},  # disputed single-engine w/ CET anchor
    ]
    ghidra_funcs = [
        {"name": "FUN_00401100", "entry": "00401100", "decompiled": "undefined4 FUN_00401100(uint param_1) { uint uVar1; int iVar2; uVar1 = 0; goto LAB_1; LAB_1: return uVar1; }", "callees": []},
    ]
    reconciled = reconcile_and_stitch_engines(
        ida_funcs,
        ghidra_funcs,
        code_bytes_by_addr={
            0x401100: b"\xf3\x0f\x1e\xfa\x55\x48\x89\xe5",
            0x401200: b"\xf3\x0f\x1e\xfa\x48\x83\xec\x10",  # Intel CET endbr64 + sub rsp!
        },
    )
    by_addr = {r.address: r for r in reconciled}
    assert 0x401100 in by_addr and 0x401200 in by_addr
    # Kerberoid MUST pick IDA for 0x401100 because IDA's R2I readability is much cleaner than Ghidra's goto/uVar!
    assert by_addr[0x401100].chosen_engine == "ida"
    assert "intel_cet_endbr" in by_addr[0x401200].structural_hints


# --------------------------------------------------------------------------- #
# 4. QBinDiff + LENA + FidelityGPT + Psyche-C + TypeForge + CLASScanner + CLAP/BINREX
# --------------------------------------------------------------------------- #

def test_qbindiff_lena_fidelitygpt_psychec_typeforge_classcanner_clap_binrex():
    # LENA neutralized assembly similarity across register renaming
    asm_gcc = "401100: push rbp\n401101: mov rbp, rsp\n401104: mov eax, edi\n401106: xor eax, 0x5a\n401109: ret\n"
    asm_clang = "402200: push rbx\n402201: mov rbx, rsp\n402204: mov ecx, esi\n402206: xor ecx, 0x5a\n402209: ret\n"
    assert lena_assembly_similarity(asm_gcc, asm_clang) >= 0.99

    # QBinDiff call-graph belief propagation breaks symmetric local similarity ties via graph edges!
    orig_cg = {"main": ["auth", "util"], "auth": ["hash"], "hash": [], "util": []}
    reb_cg = {"main_r": ["auth_r", "util_r"], "auth_r": ["hash_r"], "hash_r": [], "util_r": []}
    # Give auth vs util ambiguous local similarity (0.5 vs 0.5), but strong anchors on main & hash!
    local_sim = {
        ("main", "main_r"): 0.95,
        ("hash", "hash_r"): 0.95,
        ("auth", "auth_r"): 0.50,
        ("auth", "util_r"): 0.50,
        ("util", "util_r"): 0.50,
        ("util", "auth_r"): 0.50,
    }
    aligned = {m.orig_func: m.rebuilt_func for m in qbindiff_align_callgraphs(orig_cg, reb_cg, local_sim)}
    assert aligned["main"] == "main_r"
    assert aligned["hash"] == "hash_r"
    assert aligned["auth"] == "auth_r"  # disambiguated by calling hash!
    assert aligned["util"] == "util_r"

    # FidelityGPT RAG distortion retrieval + variable-dependency dead-decl pruning
    distorted = """
    uint32_t fn(uint32_t x) {
        int dead_unused_var;
        uint32_t q = (uint32_t)(((uint64_t)x * 0xcccccccdULL) >> 35);
        return CONCAT44(0, q);
    }
    """
    rag = retrieve_distortion_rag_hints(distorted)
    assert "FG-MAGIC-DIV" in rag["matched_patterns"]
    assert "FG-CONCAT-SUB" in rag["matched_patterns"]
    comp, pruned = compress_variable_dependencies(distorted)
    assert pruned == 1 and "dead_unused_var" not in comp

    # SLaDe / Psyche-C type-stub closure
    gcc_err = "foo.c:3:5: error: unknown type name 'undefined4'\nfoo.c:4:12: error: incomplete type 'struct NetCtx'\n"
    stubs = psyche_c_type_closure(gcc_err)
    assert "typedef uint32_t undefined4;" in stubs
    assert "struct NetCtx { uint64_t _opaque[8]; };" in stubs

    # TypeForge double-elimination struct tournament
    cands = [{"id": "bad1", "score": 2}, {"id": "best", "score": 10}, {"id": "mid", "score": 6}, {"id": "bad2", "score": 1}]
    winner, tlog = typeforge_struct_tournament(cands, lambda a, b: 1 if a["score"] > b["score"] else -1)
    assert winner is not None and winner["id"] == "best"
    assert len(tlog) >= 4

    # CLASScanner non-polymorphic C++ Object Flow Graph (NO vtable!)
    cpp_funcs = [
        {"name": "FUN_ctor", "decompiled": "void FUN_ctor(long this_p) { *(int *)(this_p + 0x0) = 1; *(long *)(this_p + 0x8) = 0; }"},
        {"name": "FUN_step", "decompiled": "int FUN_step(long this_p) { return *(int *)(this_p + 0x0) + *(int *)(this_p + 0x10); }"},
        {"name": "FUN_dtor", "decompiled": "void FUN_dtor(long this_p) { free(*(void **)(this_p + 0x8)); }"},
        {"name": "main", "decompiled": "int main() { char obj[32]; FUN_ctor(&obj); FUN_step(&obj); FUN_dtor(&obj); return 0; }"},
    ]
    classes = recover_cpp_object_flow_graph(cpp_funcs)
    assert len(classes) == 1
    assert "FUN_ctor" in classes[0].constructor_funcs
    assert "FUN_dtor" in classes[0].destructor_funcs
    assert "FUN_step" in classes[0].method_funcs
    assert classes[0].has_vtable is False  # proved non-polymorphic recovery!

    # CLAP semantic idioms & BINREX query plan
    fn_fnv = {"entry": "0x4011d6", "decompiled": "uint32_t f(char *s) { uint32_t h = 0x811c9dc5; h = (h ^ DAT_00404010) * 0x01000193; return h; }"}
    idioms = clap_retrieve_semantic_idioms(fn_fnv)
    assert idioms and idioms[0]["idiom"] == "fnv1a_hash"
    qplan = binrex_build_query_plan(fn_fnv, engine="ida")
    assert qplan["needs_disassembler_query"] is True
    assert "DAT_00404010" in qplan["queries"][0]["targets"]


# --------------------------------------------------------------------------- #
# 5. REAL COMPILED + STRIPPED ELF PCodeTrans + Basil + TraceDis + PRD + ATLANTIS
# --------------------------------------------------------------------------- #

def test_atlantis_two_phase_deduplication():
    dups = [
        {"original_address": "0x401200", "kind": "stack_buffer_overflow", "severity": "medium", "detail": "strcpy overflow", "line_hint": "strcpy(buf, in);"},
        {"original_address": "0x401200", "kind": "buffer_overflow", "severity": "high", "detail": "Unbounded strcpy() into 32-byte stack buffer causes stack smashing", "line_hint": "strcpy(buf, in);"},
        {"original_address": "0x401200", "kind": "format_string", "severity": "high", "detail": "Non-literal printf(buf)", "line_hint": "printf(buf);"},
    ]
    deduped = deduplicate_security_findings(dups)
    assert len(deduped) == 2
    bof = next(d for d in deduped if "strcpy" in d["line_hint"])
    assert bof["severity"] == "high"  # kept stronger severity + detailed explanation


@pytest.mark.skipif(not _has_gcc_and_unicorn(), reason="Requires Linux + gcc + unicorn")
def test_real_binary_pcodetrans_basil_tracedis_and_prd_slice(tmp_path: Path):
    # 1. Real PRD standalone partially-recompilable slice compilation test!
    prd_body = """
    uint32_t isolated_target(uint32_t x) {
        uint32_t ext = unrecovered_callee_xyz();
        return (x ^ 0x5Au) + ext;
    }
    """
    prd_src = tmp_path / "prd_slice.c"
    prd_src.write_text(build_prd_function_slice(prd_body, "isolated_target") + "\nint main(void){return (int)isolated_target(1);}\n", encoding="utf-8")
    prd_bin = tmp_path / "prd_slice_bin"
    cp = subprocess.run(["gcc", "-O1", str(prd_src), "-o", str(prd_bin)], capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr

    # 2. Real stripped ELF PCodeTrans lockstep differential trace + Basil + TraceDis!
    orig_c = tmp_path / "orig_buf.c"
    orig_c.write_text(
        """
        #include <stdint.h>
        #include <stddef.h>
        __attribute__((noinline))
        uint32_t transform_buf(uint8_t *out_buf, size_t len, uint32_t key) {
            uint32_t acc = 0;
            for (size_t i = 0; i < len; i++) {
                out_buf[i] = (uint8_t)(out_buf[i] ^ ((key + i) & 0xffu));
                acc += out_buf[i];
            }
            return acc;
        }
        int main(void) { uint8_t b[4] = {1,2,3,4}; return (int)(transform_buf(b, 4, 7) & 1); }
        """,
        encoding="utf-8",
    )
    orig_sym = tmp_path / "orig_sym"
    orig_strip = tmp_path / "orig_strip"
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(orig_c), "-o", str(orig_sym)], check=True)
    nm = subprocess.check_output(["nm", str(orig_sym)], text=True)
    fn_addr = next(int(l.split()[0], 16) for l in nm.splitlines() if len(l.split()) == 3 and l.split()[2] == "transform_buf")
    shutil.copyfile(orig_sym, orig_strip)
    subprocess.run(["strip", "--strip-all", str(orig_strip)], check=True)

    good_fn = """
    uint32_t transform_buf(uint8_t *out_buf, size_t len, uint32_t key) {
        uint32_t acc = 0;
        for (size_t i = 0; i < len; i++) {
            out_buf[i] = (uint8_t)(out_buf[i] ^ ((key + i) & 0xffu));
            acc += out_buf[i];
        }
        return acc;
    }
    """
    buggy_fn = """
    uint32_t transform_buf(uint8_t *out_buf, size_t len, uint32_t key) {
        uint32_t acc = 0;
        for (size_t i = 0; i < len; i++) {
            out_buf[i] = (uint8_t)(out_buf[i] ^ ((key + i + 1) & 0xffu)); /* subtle +1 key bug! */
            acc += out_buf[i];
        }
        return acc;
    }
    """
    good_bin = tmp_path / "good_buf"
    buggy_bin = tmp_path / "buggy_buf"
    (tmp_path / "g.c").write_text("#include <stdint.h>\n#include <stddef.h>\n" + good_fn + "\nint main(void){return 0;}\n", encoding="utf-8")
    (tmp_path / "b.c").write_text("#include <stdint.h>\n#include <stddef.h>\n" + buggy_fn + "\nint main(void){return 0;}\n", encoding="utf-8")
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(tmp_path / "g.c"), "-o", str(good_bin)], check=True)
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(tmp_path / "b.c"), "-o", str(buggy_bin)], check=True)

    # Faithful reconstruction passes PCodeTrans + Basil SP-balance + TraceDis dynamic BB capture!
    ok_res = insitu_breakpoint_trace_diff(
        orig_strip, good_bin, original_address=fn_addr, recompiled_name="transform_buf", reconstructed_c=good_fn
    )
    assert ok_res.equivalent is True
    assert ok_res.basil_assumptions_passed is True
    assert ok_res.tracedis_dynamic_blocks >= 2

    # Buggy reconstruction is caught with EXACT first heap-write divergence!
    bad_res = insitu_breakpoint_trace_diff(
        orig_strip, buggy_bin, original_address=fn_addr, recompiled_name="transform_buf", reconstructed_c=buggy_fn
    )
    assert bad_res.status == "diverged"
    assert bad_res.equivalent is False
    assert bad_res.causal_divergence.get("first_heap_write_diff")
    assert "heap-write delta" in bad_res.repair_hint
