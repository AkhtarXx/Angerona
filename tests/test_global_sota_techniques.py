"""Comprehensive unit + real compiled-binary tests for global SOTA techniques in Angerona.

Covers:
  1. DEFLATE-D deterministic token compression (Fraunhofer FKIE SURE '26) — verifies
     significant token reduction while preserving strings/constants verbatim.
  2. Halstead complexity & adaptive model routing (Zaragoza/RUB NDSS BAR '26).
  3. Loop & jump hierarchy extraction (`ALT4Decompile` / `ReF Decompile` / `SAILR`).
  4. R2I quantitative decompilation readability scoring (SKKU ACM FSE '24).
  5. D-LiFT lexicographic accuracy-gated D-Score (Purdue/ASU NDSS '26).
  6. DeGPT MSSC semantic invariant guard (IIE-CAS NDSS '24) for SK2Decompile (ICLR '26).
  7. TypeFlow Graph + RecStruct Stack-Driven Nested Struct Unification (S&P '25 / USENIX '26).
  8. BinStruct semantic C module clustering (NTU ASE '25).
  9. Decompile-Diverge silent vulnerability erasure detector (Syracuse/CrowdStrike '26).
 10. REAL COMPILED + STRIPPED BINARY SymDec test (Vanderbilt '26): compiles a real C
     binary containing a hidden magic-constant branch (`0x5A3C19F2`), strips symbols,
     discovers the exact magic input symbolically via `angr`, and catches a subtle bug
     in a buggy reconstruction via real Unicorn concrete replay!
 11. End-to-end reconstructor integration test exercising TypeFlow + DEFLATE-D +
     Decompile-Diverge vuln-erasure repair + CoDe-R DDPF fallback + SK2Decompile
     MSSC skinning + BinStruct module assembly on a real compiled ELF binary!
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.agents.cloudflare_ai import AIResponse, UsageLedger
from src.analysis.binary_bequiv import verify_function_behavior
from src.analysis.decompile_prep import (
    compute_d_score,
    compute_halstead_metrics,
    compute_r2i_readability,
    deflate_decompiled_c,
    extract_loop_and_jump_hints,
    mssc_semantic_check,
    select_model_for_complexity,
)
from src.analysis.reconstructor import ReconstructConfig, ReconstructedFunction, reconstruct_binary
from src.analysis.symdec_oracle import detect_vulnerability_erasure, discover_symbolic_seeds
from src.analysis.type_flow_unifier import cluster_functions_into_modules, recover_project_structs


def _has_gcc() -> bool:
    return shutil.which("gcc") is not None


def _has_angr_and_unicorn() -> bool:
    try:
        import angr  # noqa: F401
        import unicorn  # noqa: F401
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# 1-6. decompile_prep tests (DEFLATE-D, Halstead, ALT/ReF, R2I, D-Score, MSSC)
# --------------------------------------------------------------------------- #

def test_deflate_d_strips_boilerplate_and_preserves_strings():
    raw_ghidra = """
    /* WARNING: Function: __x86_return_thunk replaced with injection */
    /* WARNING: Removing unreachable block (ram,0x004011ff) */
    //----- (0040118e) --------------------------------------------------------
    uint FUN_0040118e(char *param_1, uint param_2)
    {
        long in_FS_OFFSET;
        long local_10;
        uint uVar1;

        local_10 = *(long *)(in_FS_OFFSET + 0x28);
        uVar1 = (uint)(uint)param_2 ^ 0x5a5a;
        (void)0;

        if (strcmp(param_1, "keep   exact   spaces") == 0) {
            uVar1 = uVar1 + 1;
        }

        if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
            /* WARNING: Subroutine does not return */
            __stack_chk_fail();
        }
        return uVar1;
    }
    """
    res = deflate_decompiled_c(raw_ghidra)
    assert res.saved_pct >= 25.0
    assert res.removed_warnings >= 3
    assert res.removed_canary_snippets >= 2
    assert "in_FS_OFFSET" not in res.code
    assert "__stack_chk_fail" not in res.code
    assert "(uint)(uint)" not in res.code
    # Exact string literal spacing and magic constant MUST survive untouched!
    assert '"keep   exact   spaces"' in res.code
    assert "0x5a5a" in res.code


def test_halstead_complexity_and_adaptive_routing():
    simple_fn = "int add_one(int x) { return x + 1; }"
    complex_fn = """
    uint32_t complex_cipher(uint8_t *buf, size_t len, uint32_t key) {
        uint32_t h = 0x811c9dc5u ^ key;
        for (size_t i = 0; i < len; i++) {
            uint32_t b = buf[i];
            if ((b & 1u) != 0u) {
                h = ((h << 5) | (h >> 27)) ^ (b * 0x01000193u);
            } else if (b > 0x40u && b < 0x7fu) {
                h = (h + (b << 3)) ^ ((key >> (i & 7u)) & 0xffu);
            } else {
                h ^= (b << 11) + (h >> 2) + 0x9e3779b9u;
            }
            buf[i] = (uint8_t)((h ^ b) & 0xffu);
        }
        return h;
    }
    """
    m_simple = compute_halstead_metrics(simple_fn)
    m_complex = compute_halstead_metrics(complex_fn)
    assert m_simple.tier == "simple"
    assert m_complex.tier in {"moderate", "complex"}
    assert m_complex.difficulty > m_simple.difficulty * 2.5
    assert m_complex.volume > m_simple.volume * 5.0

    # Adaptive routing sends trivial leaf functions to fast model and complex/main to flagship
    m1, t1 = select_model_for_complexity(
        m_simple, primary_model="flagship", fast_model="fast", default_thinking="max", adaptive_routing=True
    )
    assert m1 == "fast" and t1 == "high"
    m2, t2 = select_model_for_complexity(
        m_complex, primary_model="flagship", fast_model="fast", default_thinking="max", adaptive_routing=True
    )
    assert m2 == "flagship" and t2 == "max"
    # Main always gets flagship even if simple
    m3, _ = select_model_for_complexity(
        m_simple, primary_model="flagship", fast_model="fast", default_thinking="max", adaptive_routing=True, is_main=True
    )
    assert m3 == "flagship"


def test_loop_and_jump_hints_classify_backward_and_forward_gotos():
    code = """
    int parse(int n) {
        int i = 0;
    LAB_loop:
        if (i >= n) goto LAB_done;
        i = i + 1;
        if (i == 0xdeadbeef) goto LAB_done;
        goto LAB_loop;
    LAB_done:
        return i;
    }
    """
    hints = extract_loop_and_jump_hints(code)
    assert len(hints["backward_gotos"]) == 1
    assert len(hints["forward_gotos"]) == 2
    assert "0xdeadbeef" in hints["magic_constants"]
    assert any("Backward goto" in h for h in hints["prompt_hints"])


def test_r2i_readability_separates_ugly_decompiler_from_clean_c():
    ugly_ghidra = """
    undefined4 FUN_00401200(long param_1, uint param_2) {
        uint uVar1;
        int iVar2;
        uVar1 = *(uint *)(param_1 + 0x10);
        iVar2 = *(int *)(param_1 + 0x14);
        if (uVar1 == 0) goto LAB_00401250;
        *(uint *)(param_1 + 0x18) = uVar1 ^ param_2;
    LAB_00401250:
        return (undefined4)(iVar2 + uVar1);
    }
    """
    clean_c = """
    uint32_t update_session_token(SessionCtx *ctx, uint32_t nonce) {
        uint32_t current_token = ctx->token;
        int32_t status = ctx->status;
        if (current_token != 0) {
            ctx->derived_key = current_token ^ nonce;
        }
        return (uint32_t)(status + (int32_t)current_token);
    }
    """
    r_ugly = compute_r2i_readability(ugly_ghidra)
    r_clean = compute_r2i_readability(clean_c)
    assert r_clean.score > 0.80
    assert r_ugly.score < 0.55
    assert r_clean.score - r_ugly.score >= 0.30
    assert r_ugly.artifact_ident_count >= 8
    assert r_clean.artifact_ident_count == 0


def test_d_lift_lexicographic_score_strictly_gates_readability_on_accuracy():
    # Candidate A: ultra-pretty R2I=0.98, but behaviorally DIVERGED
    rank_pretty_wrong, scalar_pretty_wrong = compute_d_score(
        compiled=True, behavioral_equivalent=False, behavioral_status="diverged",
        structural_verified=True, structural_score=0.92, r2i_score=0.98,
    )
    # Candidate B: slightly uglier R2I=0.55, but behaviorally EQUIVALENT
    rank_faithful, scalar_faithful = compute_d_score(
        compiled=True, behavioral_equivalent=True, behavioral_status="equivalent",
        structural_verified=False, structural_score=0.68, r2i_score=0.55,
    )
    assert rank_faithful > rank_pretty_wrong
    assert scalar_faithful > scalar_pretty_wrong
    assert scalar_pretty_wrong <= 0.25

    # Candidate C: silently erased a vulnerability -> MUST lose to vuln-preserving candidate!
    rank_erased, scalar_erased = compute_d_score(
        compiled=True, behavioral_equivalent=True, behavioral_status="equivalent",
        structural_verified=True, structural_score=0.90, r2i_score=0.95, vuln_erasure_detected=True,
    )
    assert rank_faithful > rank_erased
    assert scalar_erased <= 0.45


def test_mssc_semantic_check_allows_pure_renaming_and_blocks_logic_drift():
    skel = """
    uint32_t fn_calc(uint8_t *a0, size_t a1) {
        uint32_t v0 = 0x811c9dc5u;
        for (size_t v1 = 0; v1 < a1; v1++) {
            v0 = (v0 ^ a0[v1]) * 0x01000193u;
        }
        printf("hash=%u\\n", v0);
        return v0;
    }
    """
    good_skin = """
    uint32_t fn_calc(uint8_t *payload, size_t payload_len) {
        uint32_t fnv_hash = 0x811c9dc5u;
        for (size_t idx = 0; idx < payload_len; idx++) {
            fnv_hash = (fnv_hash ^ payload[idx]) * 0x01000193u;
        }
        printf("hash=%u\\n", fnv_hash);
        return fnv_hash;
    }
    """
    bad_skin_const = good_skin.replace("0x01000193u", "0x01000194u")
    bad_skin_call = good_skin.replace('printf("hash=%u\\n", fnv_hash);', 'puts("hash");')

    assert mssc_semantic_check(skel, good_skin).preserved is True
    rep_c = mssc_semantic_check(skel, bad_skin_const)
    assert rep_c.preserved is False
    assert any("numeric constants" in d for d in rep_c.diffs)
    rep_call = mssc_semantic_check(skel, bad_skin_call)
    assert rep_call.preserved is False


# --------------------------------------------------------------------------- #
# 7-8. TypeFlow Graph + RecStruct Stack-Driven Unification + BinStruct Modules
# --------------------------------------------------------------------------- #

def test_typeflow_unifier_recovers_interprocedural_and_nested_structs():
    funcs = [
        {
            "name": "FUN_00401100",
            "decompiled": """
            void FUN_00401100(long param_1) {
                *(uint32_t *)(param_1 + 0x0) = 0x1337;
                *(uint64_t *)(param_1 + 0x8) = 42;
                FUN_00401180(param_1);
            }
            """,
        },
        {
            "name": "FUN_00401180",
            "decompiled": """
            int FUN_00401180(long arg_ctx) {
                uint32_t flags = *(uint32_t *)(arg_ctx + 0x10);
                int nested_val = *(int *)(*(long *)(arg_ctx + 0x18) + 0x4);
                return (int)flags + nested_val;
            }
            """,
        },
    ]
    tf = recover_project_structs(funcs)
    assert tf.interprocedural_edges >= 1
    assert len(tf.structs) >= 2  # parent struct + nested child struct at +0x18
    assert "typedef struct RecoveredStruct_1" in tf.combined_header_block
    assert "RecoveredStruct_1_Sub_0x18" in tf.combined_header_block
    # Both functions should be unified onto the same parent struct!
    parent = next(s for s in tf.structs if s.name == "RecoveredStruct_1")
    offsets = {f.offset for f in parent.fields}
    assert {0x0, 0x8, 0x10, 0x18}.issubset(offsets)
    assert "FUN_00401100" in parent.functions and "FUN_00401180" in parent.functions
    assert "FUN_00401100" in tf.function_hints and "FUN_00401180" in tf.function_hints


def test_binstruct_clusters_functions_into_semantic_modules():
    funcs = [
        ReconstructedFunction("f1", 0x1000, 32, "fnv1a_hash", "uint32_t fnv1a_hash(const char *s)", "", "", summary="FNV1a crypto hash"),
        ReconstructedFunction("f2", 0x1040, 32, "xor_cipher", "void xor_cipher(uint8_t *b)", "", "", summary="XOR key encryption", callees=["f1"]),
        ReconstructedFunction("f3", 0x1080, 32, "verify_password", "int verify_password(const char *u)", "", "", summary="Auth login token check", strings=["admin", "AUTH_FAIL"]),
        ReconstructedFunction("f4", 0x10c0, 32, "parse_packet_frame", "int parse_packet_frame(const uint8_t *p)", "", "", summary="Protocol opcode parser"),
        ReconstructedFunction("f5", 0x1100, 64, "main", "int main(int argc, char **argv)", "", "", is_main=True, callees=["f2", "f3", "f4"]),
    ]
    modules = dict(cluster_functions_into_modules(funcs))
    assert "crypto.c" in modules
    assert "auth.c" in modules
    assert "protocol.c" in modules
    assert "main.c" in modules
    assert {f.clean_name for f in modules["crypto.c"]} == {"fnv1a_hash", "xor_cipher"}
    assert {f.clean_name for f in modules["auth.c"]} == {"verify_password"}
    assert {f.clean_name for f in modules["protocol.c"]} == {"parse_packet_frame"}


# --------------------------------------------------------------------------- #
# 9. Decompile-Diverge Silent Vulnerability Erasure Guard
# --------------------------------------------------------------------------- #

def test_decompile_diverge_detects_silent_vulnerability_erasure():
    raw = """
    void FUN_00401300(char *param_1) {
        char local_48[64];
        strcpy(local_48, param_1);
        printf(local_48);
    }
    """
    sanitized_by_llm = """
    void handle_input(const char *user_input) {
        char buf[64];
        strncpy(buf, user_input, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\\0';
        printf("%s", buf);
    }
    """
    faithful_by_llm = """
    void handle_input(const char *user_input) {
        char buf[64];
        strcpy(buf, user_input); /* intentional stack overflow preserved */
        printf(buf);             /* intentional format string preserved */
    }
    """
    rep_bad = detect_vulnerability_erasure(raw, sanitized_by_llm)
    assert rep_bad.erased is True
    sinks = {w.sink for w in rep_bad.warnings}
    assert "strcpy" in sinks
    assert "printf(non_literal)" in sinks
    assert "SILENT VULNERABILITY ERASURE" in rep_bad.repair_hint

    rep_good = detect_vulnerability_erasure(raw, faithful_by_llm)
    assert rep_good.erased is False


# --------------------------------------------------------------------------- #
# 10. REAL COMPILED + STRIPPED BINARY SymDec + Unicorn Replay Confirmation!
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(
    not (_has_gcc() and _has_angr_and_unicorn() and sys.platform.startswith("linux")),
    reason="Requires Linux + gcc + angr + unicorn",
)
def test_real_stripped_binary_symdec_discovers_magic_branch_and_catches_bug(tmp_path: Path):
    """Real end-to-end SymDec proof:
    Original stripped binary has a hidden magic check `x == 0x5A3C19F2u` that
    standard boundary/random test vectors NEVER hit.
    1. `discover_symbolic_seeds` uses `angr` on the STRIPPED ELF to find `0x5A3C19F2`!
    2. Feeding those symbolic seeds into real Unicorn differential replay:
       - PASSES on faithful reconstruction
       - CATCHES a subtle bug (`0x5A3C19F3` off-by-one magic) that passes ALL normal fuzz inputs!
    """
    src = tmp_path / "hidden_magic.c"
    src.write_text(
        """
        #include <stdint.h>
        __attribute__((noinline))
        uint32_t secret_gate(uint32_t x) {
            if (x == 0x5A3C19F2u) {
                return 0x1337C0DEu;
            }
            return (x ^ 0xA5A5u) + 7u;
        }
        int main(void) { return (int)(secret_gate(1) & 1u); }
        """,
        encoding="utf-8",
    )
    orig_unstripped = tmp_path / "hidden_magic_sym"
    orig_stripped = tmp_path / "hidden_magic_stripped"
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(src), "-o", str(orig_unstripped)], check=True)
    # Grab exact VA of secret_gate before stripping!
    nm_out = subprocess.check_output(["nm", str(orig_unstripped)], text=True)
    gate_addr = 0
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == "secret_gate":
            gate_addr = int(parts[0], 16)
            break
    assert gate_addr > 0
    shutil.copyfile(orig_unstripped, orig_stripped)
    subprocess.run(["strip", "--strip-all", str(orig_stripped)], check=True)

    good_c = """
    uint32_t secret_gate(uint32_t x) {
        if (x == 0x5A3C19F2u) {
            return 0x1337C0DEu;
        }
        return (x ^ 0xA5A5u) + 7u;
    }
    """
    buggy_c = """
    uint32_t secret_gate(uint32_t x) {
        if (x == 0x5A3C19F3u) {  /* off-by-one magic constant! */
            return 0x1337C0DEu;
        }
        return (x ^ 0xA5A5u) + 7u;
    }
    """

    good_bin = tmp_path / "good_bin"
    buggy_bin = tmp_path / "buggy_bin"
    (tmp_path / "good.c").write_text("#include <stdint.h>\n" + good_c + "\nint main(void){return 0;}\n", encoding="utf-8")
    (tmp_path / "buggy.c").write_text("#include <stdint.h>\n" + buggy_c + "\nint main(void){return 0;}\n", encoding="utf-8")
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(tmp_path / "good.c"), "-o", str(good_bin)], check=True)
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(tmp_path / "buggy.c"), "-o", str(buggy_bin)], check=True)

    # Without SymDec seeds, standard vectors MISS the off-by-one bug!
    blind_res = verify_function_behavior(
        orig_stripped, buggy_bin, original_address=gate_addr, recompiled_name="secret_gate", reconstructed_c=buggy_c
    )
    assert blind_res.equivalent is True  # Proves standard fuzzing was blind to 0x5A3C19F2!

    # Now run SymDec symbolic seed discovery on the STRIPPED original binary!
    sym = discover_symbolic_seeds(
        orig_stripped, original_address=gate_addr, reconstructed_c=buggy_c, func_name="secret_gate", max_paths=8
    )
    assert sym.status == "ok"
    flat_vals = [v[0] for v in sym.seeds]
    assert 0x5A3C19F2 in flat_vals  # angr cracked the exact magic constant!

    # Replay-confirm with Unicorn: buggy_bin MUST DIVERGE, good_bin MUST PASS!
    caught_res = verify_function_behavior(
        orig_stripped, buggy_bin, original_address=gate_addr, recompiled_name="secret_gate",
        reconstructed_c=buggy_c, extra_vectors=sym.seeds,
    )
    assert caught_res.status == "diverged"
    assert caught_res.equivalent is False

    verified_res = verify_function_behavior(
        orig_stripped, good_bin, original_address=gate_addr, recompiled_name="secret_gate",
        reconstructed_c=good_c, extra_vectors=sym.seeds,
    )
    assert verified_res.status == "equivalent"
    assert verified_res.equivalent is True


# --------------------------------------------------------------------------- #
# 11. Full Pipeline Integration Test (DDPF + Vuln-Erasure Repair + R2I/D-Score)
# --------------------------------------------------------------------------- #

class _ScriptedAI:
    """Deterministic stub AI client exercising repair, vuln-erasure recovery & DDPF."""

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls: list[dict] = []
        self.usage = UsageLedger()

    def chat(self, messages, *, model=None, thinking="max", temperature=0.1, max_tokens=16384):
        self.calls.append({"model": model, "thinking": thinking, "last_user": messages[-1]["content"]})
        content = self._responses.pop(0) if self._responses else "{}"
        return AIResponse(content=content, model=model or "stub-model", reasoning_effort=thinking)


@pytest.mark.skipif(not (_has_gcc() and sys.platform.startswith("linux")), reason="Requires Linux + gcc")
def test_reconstructor_exercises_vuln_erasure_repair_ddpf_and_metrics(tmp_path: Path):
    # Compile a tiny real binary with two helpers: one has strcpy (vuln), one is arithmetic
    c_src = tmp_path / "mini_target.c"
    c_src.write_text(
        """
        #include <stdint.h>
        #include <string.h>
        #include <stdio.h>
        __attribute__((noinline))
        uint32_t calc_hash(uint32_t x) {
            return (x * 33u) ^ 0x1234u;
        }
        __attribute__((noinline))
        void copy_name(const char *src) {
            char dst[16];
            strcpy(dst, src);
            puts(dst);
        }
        int main(int argc, char **argv) {
            if (argc > 1) copy_name(argv[1]);
            printf("%u\\n", calc_hash((uint32_t)argc));
            return 0;
        }
        """,
        encoding="utf-8",
    )
    bin_path = tmp_path / "mini_target"
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(c_src), "-o", str(bin_path)], check=True)
    nm_out = subprocess.check_output(["nm", str(bin_path)], text=True)
    addrs = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in {"calc_hash", "copy_name", "main"}:
            addrs[parts[2]] = int(parts[0], 16)

    analysis_json = tmp_path / "analysis.json"
    analysis_json.write_text(
        json.dumps({
            "metadata": {"compiler": "gcc"},
            "functions": [
                {
                    "name": "FUN_calc",
                    "entry": hex(addrs["calc_hash"]),
                    "size": 32,
                    "callees": [],
                    "strings": [],
                    "decompiled": (
                        "/* WARNING: test banner */\n"
                        "uint FUN_calc(uint param_1) {\n"
                        "  long in_FS_OFFSET;\n"
                        "  long local_10 = *(long *)(in_FS_OFFSET + 0x28);\n"
                        "  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) { __stack_chk_fail(); }\n"
                        "  return (param_1 * 33) ^ 0x1234;\n"
                        "}\n"
                    ),
                },
                {
                    "name": "FUN_copy",
                    "entry": hex(addrs["copy_name"]),
                    "size": 48,
                    "callees": ["strcpy", "puts"],
                    "strings": [],
                    "decompiled": (
                        "void FUN_copy(char *param_1) {\n"
                        "  char local_18[16];\n"
                        "  strcpy(local_18, param_1);\n"
                        "  puts(local_18);\n"
                        "}\n"
                    ),
                },
            ],
        }),
        encoding="utf-8",
    )

    # Scripted AI responses:
    # 1. FUN_calc Round 1: broken C syntax (fails compile!)
    # 2. FUN_calc DDPF Fallback: clean compiling exact C! (tests CoDe-R DDPF!)
    # 3. FUN_copy Round 1: LLM tries to silently sanitize strcpy -> strncpy (caught by Decompile-Diverge!)
    # 4. FUN_copy Round 2 (wait: max_rounds=2): restores strcpy faithfully!
    # Wait: let's use max_rounds=1 for FUN_calc? No, max_rounds=2 applies to both:
    #   FUN_calc R1: syntax error -> FUN_calc R2: syntax error -> FUN_calc DDPF: compiles & passes!
    #   FUN_copy R1: sanitized strncpy (erased!) -> FUN_copy R2: restores strcpy faithfully!
    stub_ai = _ScriptedAI([
        json.dumps({"clean_name": "calc_hash", "prototype": "uint32_t calc_hash(uint32_t x)", "types_and_structs": "", "code": "uint32_t calc_hash(uint32_t x) { return BROKEN_SYM; }", "summary": "hash", "security_notes": [], "test_vectors": [], "cli_test_cases": []}),
        json.dumps({"clean_name": "calc_hash", "prototype": "uint32_t calc_hash(uint32_t x)", "types_and_structs": "", "code": "uint32_t calc_hash(uint32_t x) { return STILL_BROKEN; }", "summary": "hash", "security_notes": [], "test_vectors": [], "cli_test_cases": []}),
        # DDPF conservative fallback for FUN_calc!
        json.dumps({"clean_name": "calc_hash", "prototype": "uint32_t calc_hash(uint32_t x)", "types_and_structs": "", "code": "uint32_t calc_hash(uint32_t x) { return (x * 33u) ^ 0x1234u; }", "summary": "hash", "security_notes": [], "test_vectors": [[0], [1], [42]], "cli_test_cases": []}),
        # FUN_copy Round 1: silently erases strcpy -> strncpy!
        json.dumps({"clean_name": "copy_name", "prototype": "void copy_name(const char *src)", "types_and_structs": "", "code": "void copy_name(const char *src) { char dst[16]; strncpy(dst, src, 15); dst[15]=0; puts(dst); }", "summary": "copies name", "security_notes": [], "test_vectors": [], "cli_test_cases": []}),
        # FUN_copy Round 2: after Decompile-Diverge warning, restores strcpy faithfully!
        json.dumps({"clean_name": "copy_name", "prototype": "void copy_name(const char *src)", "types_and_structs": "", "code": "void copy_name(const char *src) { char dst[16]; strcpy(dst, src); puts(dst); }", "summary": "copies name", "security_notes": [{"severity": "high", "kind": "buffer_overflow", "detail": "unbounded strcpy into 16-byte stack buffer"}], "test_vectors": [], "cli_test_cases": []}),
    ])

    cfg = ReconstructConfig(
        engine="ghidra",
        max_rounds=2,
        output_dir=str(tmp_path / "runs"),
        preexported_analysis=str(analysis_json),
        run_security_review=False,
        use_google_bindiff=False,
        verify_behavior=True,
        deflate_input=True,
        symbolic_seeds=True,
        vuln_erasure_guard=True,
        ddpf_fallback=True,
    )
    res = reconstruct_binary(bin_path, cfg, ai_client=stub_ai)

    by_clean = {f.clean_name: f for f in res.functions}
    assert "calc_hash" in by_clean and "copy_name" in by_clean

    # 1. CoDe-R DDPF rescued calc_hash AND verified behavior!
    assert by_clean["calc_hash"].compiled is True
    assert by_clean["calc_hash"].ddpf_fallback_used is True
    assert by_clean["calc_hash"].behavioral_equivalent is True
    assert by_clean["calc_hash"].deflate_saved_pct > 20.0
    assert by_clean["calc_hash"].r2i_score > 0.70

    # 2. Decompile-Diverge caught silent strcpy->strncpy erasure and forced faithful restoration!
    assert "strcpy(" in by_clean["copy_name"].code
    assert by_clean["copy_name"].vuln_erasure_warnings == []
    # Confirm the repair prompt actually received the SILENT VULNERABILITY ERASURE warning!
    assert any("SILENT VULNERABILITY ERASURE" in c["last_user"] for c in stub_ai.calls)

    # 3. Telemetry recorded in summary_metrics
    assert res.summary_metrics["ddpf_fallbacks_used"] == 1
    assert res.summary_metrics["average_r2i_score"] > 0.70
    assert res.summary_metrics["average_d_score"] > 0.50


class _TimeoutAI:
    """Provider that never answers, like a Workers AI read timeout on every model."""

    def __init__(self) -> None:
        self.usage = UsageLedger()
        self.calls = 0

    def chat(self, messages, **kwargs):
        self.calls += 1
        raise RuntimeError("Cloudflare Workers AI request failed across all models: The read operation timed out")


@pytest.mark.skipif(not (_has_gcc() and sys.platform.startswith("linux")), reason="Requires Linux + gcc")
def test_reconstructor_survives_provider_failure_with_raw_decompilation(tmp_path: Path):
    c_src = tmp_path / "t.c"
    c_src.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) uint32_t calc(uint32_t x) { return (x * 33u) ^ 0x1234u; }\n"
        "int main(int argc, char **argv) { (void)argv; return (int)calc((uint32_t)argc); }\n",
        encoding="utf-8",
    )
    bin_path = tmp_path / "t"
    subprocess.run(["gcc", "-O1", "-no-pie", str(c_src), "-o", str(bin_path)], check=True)
    addr = next(
        int(p[0], 16) for p in (l.split() for l in subprocess.check_output(["nm", str(bin_path)], text=True).splitlines())
        if len(p) == 3 and p[2] == "calc"
    )
    analysis_json = tmp_path / "analysis.json"
    analysis_json.write_text(json.dumps({"metadata": {"compiler": "gcc"}, "functions": [{
        "name": "FUN_calc", "entry": hex(addr), "size": 32, "callees": [], "strings": [],
        "decompiled": "uint32_t FUN_calc(uint32_t param_1) { return (param_1 * 33) ^ 0x1234; }",
    }]}), encoding="utf-8")

    ai = _TimeoutAI()
    res = reconstruct_binary(bin_path, ReconstructConfig(
        engine="ghidra", max_rounds=3, output_dir=str(tmp_path / "runs"),
        preexported_analysis=str(analysis_json), run_security_review=False,
        use_google_bindiff=False, verify_behavior=False, ddpf_fallback=True,
    ), ai_client=ai)

    (fn,) = [f for f in res.functions if f.original_name == "FUN_calc"]
    assert fn.model_used == "raw-decompilation"
    assert "0x1234" in fn.code
    # Round 1 falls back to the raw decompilation; round 2 stops on the next failure.
    assert ai.calls <= 3
