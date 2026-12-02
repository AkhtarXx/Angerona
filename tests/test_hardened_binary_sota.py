"""Comprehensive unit + real-binary tests for hardened, encrypted, obfuscated & stripped production binary modules.

Tests every Track A, B, and C algorithm against real Z3 proofs, real Unicorn CPU
emulation, real GCC-compiled stripped/encrypted/flattened ELFs, and spec-exact
PE64/Mach-O/Go/Rust binary fixtures.
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from src.analysis.cf_mba_simplifier import (
    gamba_simplify_mba,
    simba_simplify_linear_mba,
    verify_mba_equivalence,
)
from src.analysis.hardened_deobf import (
    almond_obfuscation_triage,
    check_predicate_opacity_z3,
    compute_blazytko_cff_score,
    prune_opaque_predicates,
    unflatten_cff_c,
    unfold_vpc_vm_bytecode,
)
from src.analysis.packed_crypto_analyzer import (
    api_micro_execute_trampoline,
    detect_crypto_loops_and_keys,
    diff_evasion_traces,
    emulate_decrypt_strings_unicorn,
    packgenome_synthesize_yara,
    packhero_entry_graph_signature,
    rank_string_decoders_floss,
    scan_anti_analysis_patterns,
    unicorn_wx_oep_hunt,
)
from src.analysis.prod_binary_recovery import (
    recover_go_metadata,
    recover_macho_runtime_metadata,
    recover_rust_metadata,
    recover_unwind_metadata,
    strip_arm64e_pac,
)


def _has_gcc_and_unicorn() -> bool:
    if shutil.which("gcc") is None or not sys.platform.startswith("linux"):
        return False
    try:
        import unicorn  # noqa: F401
        return True
    except Exception:
        return False


def _has_z3() -> bool:
    try:
        import z3  # noqa: F401
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# 1. SiMBA + GAMBA + MSiMBA Algebraic Truth-Table MBA Solver
# --------------------------------------------------------------------------- #

def test_simba_and_gamba_solve_arbitrary_linear_semilinear_and_nonlinear_mbas():
    # Monster 3-var linear MBA (far beyond any regex!) == x + z
    monster = "3 * (x | y) - 2 * (x & y) - (x ^ y) + (y ^ z) + 2 * (y & z) - x - 2 * y + 2 * x - y"
    # Wait: simplify: 3(x|y)-2(x&y)-(x^y) = 3(x+y-x&y)-2(x&y)-(x+y-2x&y) = 2x+2y-3(x&y)... let's pick exact identity:
    # Identity: (x | y) + (x & y) - y + (y ^ z) + 2*(y & z) - y == x + z!
    exact_3var = "(x | y) + (x & y) + (y ^ z) + 2 * (y & z) - 2 * y"
    s3, m3 = simba_simplify_linear_mba(exact_3var)
    assert s3 == "(x + z)"
    assert m3.startswith("simba_")

    # Hard 2-var linear MBA: -2 * (~(x & y)) + 2 * (~x) + 2 * (~y) + (x ^ y) + 2 == x + y!
    # Check at (0,0): -2(-1)+2(-1)+2(-1)+0+2 = 2-2-2+2=0
    # Check at (1,0): -2(-1)+2(-2)+2(-1)+1+2 = 2-4-2+3=-1? Wait: ~(x&y) = -(x&y)-1, ~x=-x-1, ~y=-y-1:
    # 2*(x&y) + (x^y) = -2*(~(x&y)) - 2 + (x^y) == x + y!
    hard_2var = "-2 * (~(x & y)) - 2 + (x ^ y)"
    s2, m2 = simba_simplify_linear_mba(hard_2var)
    assert s2 == "(x + y)"
    assert m2.startswith("simba_")

    # MSiMBA semi-linear (masked constant subtrees): ((x & 0xff) ^ (y & 0xff)) + 2 * ((x & 0xff) & (y & 0xff))
    semi_lin = "((x & 255) ^ (y & 255)) + 2 * ((x & 255) & (y & 255))"
    sg, mg = gamba_simplify_mba(semi_lin)
    assert mg.startswith("gamba_")
    ok, _ = verify_mba_equivalence(semi_lin, sg)
    assert ok is True
    assert len(sg) < len(semi_lin)

    # GAMBA non-linear polynomial MBA: ((x * y) ^ z) + 2 * ((x * y) & z) == (x * y) + z
    nonlin = "((x * y) ^ z) + 2 * ((x * y) & z)"
    sn, mn = gamba_simplify_mba(nonlin)
    assert mn.startswith("gamba_")
    assert "x * y" in sn and "+" in sn and "^" not in sn


# --------------------------------------------------------------------------- #
# 2. ALMOND Triage + Blazytko CFF + CaDeCFF Un-Flattener + Z3 Opaque + Pushan VM
# --------------------------------------------------------------------------- #

def test_almond_blazytko_cff_unflattener_and_pushan_vm():
    # Dominator-centrality CFF detection on a flattened CFG graph
    nodes = ["entry", "disp", "b1", "b2", "b3", "b4", "exit"]
    edges = [
        ("entry", "disp"),
        ("disp", "b1"), ("disp", "b2"), ("disp", "b3"), ("disp", "b4"), ("disp", "exit"),
        ("b1", "disp"), ("b2", "disp"), ("b3", "disp"), ("b4", "disp"),
    ]
    score, disp = compute_blazytko_cff_score(nodes, edges, entry="entry")
    assert score >= 0.70 and disp == "disp"

    # CaDeCFF / TSE '26 CFF switch-loop un-flattener (including XOR-encoded state update!)
    flattened_c = """
    int cff_compute(int x) {
        int acc = 1;
        unsigned int state = 0x10;
        while (state != 0x99) {
            switch (state) {
                case 0x10:
                    acc = x + 5;
                    state = (x > 10) ? 0x20 : 0x30;
                    break;
                case 0x20:
                    acc = acc * 2;
                    state = state ^ 0x60;
                    break;
                case 0x30:
                    acc = acc + 7;
                    state = 0x40;
                    break;
                case 0x40:
                    return acc;
            }
        }
        return acc;
    }
    """
    triage = almond_obfuscation_triage(decompiled=flattened_c)
    assert triage.cff_detected is True
    assert "control_flow_flattening" in triage.techniques_suspected

    res = unflatten_cff_c(flattened_c)
    assert res.unflattened is True
    assert res.state_var == "state"
    assert res.removed_dispatcher is True
    assert "switch (" not in res.clean_c
    assert "if (x > 10)" in res.clean_c
    # Verify XOR-encoded state update `0x20 ^ 0x60 == 0x40` was resolved to return block 0x40!
    assert (0x20, 0x40, "uncond") in res.recovered_edges

    # Pushan VPC-sensitive constraint-free VM bytecode unfolding
    # Bytecode: 0:PUSH 5 (2B), 2:JZ -> 7 (2B), 4:XOR 1 (2B), 6:HALT (1B), 7:ADD 2 (2B), 9:HALT (1B)
    bc = bytes([0x01, 5, 0x04, 7, 0x02, 1, 0xFF, 0x03, 2, 0xFF])
    handlers = {0x01: ("PUSH_IMM", 1), 0x02: ("XOR", 1), 0x03: ("ADD", 1), 0x04: ("JZ", 1), 0xFF: ("HALT", 0)}
    vm = unfold_vpc_vm_bytecode(bc, handlers, start_vpc=0)
    assert len(vm.instructions) == 6
    assert (2, 7) in vm.cfg_edges and (2, 4) in vm.cfg_edges  # both branch target & fallthrough unfolded!


@pytest.mark.skipif(not _has_z3(), reason="Requires z3-solver")
def test_z3_backward_bounded_opaque_predicate_pruning():
    # Classic number-theory opaque predicate: x*(x+1) is ALWAYS even!
    v_true, m1 = check_predicate_opacity_z3("((x * (x + 1)) & 1) == 0")
    assert v_true == "ALWAYS_TRUE" and m1 == "z3_backward_dse_proven"

    # MBA-wrapped opaque predicate: ((x | y) - (x & y)) != (x ^ y) is ALWAYS_FALSE!
    v_false, m2 = check_predicate_opacity_z3("((x | y) - (x & y)) != (x ^ y)")
    assert v_false == "ALWAYS_FALSE" and m2 == "z3_backward_dse_proven"

    # Real non-opaque predicate MUST remain FEASIBLE_BOTH!
    v_real, _ = check_predicate_opacity_z3("x > 42")
    assert v_real == "FEASIBLE_BOTH"

    obf_fn = """
    int fn(uint32_t x, uint32_t y) {
        uint32_t t = (x * (x + 1));
        if ((t & 1) == 0) {
            return x + y;
        }
        return -1;
    }
    """
    cleaned, hits = prune_opaque_predicates(obf_fn)
    assert len(hits) == 1 and hits[0].verdict == "ALWAYS_TRUE"
    assert "OPAQUE ALWAYS_TRUE" in cleaned


# --------------------------------------------------------------------------- #
# 3. REAL Self-Decrypting Machine Code W^X OEP, API-Xray, FLOSS Encrypted String ELF
# --------------------------------------------------------------------------- #

def test_crypto_loops_anti_analysis_trace_diff_and_packhero_packgenome():
    # Constant-independent ARX crypto + CREBench weak_prng_seeded key exposure!
    funcs = [
        {
            "name": "FUN_arx",
            "decompiled": """
            void FUN_arx(uint32_t *v, uint32_t *k) {
                srand(12345);
                uint32_t s = 0;
                for (int i = 0; i < 32; i++) {
                    v[0] += ((v[1] << 4) | (v[1] >> 28)) ^ (v[1] + s) ^ k[s & 3];
                    v[1] += ((v[0] << 5) | (v[0] >> 27)) ^ (v[0] + s) ^ k[(s >> 11) & 3];
                    s += rand();
                }
            }
            """,
        }
    ]
    c_hits = detect_crypto_loops_and_keys(funcs)
    assert len(c_hits) == 1
    assert c_hits[0].primitive_family == "arx_cipher"
    assert c_hits[0].const_independent is True
    assert c_hits[0].key_exposure_mode == "weak_prng_seeded"

    # Anti-analysis scanner + ETRI/Hanyang differential trace divergence locator
    anti = scan_anti_analysis_patterns(
        disasm="rdtsc\nmov rbx, rax\nmov eax, 101\nsyscall\nrdtsc\nsub rax, rbx\n",
        decompiled="if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) exit(1);",
        function_name="check_env",
    )
    cats = {a.category for a in anti}
    assert "timing_check" in cats and "anti_debug" in cats

    diff = diff_evasion_traces([0x401000, 0x401010, 0x401020, 0x401040], [0x401000, 0x401010, 0x401020, 0x401099])
    assert diff["diverged"] is True
    assert diff["evasion_branch_va"] == "0x401020"
    assert diff["debugged_target_va"] == "0x401099"

    # PackHero WL graph signature (isomorphic graphs -> identical fingerprint!) + PackGenome YARA
    sig1 = packhero_entry_graph_signature(["a", "b", "c"], [("a", "b"), ("b", "b"), ("b", "c")])
    sig2 = packhero_entry_graph_signature(["n1", "n2", "n3"], [("n1", "n2"), ("n2", "n2"), ("n2", "n3")])
    assert sig1 == sig2 and len(sig1) == 32
    yara_rule = packgenome_synthesize_yara("DemoPack", [b"\x30\x04\x0f\x48\xff\xc1", b"\xff\xe2\x90\x90"])
    assert "rule PackGenome_DemoPack" in yara_rule and "$gene_0" in yara_rule


@pytest.mark.skipif(not _has_gcc_and_unicorn(), reason="Requires Linux + gcc + unicorn")
def test_real_wx_oep_hunt_api_xray_and_stripped_encrypted_string_decryption(tmp_path: Path):
    # 1. REAL x86-64 self-decrypting stub: writes `mov eax, 0x42; ret` (`b8 42 00 00 00 c3`) to 0x402000 & jumps!
    #    mov rdi, 0x402000             : 48 bf 00 20 40 00 00 00 00 00
    #    mov rax, 0x9090c300000042b8   : 48 b8 b8 42 00 00 00 c3 90 90
    #    mov [rdi], rax                : 48 89 07
    #    jmp rdi                       : ff e7
    unpack_stub = (
        b"\x48\xbf" + struct.pack("<Q", 0x402000)
        + b"\x48\xb8" + b"\xb8\x42\x00\x00\x00\xc3\x90\x90"
        + b"\x48\x89\x07"
        + b"\xff\xe7"
    )
    wx_res = unicorn_wx_oep_hunt(unpack_stub, base_addr=0x400000)
    assert wx_res.status == "unpacked"
    assert wx_res.final_oep == 0x402000
    assert wx_res.dumped_bytes.startswith(b"\xb8\x42\x00\x00\x00\xc3")

    # 2. REAL API-Xray trampoline micro-execution: computes obfuscated target `0x77001000` via XOR & jumps!
    #    mov rax, (0x77001000 ^ 0x12345678) ; xor rax, 0x12345678 ; jmp rax
    tramp = (
        b"\x48\xb8" + struct.pack("<Q", 0x77001000 ^ 0x12345678)
        + b"\x48\x35" + struct.pack("<I", 0x12345678)
        + b"\xff\xe0"
    )
    api_res = api_micro_execute_trampoline(
        tramp, base_addr=0x400000, callsite_va=0x400000, export_stubs={0x77001000: ("kernel32.dll", "VirtualAlloc")}
    )
    assert api_res.resolved is True
    assert api_res.module == "kernel32.dll" and api_res.symbol == "VirtualAlloc"

    # 3. REAL STRIPPED ELF BINARY WITH ENCRYPTED SECRET STRING (invisible to `strings`!)
    secret_plain = b"TOP_SECRET_ENDPOINT_2026"
    xor_key = 0x5A
    enc_bytes = ", ".join(str(b ^ xor_key) for b in secret_plain)
    enc_c = tmp_path / "encrypted_strings.c"
    enc_c.write_text(
        f"""
        #include <stdint.h>
        #include <stddef.h>
        static const uint8_t ENC_BLOB[{len(secret_plain)}] = {{ {enc_bytes} }};
        __attribute__((noinline))
        void decrypt_endpoint(char *out) {{
            for (size_t i = 0; i < {len(secret_plain)}; i++) {{
                out[i] = (char)(ENC_BLOB[i] ^ {xor_key}u);
            }}
            out[{len(secret_plain)}] = '\\0';
        }}
        int main(void) {{
            char buf[64];
            decrypt_endpoint(buf);
            return buf[0];
        }}
        """,
        encoding="utf-8",
    )
    sym_bin = tmp_path / "enc_sym"
    strip_bin = tmp_path / "enc_stripped"
    subprocess.run(["gcc", "-O1", "-fno-stack-protector", "-no-pie", str(enc_c), "-o", str(sym_bin)], check=True)
    nm = subprocess.check_output(["nm", str(sym_bin)], text=True)
    dec_va = next(int(l.split()[0], 16) for l in nm.splitlines() if len(l.split()) == 3 and l.split()[2] == "decrypt_endpoint")
    shutil.copyfile(sym_bin, strip_bin)
    subprocess.run(["strip", "--strip-all", str(strip_bin)], check=True)

    # Confirm the plaintext string does NOT exist anywhere in the stripped binary on disk!
    assert secret_plain not in strip_bin.read_bytes()

    # FLOSS/Edie ranker + Unicorn pre/post memory diff MUST recover the exact hidden plaintext!
    ranked = rank_string_decoders_floss([
        {"name": "FUN_dec", "address": dec_va, "caller_count": 4, "decompiled": "for (i=0;i<24;i++) { out[i] = ENC[i] ^ 0x5a; }"},
        {"name": "FUN_noop", "address": 0x401000, "caller_count": 1, "decompiled": "return x + 1;"},
    ])
    assert ranked and ranked[0].name == "FUN_dec"
    decrypted = emulate_decrypt_strings_unicorn(strip_bin, func_address=dec_va, arg_buffers=[b"\x00" * 48])
    assert "TOP_SECRET_ENDPOINT_2026" in decrypted


# --------------------------------------------------------------------------- #
# 4. Production Stripped Binary Metadata: Go, Rust, ELF .eh_frame, PE .pdata, Mach-O
# --------------------------------------------------------------------------- #

def test_go_rust_pe_pdata_and_macho_metadata_recovery(tmp_path: Path):
    # A. Spec-faithful Go 1.20+ `.gopclntab` binary fixture (`0xfffffff1` magic)
    fn_names = b"main.decryptVault\x00runtime.gcBgMarkWorker\x00"
    files_blob = b"/app/cmd/vault/main.go\x00"
    fn_name_off = 0x80
    filetab_off = 0xC0
    pcln_off = 0x100
    text_start = 0x401000
    # Build pcHeader (8 + 8*8 = 72 bytes)
    hdr = struct.pack("<IBBBB", 0xFFFFFFF1, 0, 0, 1, 8) + struct.pack(
        "<8Q", 2, 1, text_start, fn_name_off, 0, filetab_off, 0, pcln_off
    )
    buf = bytearray(0x200)
    buf[0 : len(hdr)] = hdr
    buf[fn_name_off : fn_name_off + len(fn_names)] = fn_names
    buf[filetab_off : filetab_off + len(files_blob)] = files_blob
    # functab at pcln_off: 2 entries of (entryoff, funcoff), then _func records at pcln_off + 0x20, + 0x30
    struct.pack_into("<II", buf, pcln_off + 0, 0x100, 0x20)
    struct.pack_into("<II", buf, pcln_off + 8, 0x200, 0x30)
    struct.pack_into("<Ii", buf, pcln_off + 0x20, 0x100, 0)                      # "main.decryptVault"
    struct.pack_into("<Ii", buf, pcln_off + 0x30, 0x200, len("main.decryptVault") + 1)  # "runtime.gcBgMarkWorker"
    go_bin = tmp_path / "stripped_go.bin"
    go_bin.write_bytes(b"go1.23.4\x00path\tgithub.com/acme/vault\n" + bytes(buf))

    go_rep = recover_go_metadata(go_bin)
    assert go_rep.is_go_binary is True
    assert go_rep.pclntab_version == "go1.20+"
    assert go_rep.go_version == "go1.23.4"
    assert go_rep.total_functions == 2
    assert go_rep.runtime_filtered_count == 1
    assert len(go_rep.user_functions) == 1 and go_rep.user_functions[0].name == "main.decryptVault"
    assert "/app/cmd/vault/main.go" in go_rep.source_files

    # B. Rust stripped `.rodata` panic/crate attribution + Ruby `unsafe` hotspot
    rust_bin = tmp_path / "stripped_rust.bin"
    rust_bin.write_bytes(
        b"\x00rustc/07dca489ac2d933c78d3c5158e3f43beefeb02ce\x00"
        b"/home/ci/.cargo/registry/src/index.crates.io-6f17d22bba15001f/ring-0.17.8/src/aead/aes_gcm.rs\x00"
        b"src/crypto_vault.rs\x00core::panicking::panic\x00"
    )
    rust_rep = recover_rust_metadata(
        rust_bin,
        functions=[{"name": "FUN_unsafe", "decompiled": "void FUN_unsafe(long p) { *(uint64_t *)(p + 0x10) = 1; memcpy(p, src, 8); }"}],
    )
    assert rust_rep.is_rust_binary is True
    assert "ring-0.17.8" in rust_rep.crates
    assert "src/crypto_vault.rs" in rust_rep.panic_source_files
    assert len(rust_rep.unsafe_hotspots) == 1

    # C. Minimal valid PE64 binary with `.pdata` RUNTIME_FUNCTION + UNWIND_INFO
    pe = bytearray(0x600)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 0x80 + 6, 1)    # NumberOfSections = 1
    struct.pack_into("<H", pe, 0x80 + 20, 0xF0)  # SizeOfOptionalHeader = 240
    opt = 0x80 + 24
    struct.pack_into("<H", pe, opt, 0x20B)     # PE32+
    struct.pack_into("<Q", pe, opt + 24, 0x140000000)  # ImageBase
    # Exception directory (index 3) at opt + 112 + 3*8 -> RVA 0x2000, size 24 (2 RUNTIME_FUNCTIONs)
    struct.pack_into("<II", pe, opt + 112 + 24, 0x2000, 24)
    # Section header at opt + 0xF0: .pdata maps RVA 0x2000 -> file offset 0x300
    sec = opt + 0xF0
    pe[sec : sec + 6] = b".pdata"
    struct.pack_into("<IIII", pe, sec + 8, 0x200, 0x2000, 0x200, 0x300)
    # Two RUNTIME_FUNCTION entries at file offset 0x300 + UNWIND_INFO at RVA 0x2080 (file 0x380)
    struct.pack_into("<III", pe, 0x300, 0x1000, 0x1080, 0x2080)
    struct.pack_into("<III", pe, 0x30C, 0x1090, 0x1140, 0x2080)
    pe[0x380] = (1 << 3) | 1  # version=1, UNW_FLAG_EHANDLER
    pe[0x381] = 12            # prolog_size = 12
    pe_bin = tmp_path / "stripped_pe64.exe"
    pe_bin.write_bytes(bytes(pe))
    uw = recover_unwind_metadata(pe_bin)
    assert uw.format == "pe"
    assert len(uw.function_ranges) == 2
    assert uw.function_ranges[0].start_va == 0x140001000
    assert uw.function_ranges[0].prolog_size == 12
    assert uw.function_ranges[0].has_exception_handler is True

    # D. Pure-Python Mach-O 64-bit ARM64e ObjC + Swift 5+ runtime metadata + PAC stripping
    assert strip_arm64e_pac(0xA480000100004000) == 0x0000000100004000
    macho = bytearray(0x400)
    # MH_MAGIC_64, CPU_TYPE_ARM64 (0x0100000C), CPU_SUBTYPE_ARM64E (2), MH_EXECUTE, ncmds=1
    struct.pack_into("<IIIIIIII", macho, 0, 0xFEEDFACF, 0x0100000C, 2, 2, 1, 72 + 3 * 80, 0, 0)
    # LC_SEGMENT_64 (0x19) with 3 sections: __objc_methname, __swift5_types, __swift5_reflstr
    lc = 32
    struct.pack_into("<II", macho, lc, 0x19, 72 + 3 * 80)
    struct.pack_into("<I", macho, lc + 64, 3)
    sel_bytes = b"authenticateUser:\x00decryptPayload:\x00"
    refl_bytes = b"sessionToken\x00encryptionKey\x00"
    macho[0x280 : 0x280 + len(sel_bytes)] = sel_bytes
    macho[0x300 : 0x300 + len(refl_bytes)] = refl_bytes
    # Section 0: __objc_methname
    s0 = lc + 72
    macho[s0 : s0 + 15] = b"__objc_methname"
    struct.pack_into("<QQI", macho, s0 + 32, 0x10000280, len(sel_bytes), 0x280)
    # Section 1: __swift5_types (3 relative 32-bit descriptors = 12 bytes)
    s1 = s0 + 80
    macho[s1 : s1 + 14] = b"__swift5_types"
    struct.pack_into("<QQI", macho, s1 + 32, 0x100002C0, 12, 0x2C0)
    # Section 2: __swift5_reflstr
    s2 = s1 + 80
    macho[s2 : s2 + 16] = b"__swift5_reflstr"
    struct.pack_into("<QQI", macho, s2 + 32, 0x10000300, len(refl_bytes), 0x300)
    macho_bin = tmp_path / "stripped_ios.macho"
    macho_bin.write_bytes(bytes(macho))

    mo = recover_macho_runtime_metadata(macho_bin)
    assert mo.is_macho is True
    assert mo.is_arm64e_pac is True
    assert "authenticateUser:" in mo.objc_selectors
    assert mo.swift_type_descriptor_count == 3
    assert "encryptionKey" in mo.swift_reflection_strings


@pytest.mark.skipif(not (shutil.which("gcc") and sys.platform.startswith("linux")), reason="Requires Linux + gcc")
def test_real_stripped_o3_omit_fp_elf_eh_frame_unwind_recovery(tmp_path: Path):
    """Real stripped `-O3 -fomit-frame-pointer` ELF binary: `.eh_frame` recovers exact function bounds!"""
    src = tmp_path / "o3_stripped.c"
    src.write_text(
        """
        #include <stdint.h>
        __attribute__((noinline)) uint32_t fn_a(uint32_t x) { return (x * 17u) ^ 0x55u; }
        __attribute__((noinline)) uint32_t fn_b(uint32_t x, uint32_t y) { return fn_a(x) + y; }
        int main(int argc, char **argv) { (void)argv; return (int)(fn_b((uint32_t)argc, 9u) & 0x7fu); }
        """,
        encoding="utf-8",
    )
    b = tmp_path / "o3_bin"
    subprocess.run(["gcc", "-O3", "-fomit-frame-pointer", str(src), "-o", str(b)], check=True)
    subprocess.run(["strip", "--strip-all", str(b)], check=True)

    uw = recover_unwind_metadata(b)
    assert uw.format == "elf"
    assert len(uw.function_ranges) >= 3
    assert all(r.source == "elf_eh_frame" and r.end_va > r.start_va for r in uw.function_ranges)
