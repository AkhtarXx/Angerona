"""Track 1 regression & feature tests: clean-code decompile prep, CFG/MBA brace safety,
reconstructor fast-fail gates & trust-badge integrity, compiler matcher Rust/cross-target
fixes, and non-polymorphic C++ class recovery.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from src.agents.cloudflare_ai import AIResponse, UsageLedger
from src.analysis import compiler_matcher, reconstructor
from src.analysis.cf_mba_simplifier import (
    bounded_comb_gotos,
    run_cf_mba_simplification,
    verify_mba_equivalence,
)
from src.analysis.compiler_matcher import (
    BuildCandidate,
    CompileOutcome,
    DetectedBuildProfile,
    candidate_profiles,
    detect_build_profile,
)
from src.analysis.decompile_prep import (
    _brace_balance_stats,
    compute_r2i_readability,
    deflate_decompiled_c,
)
from src.analysis.packing_detect import PackingReport
from src.analysis.reconstructor import (
    ReconstructConfig,
    compute_trust_badge,
    detect_main_function_name,
    reconstruct_binary,
)
from src.analysis.structdiff import FunctionDiffResult
from src.models.analysis_graph import AnalysisGraph
from src.models.cpp_recovery import CppRecoveryAgent


# =============================================================================
# Helpers for synthetic binaries
# =============================================================================

def _minimal_elf64(extra: bytes = b"", *, e_machine: int = 62, e_type: int = 3) -> bytes:
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1
    struct.pack_into("<HHI", hdr, 16, e_type, e_machine, 1)
    return bytes(hdr) + extra


def _minimal_pe64(extra: bytes = b"", *, machine: int = 0x8664) -> bytes:
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, machine)
    return bytes(buf) + extra


def _minimal_macho64(extra: bytes = b"", *, cputype: int = 0x0100000C) -> bytes:
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, 0, 0, 0, 0)
    return hdr + extra


# =============================================================================
# 1. decompile_prep.py & cf_mba_simplifier.py (T1.1 & T1.2)
# =============================================================================

_MULTIARCH_FUN_00101A56_FIXTURE = """\
/* WARNING: Function: __x86_return_thunk replaced with injection */
undefined4 FUN_00101a56(long param_1)
{
  char cVar1;
  undefined4 uVar2;
  undefined4 uVar4;
  long in_FS_OFFSET;
  uint local_30;
  byte local_25;
  undefined4 local_24;
  long local_20;

  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar2 = FUN_00101574(param_1, *(undefined4 *)(param_1 + 0x33), &local_25, 5);
  uVar4 = uVar2;
  if ((char)uVar2 == '\\0') {
    *(undefined1 *)(param_1 + 0x30) = 1;
    goto LAB_00101abc;
  }
  switch (local_25) {
  case 0x10:
    uVar4 = 1;
    goto LAB_00101abc;
  case 0x70:
    *(undefined4 *)(param_1 + 0x33) = local_24;
    goto LAB_00101abc;
  case 0x71:
    if ((*(byte *)(param_1 + 0x32) & 1) != 0) {
      *(undefined4 *)(param_1 + 0x33) = local_24;
      goto LAB_00101abc;
    }
    break;
  case 0x80:
    cVar1 = FUN_00101731(param_1, &local_30);
    if (cVar1 == '\\0') {
      *(undefined1 *)(param_1 + 0x30) = 1;
      uVar4 = 0;
      goto LAB_00101abc;
    }
    break;
  }
  *(int *)(param_1 + 0x33) = *(int *)(param_1 + 0x33) + 5;
  uVar4 = uVar2;
LAB_00101abc:
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar4;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}
"""


def test_gcc_inverted_canary_multiarch_regression_balanced_and_no_undeclared_fs_offset():
    """Reproduces Google CTF 2025 `multiarch` `FUN_00101a56` (+19 unclosed braces bug)."""
    raw_o, raw_c, raw_ok = _brace_balance_stats(_MULTIARCH_FUN_00101A56_FIXTURE)
    assert raw_o == raw_c and raw_ok

    deflated = deflate_decompiled_c(_MULTIARCH_FUN_00101A56_FIXTURE)
    assert "in_FS_OFFSET" not in deflated.code
    assert "__stack_chk_fail" not in deflated.code
    assert "local_20" not in deflated.code
    assert "return uVar4;" in deflated.code
    assert deflated.removed_canary_snippets >= 2

    def_o, def_c, def_ok = _brace_balance_stats(deflated.code)
    assert def_o == def_c and def_ok

    # Full pipeline through cf_mba_simplifier must comb cleanly with ZERO unclosed braces!
    simp = run_cf_mba_simplification(deflated.code)
    simp_o, simp_c, simp_ok = _brace_balance_stats(simp.code)
    assert simp_o == simp_c and simp_ok
    assert simp.combed_gotos == 5
    assert "goto LAB_00101abc;" not in simp.code
    assert "return uVar4;" in simp.code


def test_gcc_canary_else_and_tls_preservation():
    """Inverted canary with explicit `else` unwraps cleanly; non-canary TLS preserves `in_FS_OFFSET`."""
    else_canary = """\
    int foo(int x) {
        long in_FS_OFFSET;
        long local_10;
        local_10 = *(long *)(in_FS_OFFSET + 0x28);
        if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
            return x + 42;
        } else {
            __stack_chk_fail();
        }
    }
    """
    res = deflate_decompiled_c(else_canary)
    assert "in_FS_OFFSET" not in res.code
    assert "__stack_chk_fail" not in res.code
    assert "return x + 42;" in res.code
    o, c, ok = _brace_balance_stats(res.code)
    assert o == c and ok

    # Genuine TLS read at offset 0x10 must keep `long in_FS_OFFSET;` declared!
    tls_read = """\
    long get_tls_slot(void) {
        long in_FS_OFFSET;
        return *(long *)(in_FS_OFFSET + 0x10);
    }
    """
    tls_res = deflate_decompiled_c(tls_read)
    assert "long in_FS_OFFSET;" in tls_res.code
    assert "in_FS_OFFSET + 0x10" in tls_res.code


def test_bounded_comb_gotos_rejects_unbalanced_tail_blocks_directly():
    """Even WITHOUT prior canary stripping, bounded_comb_gotos MUST NEVER inject unclosed `{`."""
    combed_code, count = bounded_comb_gotos(_MULTIARCH_FUN_00101A56_FIXTURE)
    assert count == 0
    o, c, ok = _brace_balance_stats(combed_code)
    assert o == c and ok

    # Explicitly test a label followed by a conditional open brace + return
    tricky = """\
    int f(int a) {
        if (a < 0) {
            goto LAB_end;
        }
        a = a + 1;
    LAB_end:
        if (a == 7) {
            return a;
        }
        return -1;
    }
    """
    out, n = bounded_comb_gotos(tricky)
    assert n == 0
    o2, c2, ok2 = _brace_balance_stats(out)
    assert o2 == c2 and ok2


def test_simba_and_gamba_wired_into_run_cf_mba_simplification():
    """SiMBA linear + GAMBA non-linear/semi-linear MBA simplify inside run_cf_mba_simplification."""
    obf_c = """\
    uint32_t mba_kernel(uint32_t x, uint32_t y, uint32_t z, uint32_t *ptr) {
        uint32_t lin3 = (x | y) + (x & y) + (y ^ z) + 2 * (y & z) - 2 * y;
        uint32_t lin2 = -2 * (~(x & y)) - 2 + (x ^ y);
        uint32_t poly = ((x * y) ^ z) + 2 * ((x * y) & z);
        uint32_t plain = ptr[0] + (x << 2);
        return lin3 + lin2 + poly + plain;
    }
    """
    rep = run_cf_mba_simplification(obf_c)
    assert rep.mba_rewrites >= 3
    assert any(m.startswith("simba_") for m in rep.mba_proof_methods)
    assert any(m.startswith("gamba_") for m in rep.mba_proof_methods)
    assert "uint32_t lin3 = (x + z);" in rep.code
    assert "uint32_t lin2 = (x + y);" in rep.code
    # GAMBA simplifies `((x * y) ^ z) + 2 * ((x * y) & z)` to `((x * y) + z)`
    assert "x * y" in rep.code
    assert "((x * y) ^ z)" not in rep.code
    # Non-MBA pointer/shift expression untouched!
    assert "uint32_t plain = ptr[0] + (x << 2);" in rep.code
    o, c, ok = _brace_balance_stats(rep.code)
    assert o == c and ok


def test_msvc_gs_cookie_cleanup_and_cpp_stl_r2i_calibration():
    """MSVC GS cookie stripping & C++ STL normalization improve R2I and stop DWARF STL inflation."""
    msvc_fn = """\
    /* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
    int validate_packet(char *buf, size_t n) {
        undefined1 auStackY_68 [32];
        ulonglong local_10;
        int status;

        local_10 = DAT_140016040 ^ (ulonglong)auStackY_68;
        status = check_header(buf, n);
        __security_check_cookie(local_10 ^ (ulonglong)auStackY_68);
        return status;
    }
    """
    raw_r2i = compute_r2i_readability(msvc_fn)
    res = deflate_decompiled_c(msvc_fn)
    clean_r2i = compute_r2i_readability(res.code)
    assert "auStackY_68" not in res.code
    assert "DAT_140016040" not in res.code
    assert "__security_check_cookie" not in res.code
    assert "local_10" not in res.code
    assert res.removed_canary_snippets >= 2
    assert clean_r2i.score > raw_r2i.score

    # If cookie local IS also used as an address-taken buffer (like untitled-encore FUN_140002c90), keep its decl!
    msvc_shared_local = """\
    bool unshift_stream(char *out) {
        undefined1 auStackY_68 [32];
        ulonglong local_10;
        local_10 = DAT_140016040 ^ (ulonglong)auStackY_68;
        return decode_range(out, (char *)&local_10);
    }
    """
    shared_res = deflate_decompiled_c(msvc_shared_local)
    assert "auStackY_68" not in shared_res.code
    assert "ulonglong local_10;" in shared_res.code
    assert "&local_10" in shared_res.code

    # Bloated Ghidra DWARF STL boilerplate (like HKCERT `trie` `main`) MUST NOT over-score R2I!
    bloated_stl = (
        "int main(void) {\n"
        + "".join(
            f"  basic_string<char,_std::char_traits<char>,_std::allocator<char>_> local_{i:04x};\n"
            f"  allocator<char> local_{i+1:04x};\n"
            for i in range(0x100, 0x160, 2)
        )
        + "".join(
            f"  std::allocator<char>::allocator();\n"
            f'  std::__cxx11::basic_string<char,_std::char_traits<char>,_std::allocator<char>_>::basic_string<>(&local_{i:04x}, "word_{i}", &local_{i+1:04x});\n'
            f"  TrieNode::insert(root, &local_{i:04x});\n"
            f"  std::__cxx11::string::~string((string *)&local_{i:04x});\n"
            f"  std::allocator<char>::~allocator(&local_{i+1:04x});\n"
            for i in range(0x100, 0x160, 2)
        )
        + "  return 0;\n}\n"
    )
    bloated_r2i = compute_r2i_readability(bloated_stl)
    assert bloated_r2i.score < 0.50, f"bloated DWARF STL over-scored at {bloated_r2i.score}"

    norm_stl = deflate_decompiled_c(bloated_stl)
    norm_r2i = compute_r2i_readability(norm_stl.code)
    assert "basic_string<char,_std::char_traits" not in norm_stl.code
    assert "std::allocator<char>::allocator()" not in norm_stl.code
    assert '"word_256"' in norm_stl.code
    assert norm_r2i.score > bloated_r2i.score

    # Clean idiomatic C++ using std::string and operator<< must NOT be penalized
    clean_cpp = """\
    bool check_token(const std::string &token, std::ostream &log_out) {
        if (token.size() < 8) {
            log_out << "short token";
            return false;
        }
        return verify_checksum(token.c_str(), token.size());
    }
    """
    clean_cpp_r2i = compute_r2i_readability(clean_cpp)
    assert clean_cpp_r2i.score >= 0.80
    assert clean_cpp_r2i.artifact_ident_count == 0


# =============================================================================
# 2. compiler_matcher.py (T1.4)
# =============================================================================

def test_compiler_matcher_rust_bytes_json_safe(tmp_path: Path):
    """Rust binaries MUST decode compiler_version to UTF-8 str so --json never crashes."""
    rust_elf = tmp_path / "rust_sample"
    rust_elf.write_bytes(
        _minimal_elf64(b"\x00core::panicking::panic\x00rustc version 1.94.0 (abc123)\x00")
    )
    prof = detect_build_profile(rust_elf)
    assert prof.language == "rust"
    assert prof.compiler_family == "rustc"
    assert isinstance(prof.compiler_version, str)
    assert prof.compiler_version == "1.94.0"
    assert prof.c_applicable is False
    # Must serialize to JSON without TypeError: Object of type bytes is not JSON serializable
    serialized = json.dumps(prof.as_dict())
    parsed = json.loads(serialized)
    assert parsed["compiler_version"] == "1.94.0"
    assert parsed["c_applicable"] is False


def test_compiler_matcher_flutter_dart_aot_and_dotnet_singlefile(tmp_path: Path):
    """Flutter/Dart AOT & .NET 8 single-file bundles get precise non-C language hints."""
    dart_so = tmp_path / "libapp.so"
    dart_so.write_bytes(
        _minimal_elf64(b"\x00_kDartVmSnapshotData\x00_kDartIsolateSnapshotInstructions\x00", e_machine=183)
    )
    dart_prof = detect_build_profile(dart_so)
    assert dart_prof.language == "dart"
    assert dart_prof.compiler_family == "flutter-aot"
    assert dart_prof.c_applicable is False
    assert dart_prof.architecture == "aarch64"

    bundle_sig = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
    dotnet8 = tmp_path / "ThreatInvaders.exe"
    dotnet8.write_bytes(_minimal_pe64(b"\x00" * 64 + bundle_sig + b"System.Private.CoreLib"))
    dn_prof = detect_build_profile(dotnet8)
    assert dn_prof.language == "dotnet"
    assert dn_prof.compiler_family == "dotnet-singlefile"
    assert dn_prof.c_applicable is False


def test_candidate_profiles_never_selects_linux_native_compiler_for_pe_or_macho():
    """On Linux x86_64 without mingw/osxcross, PE and Mach-O MUST return empty candidates."""
    linux_only_bins = {"gcc", "g++", "clang", "clang++"}

    def _fake_which(exe: str) -> str | None:
        return f"/usr/bin/{exe}" if exe in linux_only_bins else None

    with (
        patch.object(compiler_matcher, "_host_binary_format", return_value="elf"),
        patch.object(compiler_matcher, "_host_arch", return_value="x86_64"),
        patch.object(compiler_matcher.shutil, "which", side_effect=_fake_which),
        patch.object(Path, "is_dir", return_value=False),
    ):
        pe64 = DetectedBuildProfile("app.exe", binary_format="pe", architecture="x86_64", language="c", compiler_family="msvc")
        pe32 = DetectedBuildProfile("app32.exe", binary_format="pe", architecture="i386", language="c", compiler_family="msvc")
        macho_arm = DetectedBuildProfile("halloweened", binary_format="macho", architecture="aarch64", language="c", compiler_family="clang")
        elf_arm = DetectedBuildProfile("lib.so", binary_format="elf", architecture="aarch64", language="c", compiler_family="gcc")
        elf_x64 = DetectedBuildProfile("native", binary_format="elf", architecture="x86_64", language="c", compiler_family="gcc")

        assert candidate_profiles(pe64) == []
        assert candidate_profiles(pe32) == []
        assert candidate_profiles(macho_arm) == []
        assert candidate_profiles(elf_arm) == []
        elf_cands = candidate_profiles(elf_x64)
        assert elf_cands and elf_cands[0].compiler == "gcc"

    # When x86_64-w64-mingw32-gcc IS installed, PE x86_64 cross-compiler IS returned!
    with (
        patch.object(compiler_matcher, "_host_binary_format", return_value="elf"),
        patch.object(compiler_matcher, "_host_arch", return_value="x86_64"),
        patch.object(
            compiler_matcher.shutil,
            "which",
            side_effect=lambda exe: f"/usr/bin/{exe}" if exe in {"x86_64-w64-mingw32-gcc", "clang"} else None,
        ),
    ):
        pe_cands = candidate_profiles(pe64)
        assert pe_cands and pe_cands[0].compiler == "x86_64-w64-mingw32-gcc"


# =============================================================================
# 3. reconstructor.py (T1.3)
# =============================================================================

def test_reconstructor_preflight_gates_run_before_ghidra_and_catch_unnamed_packer(tmp_path: Path):
    """Language, packing (including family==''), cross-compiler, and AI creds MUST fail BEFORE Ghidra."""
    ghidra_called = False

    def _forbidden_export(*_args, **_kwargs):
        nonlocal ghidra_called
        ghidra_called = True
        raise AssertionError("export_analysis (Ghidra) MUST NOT be invoked before pre-flight gates!")

    def _forbidden_make_engine(*_args, **_kwargs):
        nonlocal ghidra_called
        ghidra_called = True
        raise AssertionError("make_engine (Ghidra) MUST NOT be invoked before pre-flight gates!")

    stub_ai = SimpleNamespace(usage=UsageLedger(), chat=lambda *_a, **_k: None)

    with (
        patch("src.analysis.export.export_analysis", side_effect=_forbidden_export),
        patch.object(reconstructor, "make_engine", side_effect=_forbidden_make_engine),
    ):
        # 1. Go ELF refused before Ghidra
        go_bin = tmp_path / "go_app"
        go_bin.write_bytes(_minimal_elf64(b"\x00go1.22.1\x00runtime.main\x00gopclntab\x00"))
        with pytest.raises(ValueError, match="target language is 'go'"):
            reconstruct_binary(go_bin, ReconstructConfig(output_dir=str(tmp_path / "r1")), ai_client=stub_ai)
        assert not ghidra_called

        # 2. Rust ELF refused before Ghidra
        rust_bin = tmp_path / "rust_app"
        rust_bin.write_bytes(_minimal_elf64(b"\x00core::panicking\x00rustc version 1.94.0\x00"))
        with pytest.raises(ValueError, match="target language is 'rust'"):
            reconstruct_binary(rust_bin, ReconstructConfig(output_dir=str(tmp_path / "r2")), ai_client=stub_ai)
        assert not ghidra_called

        # 3. Dart AOT refused before Ghidra
        dart_bin = tmp_path / "libapp.so"
        dart_bin.write_bytes(_minimal_elf64(b"\x00_kDartVmSnapshotData\x00"))
        with pytest.raises(ValueError, match="target language is 'dart'"):
            reconstruct_binary(dart_bin, ReconstructConfig(output_dir=str(tmp_path / "r3")), ai_client=stub_ai)
        assert not ghidra_called

        # 4. Unknown-family packed binary (family == "", strength >= 0.5) MUST be refused (no bypass!)
        packed_bin = tmp_path / "an_onion"
        packed_bin.write_bytes(_minimal_elf64(b"\x00hello_c_binary\x00"))
        with patch(
            "src.analysis.packing_detect.detect_packing_file",
            return_value=PackingReport(strength=0.988, family=""),
        ):
            with pytest.raises(ValueError, match="packed/protected"):
                reconstruct_binary(packed_bin, ReconstructConfig(output_dir=str(tmp_path / "r4")), ai_client=stub_ai)
        assert not ghidra_called

        # 5. Foreign binary with no cross-compiler refused before Ghidra
        macho_bin = tmp_path / "halloweened"
        macho_bin.write_bytes(_minimal_macho64(b"\x00_main\x00"))
        with (
            patch("src.analysis.packing_detect.detect_packing_file", return_value=PackingReport(strength=0.05, family="")),
            patch.object(reconstructor, "candidate_profiles", return_value=[]),
        ):
            with pytest.raises(RuntimeError, match="No compatible C/C\\+\\+ compiler"):
                reconstruct_binary(macho_bin, ReconstructConfig(output_dir=str(tmp_path / "r5")), ai_client=stub_ai)
        assert not ghidra_called

        # 6. Missing AI credentials fails before Ghidra!
        clean_elf = tmp_path / "clean_c"
        clean_elf.write_bytes(_minimal_elf64(b"\x00main\x00"))
        dummy_cand = BuildCandidate("gcc", ("-O1",), "-O1", "gcc -O1", "gcc")
        with (
            patch("src.analysis.packing_detect.detect_packing_file", return_value=PackingReport(strength=0.05, family="")),
            patch.object(reconstructor, "candidate_profiles", return_value=[dummy_cand]),
            patch.object(reconstructor, "resolve_ai_provider", side_effect=RuntimeError("missing AI credentials")),
        ):
            with pytest.raises(RuntimeError, match="missing AI credentials"):
                reconstruct_binary(clean_elf, ReconstructConfig(output_dir=str(tmp_path / "r6")))
        assert not ghidra_called


def test_trust_badge_integrity_link_stubs_forced_to_draft(tmp_path: Path):
    """Candidates linked with synthesized weak stubs MUST stay DRAFT and never VERIFIED."""
    assert (
        compute_trust_badge(
            compiled=True,
            structural_verified=True,
            structural_score=0.99,
            behavioral_equivalent=True,
            behavioral_status="equivalent",
            link_stubs_used=True,
        )
        == "DRAFT"
    )

    # Full reconstruct_binary path: initial compile fails with undefined reference,
    # _synthesize_link_stubs retry succeeds -> MUST record DRAFT + verification_caveats!
    bin_path = tmp_path / "stub_target"
    bin_path.write_bytes(_minimal_elf64(b"\x00"))
    analysis_path = tmp_path / "analysis.json"
    analysis_path.write_text(
        json.dumps(
            {
                "metadata": {"compiler": "gcc"},
                "functions": [
                    {
                        "name": "FUN_00401100",
                        "entry": "0x401100",
                        "size": 32,
                        "callees": ["mystery_ext"],
                        "strings": [],
                        "decompiled": "int FUN_00401100(int x) { return mystery_ext(x) + 1; }",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    class _AI:
        def __init__(self) -> None:
            self.usage = UsageLedger()

        def chat(self, _messages, **_kw):
            return AIResponse(
                model="stub-model",
                reasoning_effort="low",
                content=json.dumps({
                    "clean_name": "call_helper",
                    "prototype": "int call_helper(int x)",
                    "types_and_structs": "",
                    "code": "int call_helper(int x) { return mystery_ext(x) + 1; }",
                    "summary": "Calls mystery_ext.",
                    "security_notes": [],
                    "test_vectors": [],
                    "cli_test_cases": [],
                }),
            )

    dummy_cand = BuildCandidate("gcc", ("-O1",), "-O1", "gcc -O1", "gcc")

    def _fake_compile(sources, output_binary, candidate, **_kw):
        out = Path(output_binary)
        out.parent.mkdir(parents=True, exist_ok=True)
        if any(Path(s).name == "link_stubs.c" for s in sources):
            out.write_bytes(b"\x7fELF")
            return CompileOutcome(ok=True, candidate=candidate, output_binary=out, returncode=0)
        return CompileOutcome(
            ok=False,
            candidate=candidate,
            stderr="undefined reference to `mystery_ext'",
            returncode=1,
        )

    fake_diff = FunctionDiffResult(
        original_name="FUN_00401100",
        recompiled_name="call_helper",
        original_address=0x401100,
        recompiled_address=0x402000,
        similarity=0.98,
        verified=True,
        threshold=0.72,
    )

    with (
        patch("src.analysis.packing_detect.detect_packing_file", return_value=PackingReport(strength=0.05, family="")),
        patch.object(reconstructor, "candidate_profiles", return_value=[dummy_cand]),
        patch.object(reconstructor, "sweep_best_build", return_value=(None, 0.0, [])),
        patch.object(reconstructor, "compile_with_candidate", side_effect=_fake_compile),
        patch.object(reconstructor, "diff_function_binaries", return_value=fake_diff),
        patch.object(reconstructor, "extract_function_fingerprint", return_value=None),
    ):
        res = reconstruct_binary(
            bin_path,
            ReconstructConfig(
                max_rounds=1,
                output_dir=str(tmp_path / "runs"),
                preexported_analysis=str(analysis_path),
                run_security_review=False,
                use_google_bindiff=False,
                verify_behavior=False,
                ddpf_fallback=False,
            ),
            ai_client=_AI(),
        )

    assert len(res.functions) == 1
    fn = res.functions[0]
    assert fn.link_stubs_used is True
    assert fn.structural_verified is False
    assert fn.behavioral_equivalent is False
    assert fn.trust_badge == "DRAFT"
    assert "link_stubs_used" in fn.verification_caveats


def test_msvc_crt_main_detection_and_pe_winmain_preservation(tmp_path: Path):
    """Skips __scrt_common_main_seh (named & stripped) and preserves PE WinMain/wWinMain."""
    # Case A: Named MSVC CRT chain -> WinMain
    named_crt = [
        {"name": "entry", "entry": "0x14000c224", "size": 24, "callees": ["__security_init_cookie", "__scrt_common_main_seh"], "decompiled": ""},
        {"name": "__security_init_cookie", "entry": "0x14000c644", "size": 90, "callees": ["GetSystemTimeAsFileTime", "GetCurrentProcessId", "QueryPerformanceCounter"], "decompiled": ""},
        {"name": "__scrt_common_main_seh", "entry": "0x14000c0a8", "size": 300, "callees": ["__scrt_acquire_startup_lock", "_initterm", "_get_narrow_winmain_command_line", "WinMain", "_cexit"], "decompiled": ""},
        {"name": "WinMain", "entry": "0x140001000", "size": 400, "callees": ["CreateWindowExA"], "decompiled": "int WinMain(HINSTANCE h, HINSTANCE p, LPSTR c, int s) { return 0; }"},
    ]
    assert detect_main_function_name(named_crt) == "WinMain"

    # Case B: Stripped MSVC CRT chain (reproducing SekaiCTF 2026 `untitled-encore.exe`)
    stripped_crt = [
        {"name": "entry", "entry": "0x14000c224", "size": 24, "callees": ["FUN_14000c0a8", "FUN_14000c644"], "decompiled": "void entry(void) { FUN_14000c644(); FUN_14000c0a8(); }"},
        {"name": "FUN_14000c644", "entry": "0x14000c644", "size": 96, "callees": ["GetCurrentThreadId", "GetCurrentProcessId", "GetSystemTimeAsFileTime", "QueryPerformanceCounter"], "decompiled": "void FUN_14000c644(void) { if (DAT_140016040 == 0x2b992ddfa232) {} }"},
        {
            "name": "FUN_14000c0a8",
            "entry": "0x14000c0a8",
            "size": 360,
            "callees": ["__scrt_acquire_startup_lock", "_initterm_e", "_initterm", "__scrt_uninitialize_crt", "_get_initial_narrow_environment", "__p___argv", "__p___argc", "FUN_14000ab50", "FUN_14000c400", "exit"],
            "decompiled": (
                "int FUN_14000c0a8(void) {\n"
                "  __scrt_acquire_startup_lock();\n"
                "  _initterm_e(&DAT_1, &DAT_2);\n"
                "  _get_initial_narrow_environment();\n"
                "  puVar7 = __p___argv();\n"
                "  puVar8 = __p___argc();\n"
                "  iVar3 = FUN_14000ab50(*puVar8, puVar7);\n"
                "  FUN_14000c400();\n"
                "  return iVar3;\n"
                "}\n"
            ),
        },
        {"name": "__scrt_uninitialize_crt", "entry": "0x14000bb48", "size": 32, "callees": ["FUN_14000c70c"], "decompiled": "void __scrt_uninitialize_crt(void) { FUN_14000c70c(); }"},
        {"name": "FUN_14000c70c", "entry": "0x14000c70c", "size": 16, "callees": [], "decompiled": "void FUN_14000c70c(void) {}"},
        {"name": "FUN_14000c400", "entry": "0x14000c400", "size": 16, "callees": [], "decompiled": "int FUN_14000c400(void) { return 1; }"},
        {"name": "FUN_14000ab50", "entry": "0x14000ab50", "size": 900, "callees": ["RegisterClassA", "CreateWindowExA"], "decompiled": "int FUN_14000ab50(int argc, char **argv) { return 0; }"},
    ]
    assert detect_main_function_name(stripped_crt) == "FUN_14000ab50"

    # Case C: PE WinMain MUST NOT be clobbered to `main` during reconstruct_binary!
    pe_bin = tmp_path / "Crackme.exe"
    pe_bin.write_bytes(_minimal_pe64(b"\x00VCRUNTIME140.dll\x00"))
    analysis_path = tmp_path / "pe_analysis.json"
    analysis_path.write_text(
        json.dumps({
            "metadata": {"compiler": "msvc", "pointer_size": 8},
            "functions": [
                {
                    "name": "entry",
                    "entry": "0x140001000",
                    "size": 24,
                    "callees": ["__scrt_common_main_seh"],
                    "strings": [],
                    "decompiled": "void entry(void) { __scrt_common_main_seh(); }",
                },
                {
                    "name": "__scrt_common_main_seh",
                    "entry": "0x140001040",
                    "size": 120,
                    "callees": ["_initterm", "WinMain"],
                    "strings": [],
                    "decompiled": "int __scrt_common_main_seh(void) { return WinMain(0,0,0,0); }",
                },
                {
                    "name": "WinMain",
                    "entry": "0x140001200",
                    "size": 128,
                    "callees": ["MessageBoxA"],
                    "strings": ["Hello"],
                    "decompiled": 'int WinMain(HINSTANCE h, HINSTANCE p, LPSTR c, int s) { MessageBoxA(0, "Hello", "Cap", 0); return 0; }',
                },
            ],
        }),
        encoding="utf-8",
    )

    class _WinMainAI:
        def __init__(self) -> None:
            self.usage = UsageLedger()

        def chat(self, _messages, **_kw):
            return AIResponse(
                model="stub",
                reasoning_effort="low",
                content=json.dumps({
                    "clean_name": "WinMain",
                    "prototype": "int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmd, int show)",
                    "types_and_structs": "",
                    "code": 'int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmd, int show) { (void)hInst; (void)hPrev; (void)cmd; (void)show; return 0; }',
                    "summary": "GUI entrypoint.",
                    "security_notes": [],
                    "test_vectors": [],
                    "cli_test_cases": [],
                }),
            )

    with (
        patch("src.analysis.packing_detect.detect_packing_file", return_value=PackingReport(strength=0.05, family="")),
        patch.object(reconstructor, "candidate_profiles", return_value=[]),
        patch.object(reconstructor, "extract_function_fingerprint", return_value=None),
    ):
        res = reconstruct_binary(
            pe_bin,
            ReconstructConfig(
                max_rounds=1,
                allow_unverified_drafts=True,
                output_dir=str(tmp_path / "pe_runs"),
                preexported_analysis=str(analysis_path),
                run_security_review=False,
                use_google_bindiff=False,
                verify_behavior=False,
                ddpf_fallback=False,
            ),
            ai_client=_WinMainAI(),
        )

    assert len(res.functions) == 1
    assert res.functions[0].original_name == "WinMain"
    assert res.functions[0].clean_name == "WinMain"
    assert "WinMain(" in res.functions[0].code


def test_reconstructor_wires_cpp_ofg_classes_into_prompt_and_header(tmp_path: Path):
    """CLASScanner OFG classes are injected into prompts and generated header typedefs."""
    elf_bin = tmp_path / "cpp_ofg_target"
    elf_bin.write_bytes(_minimal_elf64(b"\x00"))
    analysis_path = tmp_path / "ofg_analysis.json"
    analysis_path.write_text(
        json.dumps({
            "metadata": {"compiler": "gcc", "pointer_size": 8},
            "functions": [
                {"name": "FUN_ctor", "entry": "0x401100", "size": 40, "callees": [], "strings": [],
                 "decompiled": "void FUN_ctor(long this_p) { *(int *)(this_p + 0x0) = 1; *(long *)(this_p + 0x8) = 0; }"},
                {"name": "FUN_step", "entry": "0x401140", "size": 40, "callees": [], "strings": [],
                 "decompiled": "int FUN_step(long this_p) { return *(int *)(this_p + 0x0) + *(int *)(this_p + 0x10); }"},
                {"name": "main", "entry": "0x401200", "size": 60, "callees": ["FUN_ctor", "FUN_step"], "strings": [],
                 "decompiled": "int main(void) { char obj[32]; FUN_ctor(&obj); return FUN_step(&obj); }"},
            ],
        }),
        encoding="utf-8",
    )

    prompts_seen: list[str] = []

    class _CaptureAI:
        def __init__(self) -> None:
            self.usage = UsageLedger()

        def chat(self, messages, **_kw):
            prompts_seen.append(messages[-1]["content"])
            return AIResponse(
                model="stub",
                reasoning_effort="low",
                content=json.dumps({
                    "clean_name": "stub_fn",
                    "prototype": "int stub_fn(void)",
                    "types_and_structs": "",
                    "code": "int stub_fn(void) { return 0; }",
                    "summary": "stub",
                    "security_notes": [],
                    "test_vectors": [],
                    "cli_test_cases": [],
                }),
            )

    with (
        patch("src.analysis.packing_detect.detect_packing_file", return_value=PackingReport(strength=0.05, family="")),
        patch.object(reconstructor, "candidate_profiles", return_value=[]),
        patch.object(reconstructor, "extract_function_fingerprint", return_value=None),
    ):
        res = reconstruct_binary(
            elf_bin,
            ReconstructConfig(
                max_rounds=1,
                allow_unverified_drafts=True,
                output_dir=str(tmp_path / "ofg_runs"),
                preexported_analysis=str(analysis_path),
                run_security_review=False,
                use_google_bindiff=False,
                verify_behavior=False,
                ddpf_fallback=False,
            ),
            ai_client=_CaptureAI(),
        )

    assert res.summary_metrics["cpp_classes_recovered"] == 1
    assert any("CLASScanner C++ OFG" in p for p in prompts_seen)
    hdr_text = (Path(res.project_dir) / "include" / "reconstructed_types.h").read_text(encoding="utf-8")
    assert "typedef struct RecoveredClass_1" in hdr_text


# =============================================================================
# 4. cpp_recovery.py (T1.5)
# =============================================================================

def test_cpp_recovery_recovers_nonpolymorphic_trienode_from_dwarf_namespace():
    """Reproduces HKCERT `Vitamin C++` (`trie`): recovers TrieNode without vtables while excluding stdlib."""
    data = {
        "metadata": {"name": "trie", "image_base": "0x100000", "pointer_size": 8},
        "functions": [
            {
                "name": "TrieNode",
                "entry": "0x106580",
                "namespace": "TrieNode",
                "signature": "void TrieNode(TrieNode * this)",
                "callees": [], "callers": [], "xrefs_to": [],
            },
            {
                "name": "insert",
                "entry": "0x1023ca",
                "namespace": "TrieNode",
                "signature": "void insert(TrieNode * this, string word)",
                "callees": [], "callers": [], "xrefs_to": [],
            },
            {
                "name": "search",
                "entry": "0x10251c",
                "namespace": "TrieNode",
                "signature": "bool search(TrieNode * this, string word)",
                "callees": [], "callers": [], "xrefs_to": [],
            },
            {
                "name": "mix",
                "entry": "0x1025b4",
                "namespace": "TrieNode",
                "signature": "void mix(TrieNode * this, char key)",
                "callees": [], "callers": [], "xrefs_to": [],
            },
            # Stdlib & external noise MUST NOT pollute user class recovery
            {
                "name": "unordered_map",
                "entry": "0x106548",
                "namespace": "std::unordered_map<char,_TrieNode*>",
                "signature": "void unordered_map(unordered_map * this)",
                "callees": [], "callers": [], "xrefs_to": [],
            },
            {
                "name": "_M_ptr",
                "entry": "0x1090b4",
                "namespace": "__gnu_cxx::__aligned_buffer<std::pair<char_const,_TrieNode*>_>",
                "signature": "void * _M_ptr(void * this)",
                "callees": [], "callers": [], "xrefs_to": [],
            },
            {
                "name": "endl",
                "entry": "0x110028",
                "namespace": "<EXTERNAL>::std",
                "is_external": True,
                "callees": [], "callers": [], "xrefs_to": [],
            },
            {
                "name": "main",
                "entry": "0x102100",
                "namespace": "Global",
                "callees": [], "callers": [], "xrefs_to": [],
            },
        ],
        "imports": [], "exports": [], "symbols": [], "strings": [],
    }
    graph = AnalysisGraph()
    graph.from_engine_json(data)
    classes = CppRecoveryAgent(graph).build_hierarchy()

    assert list(classes.keys()) == ["TrieNode"]
    tn = classes["TrieNode"]
    assert tn.vtables == []
    assert tn.constructors == ["function:0x106580"]
    assert tn.destructors == []
    assert sorted(tn.methods) == ["function:0x1023ca", "function:0x10251c", "function:0x1025b4"]
    assert tn.role == "user_candidate"
    assert tn.role_reason == "nonpolymorphic_method_symbols"
    assert tn.confidence == 0.80


def test_cpp_recovery_nonpolymorphic_from_mangled_names_and_this_pointer():
    """Recovers non-polymorphic classes from Itanium mangled names & explicit `this` signatures."""
    data = {
        "metadata": {"name": "cpp_demo", "image_base": "0x400000", "pointer_size": 8},
        "functions": [
            {"name": "_ZN8TrieNodeC2Ev", "entry": "0x401000", "callees": [], "callers": [], "xrefs_to": []},
            {"name": "_ZN8TrieNode3mixEc", "entry": "0x401040", "callees": [], "callers": [], "xrefs_to": []},
            {"name": "_ZN8TrieNodeD1Ev", "entry": "0x401080", "callees": [], "callers": [], "xrefs_to": []},
            {
                "name": "update_score",
                "entry": "0x401100",
                "signature": "void update_score(WidgetBox *this, int delta)",
                "callees": [], "callers": [], "xrefs_to": [],
            },
            # stdlib mangled symbol must stay excluded
            {"name": "_ZNSt7__cxx1112basic_stringIcE6appendEPKc", "entry": "0x401200", "callees": [], "callers": [], "xrefs_to": []},
        ],
        "imports": [], "exports": [], "symbols": [], "strings": [],
    }
    graph = AnalysisGraph()
    graph.from_engine_json(data)
    classes = CppRecoveryAgent(graph).build_hierarchy()

    assert "TrieNode" in classes
    assert classes["TrieNode"].constructors == ["function:0x401000"]
    assert classes["TrieNode"].destructors == ["function:0x401080"]
    assert classes["TrieNode"].methods == ["function:0x401040"]
    assert classes["TrieNode"].role == "user_candidate"
    assert classes["TrieNode"].role_reason == "nonpolymorphic_method_symbols"

    assert "WidgetBox" in classes
    assert classes["WidgetBox"].methods == ["function:0x401100"]
    assert classes["WidgetBox"].role == "user_candidate"
    assert not any(k.startswith("std::") for k in classes)
