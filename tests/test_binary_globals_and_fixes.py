"""Tests for deterministic binary global-data recovery, POSIX header inference,
cross-module global deduplication, and fast-fail Cloudflare SSE failover.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from src.agents.cloudflare_ai import CloudflareAIClient, CloudflareCredentials
from src.analysis.binary_globals import (
    deduplicate_project_globals,
    infer_required_headers,
    recover_binary_globals,
)
from src.analysis.reconstructor import ProjectHeaderState


def test_infer_required_headers_posix_and_no_libgen_collision() -> None:
    prelude, includes = infer_required_headers(
        ["sigaction", "prctl", "waitpid", "fork", "basename", "__errno_location", "sigtimedwait"],
        ["int f(struct timespec *t) { return prctl(1); }"],
        binary_format="elf",
    )
    assert "#define _GNU_SOURCE" in prelude
    assert "#include <signal.h>" in includes
    assert "#include <unistd.h>" in includes
    assert "#include <sys/wait.h>" in includes
    assert "#include <errno.h>" in includes
    assert "#include <time.h>" in includes
    assert "#include <sys/prctl.h>" in includes
    # GNU basename lives in <string.h> under _GNU_SOURCE; avoid <libgen.h> collision
    assert "#include <libgen.h>" not in includes

    # PE binaries should not get Linux/POSIX headers injected
    pe_pre, pe_inc = infer_required_headers(["fork", "prctl"], [""], binary_format="pe")
    assert pe_pre == []
    assert pe_inc == []


def test_deduplicate_project_globals_links_cleanly(tmp_path: Path) -> None:
    hdr = tmp_path / "reconstructed_types.h"
    hdr.write_text("#include <stdint.h>\nextern int32_t g_verbosity;\n", encoding="utf-8")

    globals_c = tmp_path / "globals.c"
    globals_c.write_text(
        '#include "reconstructed_types.h"\n'
        "int32_t g_verbosity = 1;\n"
        "uint32_t g_table[4] = {\n"
        "    1, 2, 3, 4\n"
        "};\n",
        encoding="utf-8",
    )
    mod_a = tmp_path / "mod_a.c"
    mod_a.write_text(
        '#include "reconstructed_types.h"\n'
        "int32_t g_verbosity = 0;\n"
        "uint32_t g_table[4] = {\n"
        "    9, 9, 9, 9\n"
        "};\n"
        "int32_t helper_flag = 7;\n"
        "int read_v(void) { return g_verbosity + (int)g_table[0] + helper_flag; }\n",
        encoding="utf-8",
    )
    mod_b = tmp_path / "mod_b.c"
    mod_b.write_text(
        '#include "reconstructed_types.h"\n'
        "int32_t helper_flag = 0;\n"
        "int read_v(void);\n"
        "int main(void) { return read_v() == 9 ? 0 : 1; }\n",
        encoding="utf-8",
    )

    deduped = deduplicate_project_globals([mod_a, mod_b, globals_c])
    assert any("mod_a.c:g_verbosity" == d for d in deduped)
    assert any("mod_a.c:g_table" == d for d in deduped)
    assert any("mod_b.c:helper_flag" == d for d in deduped)
    assert "extern int32_t g_verbosity;" in mod_a.read_text(encoding="utf-8")
    assert "extern int32_t helper_flag;" in mod_b.read_text(encoding="utf-8")

    cc = shutil.which("gcc") or shutil.which("clang")
    if cc:
        out_bin = tmp_path / "linked_test"
        res = subprocess.run(
            [cc, str(globals_c), str(mod_a), str(mod_b), f"-I{tmp_path}", "-o", str(out_bin)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        run_res = subprocess.run([str(out_bin)], check=False)
        assert run_res.returncode == 0


def test_project_header_state_strips_conflicting_recovered_externs() -> None:
    from src.analysis.binary_globals import RecoveredGlobal, RecoveredGlobalsResult

    gres = RecoveredGlobalsResult(
        globals_list=[
            RecoveredGlobal(
                c_name="LICENSE",
                ghidra_alias="",
                address=0x605140,
                section=".data",
                size=16,
                c_type="unsigned char",
                array_len=16,
                extern_decl="extern unsigned char LICENSE[16];",
                definition_c="unsigned char LICENSE[16] = { 0 };",
                value_preview='"MIT"',
            )
        ],
        header_externs="extern unsigned char LICENSE[16];",
        globals_c="unsigned char LICENSE[16] = { 0 };",
        prompt_summary="",
    )
    hs = ProjectHeaderState()
    hs.set_recovered_globals(gres)
    hs.add_types("extern const char LICENSE[];\ntypedef struct { int a; } MyCtx;\n")
    rendered = hs.render_header()
    assert "extern unsigned char LICENSE[16];" in rendered
    assert "extern const char LICENSE[];" not in rendered
    assert "MyCtx" in rendered


def test_cloudflare_client_immediate_failover_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    creds = CloudflareCredentials(account_id="a" * 32, api_token="cfat_dummy_token_for_unit_test_123456")
    client = CloudflareAIClient(
        creds,
        primary_model="@cf/zai-org/glm-5.3",
        fallback_models=("@cf/deepseek-ai/deepseek-v4.1-flash-1017",),
        sse_wall_budget=45.0,
        max_retries=3,
    )
    calls: list[str] = []

    def _fake_sse(url: str, payload: dict, *, wall_budget=None) -> dict:
        calls.append(payload["model"])
        if payload["model"] == "@cf/zai-org/glm-5.3":
            raise TimeoutError("SSE stream exceeded wall budget (45s)")
        return {
            "choices": [{"finish_reason": "stop", "message": {"content": "ok", "reasoning_content": ""}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }

    monkeypatch.setattr(client, "_post_sse_chat", _fake_sse)
    resp = client.chat([{"role": "user", "content": "hi"}], stream=True)
    assert resp.content == "ok"
    assert resp.fallback_used is True
    # Primary model MUST NOT be retried 3 times after timing out; it fails over immediately after 1 attempt!
    assert calls == ["@cf/zai-org/glm-5.3", "@cf/deepseek-ai/deepseek-v4.1-flash-1017"]


@pytest.mark.skipif(not shutil.which("gcc"), reason="requires gcc for ELF global recovery test")
def test_recover_binary_globals_from_real_elf(tmp_path: Path) -> None:
    src = tmp_path / "sample.c"
    src.write_text(
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "const unsigned char BANNER[12] = \"HELLO_WORLD\";\n"
        "uint32_t BANNER_len = 11;\n"
        "int32_t g_level = 7;\n"
        "uint32_t g_bits[8];\n"
        "int main(void) {\n"
        "    g_bits[1] |= 1u;\n"
        "    fwrite(BANNER, 1, BANNER_len, stdout);\n"
        "    return g_level == 7 ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )
    elf_bin = tmp_path / "sample_elf"
    comp = subprocess.run(
        ["gcc", "-O0", "-no-pie", "-rdynamic", str(src), "-o", str(elf_bin)],
        capture_output=True,
        text=True,
        check=False,
    )
    if comp.returncode != 0:
        pytest.skip(f"gcc ELF build unavailable on host: {comp.stderr}")

    from elftools.elf.elffile import ELFFile

    addrs: dict[str, int] = {}
    with elf_bin.open("rb") as fh:
        elf = ELFFile(fh)
        symtab = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        for sym in symtab.iter_symbols():
            if sym.name in {"g_level", "g_bits"}:
                addrs[sym.name] = int(sym["st_value"])

    fake_decomp = (
        f"fwrite(BANNER, 1, (ulong)BANNER_len, stdout);\n"
        f"if (DAT_{addrs['g_level']:08x} == 7) {{\n"
        f"  *(uint *)(&DAT_{addrs['g_bits']:08x} + ((long)uVar1 >> 5) * 4) |= 1;\n"
        f"}}\n"
    )
    gres = recover_binary_globals(elf_bin, [{"name": "main", "decompiled": fake_decomp}])
    by_name = {g.c_name: g for g in gres.globals_list}
    assert "BANNER" in by_name and by_name["BANNER"].size == 12
    assert "BANNER_len" in by_name and by_name["BANNER_len"].value_preview == "11"
    level_key = f"g_data_{addrs['g_level']:08x}"
    assert level_key in by_name and by_name[level_key].value_preview == "7"
    bits_key = f"g_bss_{addrs['g_bits']:08x}"
    assert bits_key in by_name and by_name[bits_key].array_len is not None and by_name[bits_key].array_len >= 8


def test_comment_banner_escapes_nested_block_comment(tmp_path: Path) -> None:
    """Nested `/* ... */` inside AI summary or security_notes must never break C compilation."""
    from src.analysis.compiler_matcher import DetectedBuildProfile
    from src.analysis.reconstructor import (
        ProjectHeaderState,
        ReconstructedFunction,
        _assemble_and_write_project,
    )

    fn = ReconstructedFunction(
        original_name="main",
        original_address=0x401000,
        original_size=32,
        clean_name="main",
        prototype="int main(void)",
        code="int main(void) { return 0; }",
        raw_decompiled="int main(void) { return 0; }",
        summary="Calls prctl(PR_SET_PDEATHSIG /* 1 */) safely.",
        is_main=True,
        security_notes=[{"severity": "high", "kind": "note", "detail": "Check /* nested */ comment"}],
    )
    prof = DetectedBuildProfile(binary_path=str(tmp_path / "dummy"), binary_format="elf", architecture="x86_64")
    _hdr, srcs = _assemble_and_write_project(
        tmp_path / "proj",
        target_binary=tmp_path / "dummy",
        target_sha="0" * 64,
        engine="ghidra",
        build_profile=prof,
        header_state=ProjectHeaderState(),
        reconstructed=[fn],
        winning_compiler="gcc",
        winning_flags=["-O1"],
    )
    main_c = next(p for p in srcs if p.name == "main.c")
    text = main_c.read_text(encoding="utf-8")
    assert "/* 1 */" not in text
    assert "/* nested */" not in text
    assert "* /" in text
    cc = shutil.which("gcc") or shutil.which("clang")
    if cc:
        r = subprocess.run(
            [cc, str(main_c), f"-I{tmp_path / 'proj' / 'include'}", "-o", str(tmp_path / "out")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == 0, r.stderr

