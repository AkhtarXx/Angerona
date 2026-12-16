"""Whole-project link repair: PIE load bias, rodata/relocated globals, renamed globals."""

from __future__ import annotations

import types
from pathlib import Path

from src.analysis.reconstructor import _repair_undefined_globals


def _project(tmp_path: Path, header: str, sources: dict[str, str]) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "include").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "include" / "reconstructed_types.h").write_text(header)
    for name, body in sources.items():
        (tmp_path / "src" / name).write_text(body)
    return tmp_path


def test_renamed_global_aliases_to_recovered_and_unknown_gets_definition(tmp_path):
    proj = _project(tmp_path, "extern int exit_failure;\n#define DAT_00108024 g_data_00008024\n",
                    {"net.c": "void usage(void)\n{\n    extern char *program_name;\n}\n"})
    globals_res = types.SimpleNamespace(globals_list=[
        types.SimpleNamespace(c_name="g_data_00008024", ghidra_alias="DAT_00108024")])
    recs = [types.SimpleNamespace(original_name="FUN_1", code="void f(void){ exit(exit_failure); }"),
            types.SimpleNamespace(original_name="FUN_2", code="void usage(void){ puts(program_name); }")]
    original = {"FUN_1": "void FUN_1(void){ exit(DAT_00108024); }", "FUN_2": "void FUN_2(void){ puts(x); }"}
    stderr = ("f.c:(.text+0x3f): undefined reference to `exit_failure'\n"
              "net.c:(.text+0x11): undefined reference to `program_name'\n")
    repairs = _repair_undefined_globals(stderr, proj, recs, original, globals_res)
    assert {"symbol": "exit_failure", "resolution": "alias of g_data_00008024"} in repairs
    assert {"symbol": "program_name", "resolution": "synthesized zero-initialised definition"} in repairs
    assert "#define exit_failure g_data_00008024" in (proj / "include" / "reconstructed_types.h").read_text()
    assert "char *program_name;" in (proj / "src" / "globals.c").read_text()


def test_undeclared_symbols_are_left_alone(tmp_path):
    proj = _project(tmp_path, "/* nothing */\n", {"a.c": "int main(void){return 0;}\n"})
    repairs = _repair_undefined_globals("undefined reference to `mystery'", proj, [], {},
                                        types.SimpleNamespace(globals_list=[]))
    assert repairs == [] and not (proj / "src" / "globals.c").exists()


def test_type_conflict_keeps_model_type_and_binary_bytes(tmp_path):
    import struct
    from src.analysis.reconstructor import _reconcile_global_types

    # minimal ELF-free check: a PE with one section at VA 0x401000 holding the initial bytes
    image_base, pe = 0x400000, 0x40
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    hdr[0x3C:0x40] = struct.pack("<I", pe)
    hdr[pe:pe + 4] = b"PE\0\0"
    hdr[pe + 6:pe + 8] = struct.pack("<H", 1)
    hdr[pe + 20:pe + 22] = struct.pack("<H", 0xF0)
    hdr[pe + 24:pe + 26] = struct.pack("<H", 0x20B)
    hdr[pe + 48:pe + 56] = struct.pack("<Q", image_base)
    sec = pe + 24 + 0xF0
    hdr[sec + 8:sec + 24] = struct.pack("<IIII", 0x100, 0x1000, 0x100, 0x200)
    binary = tmp_path / "t.exe"
    binary.write_bytes(bytes(hdr) + b"\x08\x00\x00\x00" + bytes(0xFC))
    g = types.SimpleNamespace(c_name="g_data_00401000", ghidra_alias="DAT_00401000", address=0x401000,
                              size=4, section=".data", extern_decl="extern int32_t g_data_00401000;",
                              definition_c="int32_t g_data_00401000 = 8;")
    proj = _project(tmp_path / "p", "extern int32_t g_data_00401000;\n#define DAT_00401000 g_data_00401000\n",
                    {"q.c": "extern QuoteOptions DAT_00401000;\n", "globals.c": "int32_t g_data_00401000 = 8;\n"})
    stderr = "q.c:1: error: conflicting types for 'g_data_00401000'; have 'QuoteOptions'"
    repairs = _reconcile_global_types(stderr, proj, binary, types.SimpleNamespace(globals_list=[g]))
    assert repairs == [{"symbol": "g_data_00401000", "resolution": "retyped to model type QuoteOptions"}]
    gc = (proj / "src" / "globals.c").read_text()
    assert "QuoteOptions g_data_00401000;" in gc and "int32_t g_data_00401000 = 8" not in gc
    assert "memcpy((void *)&g_data_00401000, b" in gc and "{8, 0, 0, 0}" in gc
    assert "extern int32_t g_data_00401000;" not in (proj / "include" / "reconstructed_types.h").read_text()
