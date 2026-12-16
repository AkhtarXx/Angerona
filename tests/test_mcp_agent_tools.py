"""Agent-facing MCP tools on a real binary: static lanes, evidence ids, anti-loop, unknowns, scope."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

from src.mcp import server as srv

REAL_BINARY = str(Path(sys.executable).resolve())  # a real PE/ELF on every host


@pytest.fixture()
def mcp(tmp_path, monkeypatch):
    monkeypatch.setenv("ANGERONA_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("ANGERONA_TARGET_BINARY", raising=False)
    monkeypatch.delenv("ANGERONA_REQUIRE_TARGET_BINARY", raising=False)
    return srv.GhidraMCPServer(REAL_BINARY)


def _call(server, name, **args):
    reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": args}})
    if "error" in reply:
        return True, reply["error"]["message"]
    return reply["result"]["isError"], "\n".join(c["text"] for c in reply["result"]["content"])


def test_new_tools_are_listed_and_read_only(mcp):
    names = {t["name"] for t in mcp.handle({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})["result"]["tools"]}
    for tool in ("triage_target", "detect_compiler", "unpack_target", "go_summary", "dotnet_unpack",
                 "pyinstaller_extract", "pyc_decompile", "flutter_inspect", "obfuscation_triage",
                 "record_unknown", "resolve_unknown", "list_unknowns"):
        assert tool in names and srv._tool_authorized(tool)


def test_detect_compiler_on_real_binary_has_evidence_id_and_repeat_flag(mcp):
    err, first = _call(mcp, "detect_compiler")
    assert not err
    eid = re.search(r"\[evidence_id: (E-[0-9a-f]{12})\]", first)
    assert eid
    body = json.loads(first[first.index("{"):first.rindex("}") + 1])
    reply = mcp.handle({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                        "params": {"name": "list_unknowns", "arguments": {}}})
    assert reply["result"]["content"][1]["text"].startswith("[evidence_id: E-")  # own item
    assert body["compiler"]["name"]  # real toolchain verdict for the interpreter
    err, second = _call(mcp, "detect_compiler")
    assert "[repeat #2" in second and eid.group(1) in second
    journal = srv._lane_root(Path(REAL_BINARY)) / "evidence.jsonl"
    rows = [json.loads(x) for x in journal.read_text().splitlines()]
    assert rows[-1]["evidence_id"] == eid.group(1) and rows[-1]["tool"] == "detect_compiler"


def test_unknowns_registry_round_trip(mcp):
    _, out = _call(mcp, "record_unknown", question="Which key decrypts the config?", where="0x401000",
                   next_step="decompile caller", evidence=["E-000000000001"])
    row = json.loads(out[out.index("{"):out.rindex("}") + 1])
    assert row["id"] == "U-001" and row["status"] == "open"
    _, out = _call(mcp, "resolve_unknown", id="U-001", status="partial", answer="XOR key from rodata")
    assert '"partial"' in out
    err, out = _call(mcp, "resolve_unknown", id="U-001", status="guess")
    assert err
    _, out = _call(mcp, "list_unknowns", status="partial")
    assert "U-001" in out


def test_scope_blocks_files_outside_target_and_its_unpacked_children(mcp, tmp_path, monkeypatch):
    monkeypatch.setenv("ANGERONA_TARGET_BINARY", REAL_BINARY)
    monkeypatch.setenv("ANGERONA_REQUIRE_TARGET_BINARY", "1")
    other = tmp_path / "other.bin"
    other.write_bytes(b"\x7fELF" + b"\0" * 64)
    err, out = _call(mcp, "detect_compiler", binary=str(other))
    assert err and "outside the pinned target" in out
    child = srv._lane_root(Path(REAL_BINARY)) / "unpack_target-x" / "member_0001"
    child.parent.mkdir(parents=True)
    child.write_bytes(other.read_bytes())
    assert mcp._scoped_binary({"binary": str(child)}) == child.resolve()


def test_offloaded_artifacts_stay_byte_exact(mcp, monkeypatch):
    captured = {}
    real = mcp.tool_output_governor.process

    def spy(name, text, **kw):
        captured["text"] = text
        return real(name, text, **kw)

    monkeypatch.setattr(mcp.tool_output_governor, "process", spy)
    _call(mcp, "list_unknowns")
    assert not captured["text"].startswith("[evidence_id")  # header is added after governance


def test_ida_proxy_serves_same_shared_tools():
    from src.mcp import ida_proxy

    for tool in ("triage_target", "unpack_target", "record_unknown"):
        assert tool in ida_proxy.LOCAL_TOOL_NAMES
    assert "obfuscation_triage" not in ida_proxy.LOCAL_TOOL_NAMES  # needs a whole-target Ghidra pass


def test_prompts_carry_method_and_reviewer_checks_evidence():
    from src.agents import prompts

    for engine in ("ida", "ghidra"):
        assert "triage_target" in prompts.analyst_system_prompt(engine)
        assert "two independent evidences" in prompts.reviewer_system_prompt(engine)


def test_decompile_prefers_selective_path_then_falls_back(mcp):
    calls = []

    class Engine:
        def load_meta(self, binary):
            return {"functions": [{"name": "main.main", "entry": "004a78a0"}]}

        def analyze(self, binary, **kw):
            calls.append(("selective", kw["target_functions"]))
            return {"functions": [{"name": "main.main", "entry": "004a78a0", "decompiled": "void f(){}"}]}

        def decompile_function(self, binary, name):
            calls.append(("full", name))
            return {"name": name, "decompiled": "full"}

    mcp.engine = Engine()
    assert mcp._function(REAL_BINARY, "main.main")["decompiled"] == "void f(){}"
    assert calls == [("selective", ["0x004a78a0"])]
    calls.clear()
    assert mcp._function(REAL_BINARY, "not_in_meta")["decompiled"] == "full"
    assert calls == [("full", "not_in_meta")]


def test_read_bytes_maps_virtual_addresses_on_real_binary(mcp):
    from src.analysis.va_read import ranges_for, read_va

    data = Path(REAL_BINARY).read_bytes()
    va, offset, size = next(r for r in ranges_for(data) if r[2] >= 16)
    assert read_va(data, va + 4, 8) == data[offset + 4:offset + 12]
    err, out = _call(mcp, "read_bytes", address=hex(va + 4), length=8)
    assert not err and data[offset + 4:offset + 12].hex() in out
    err, out = _call(mcp, "read_bytes", address="0x10")  # below any mapped region
    assert err and "not backed by file bytes" in out


def test_go_string_header_decoding():
    import struct

    from src.analysis.va_read import go_string_at

    # Tiny PE: one section at RVA 0x1000 (file 0x200) holding a Go {ptr,len} header and the bytes.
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
    body = bytearray(0x100)
    body[0:16] = struct.pack("<QQ", image_base + 0x1020, 7)
    body[0x20:0x27] = b"Noice!!"
    assert go_string_at(bytes(hdr) + bytes(body), image_base + 0x1000) == "Noice!!"


def test_declared_companion_file_is_readable_by_offset(mcp, tmp_path, monkeypatch):
    bytecode = tmp_path / "crackme.masm"
    bytecode.write_bytes(b"MASM\x01\x13\x00\x10\x00" + bytes(range(16)))
    monkeypatch.setenv("ANGERONA_TARGET_BINARY", REAL_BINARY)
    monkeypatch.setenv("ANGERONA_REQUIRE_TARGET_BINARY", "1")
    err, out = _call(mcp, "read_bytes", binary=str(bytecode), offset="0", length=4)
    assert err and "companions" in out                       # undeclared: refused
    monkeypatch.setenv("ANGERONA_TARGET_COMPANIONS", str(bytecode))
    err, out = _call(mcp, "read_bytes", binary=str(bytecode), offset="0", length=4)
    assert not err and b"MASM".hex() in out
    err, out = _call(mcp, "read_bytes", binary=str(bytecode), offset="0x1000")
    assert err and "outside file" in out


def test_lane_files_are_listable_and_readable_only_inside_the_lane(mcp, tmp_path):
    lane = srv._lane_root(Path(REAL_BINARY)) / "android_audit-app.apk" / "java" / "com" / "x"
    lane.mkdir(parents=True)
    (lane / "Checker.java").write_text("class Checker {\n  boolean ok() { return true; }\n}\n")
    err, out = _call(mcp, "list_lane_files", pattern="**/*.java")
    assert not err and "Checker.java" in out
    err, out = _call(mcp, "read_text", path=str(lane / "Checker.java"), start_line=2, max_lines=1)
    assert not err and "boolean ok()" in out and "class Checker" not in out
    outside = tmp_path / "secret.txt"
    outside.write_text("nope")
    err, out = _call(mcp, "read_text", path=str(outside))
    assert err and "lane folder" in out


def test_import_gate_on_real_binary_and_resolver_warning():
    from src.analysis import va_read

    gate = va_read.import_gate(Path(REAL_BINARY).read_bytes())
    assert gate["status"] == "parsed" and gate["imported_functions"] > 0 and gate["libraries"]
    assert va_read.import_gate(Path(REAL_BINARY).read_bytes(), packed=True)["quality"] == "unreadable"
    orig = va_read._pe_imports
    try:
        va_read._pe_imports = lambda data: [("KERNEL32.dll", "LoadLibraryA"), ("KERNEL32.dll", "GetProcAddress")]
        warn = va_read.import_gate(b"MZ" + b"\0" * 64)
        assert warn["runtime_resolvers"] == ["GetProcAddress", "LoadLibraryA"] and "resolved at run time" in warn["warning"]
    finally:
        va_read._pe_imports = orig


def test_case_notes_round_trip_and_reject_empty(mcp):
    err, out = _call(mcp, "save_case_note", summary="Go 1.22 checker; XChaCha20 key from hex input",
                     tags=["go", "xchacha20", "crackme"], worked="go_summary then read_bytes on Go string headers")
    assert not err and '"saved"' in out
    err, out = _call(mcp, "search_case_notes", query="go xchacha20")
    assert not err and "XChaCha20 key" in out
    err, out = _call(mcp, "search_case_notes", query="flutter")
    assert '"matches": []' in out
    err, out = _call(mcp, "save_case_note", summary="x", tags=[])
    assert err
