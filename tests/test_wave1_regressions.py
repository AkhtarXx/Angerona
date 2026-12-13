"""Wave 1 regression tests for the Windows/graph/sink/reconstruction fixes."""

from __future__ import annotations

import os

import pytest


def test_config_runs_dir_is_a_real_path():
    from src.config import load_config

    cfg = load_config("ghidra")
    assert cfg.runs_dir.name == "runs"
    assert cfg.runs_dir.parent == cfg.state_dir


def test_analyze_headless_prefers_bat_on_windows(tmp_path):
    if os.name != "nt":
        pytest.skip("Windows-specific launcher selection")
    from src.config import Config

    support = tmp_path / "support"
    support.mkdir()
    (support / "analyzeHeadless").write_text("#!/bin/sh\n")
    (support / "analyzeHeadless.bat").write_text("@echo off\n")
    cfg = Config(
        engine="ghidra",
        ghidra_install=tmp_path,
        java_home=None,
        ida_install=None,
        ida_mcp_python=None,
        bindiff=None,
        binexport_ghidra=None,
        scripts_dir=tmp_path,
        state_dir=tmp_path,
        projects_dir=tmp_path,
        cache_dir=tmp_path,
    )
    assert cfg.analyze_headless is not None
    assert cfg.analyze_headless.name == "analyzeHeadless.bat"


def test_analysis_graph_deduplicates_identical_edges():
    from src.models.analysis_graph import AnalysisGraph, Edge, Node

    graph = AnalysisGraph()
    graph.add_node(Node(id="function:a", kind="function", address="0x1", name="a"))
    graph.add_node(Node(id="function:b", kind="function", address="0x2", name="b"))
    edge = Edge(src="function:a", dst="function:b", kind="calls")
    graph.add_edge(edge)
    graph.add_edge(edge)
    assert graph.edge_count == 1
    graph.add_edge(
        Edge(src="function:a", dst="function:b", kind="references", address="0x10")
    )
    graph.add_edge(
        Edge(src="function:a", dst="function:b", kind="references", address="0x20")
    )
    assert graph.edge_count == 3


def test_analysis_graph_normalizes_ram_and_zero_padded_addresses():
    from src.models.analysis_graph import _norm_addr

    assert _norm_addr("ram:00401000") == "0x401000"
    assert _norm_addr("00401000") == "0x401000"
    assert _norm_addr("0x00401000") == "0x401000"
    assert _norm_addr("addr(00401000)") == "0x401000"


def test_import_call_edges_make_sinks_reachable():
    from src.models.analysis_graph import AnalysisGraph

    data = {
        "metadata": {"sha256": "0" * 64},
        "functions": [
            {
                "name": "main",
                "entry": "0x401000",
                "callees": ["_memcpy"],
                "callers": [],
                "xrefs_to": [],
            }
        ],
        "imports": [{"name": "_memcpy"}],
        "exports": [],
        "symbols": [],
        "strings": [],
    }
    graph = AnalysisGraph()
    graph.from_engine_json(data)
    assert any(
        edge.src == "function:0x401000"
        and edge.dst == "import:_memcpy"
        and edge.kind == "calls"
        for edge in graph.edges
    )


def test_sink_normalization_strips_crt_underscores():
    from src.analysis.sink_hunter import SinkHunter

    hunter = SinkHunter.__new__(SinkHunter)
    assert hunter._normalize_name("_memcpy") == "memcpy"
    assert hunter._normalize_name("__imp_memcpy") == "memcpy"
    assert hunter._normalize_name("_sprintf") == "sprintf"


def test_reconstructed_code_validation_rejects_json():
    from src.analysis.reconstructor import _valid_reconstructed_code

    assert not _valid_reconstructed_code('{"code": "x"}', "f")
    assert _valid_reconstructed_code("void f(void) { return; }", "f")
    assert not _valid_reconstructed_code("void g(void) { }", "f")


def test_vulnerability_erasure_never_gets_a_verified_badge():
    from src.analysis.reconstructor import compute_trust_badge

    assert (
        compute_trust_badge(
            compiled=True,
            structural_verified=True,
            structural_score=0.99,
            behavioral_equivalent=True,
            behavioral_status="equivalent",
            vuln_erasure_detected=True,
        )
        == "DRAFT"
    )


def test_pe_header_inference_includes_windows_h():
    from src.analysis.binary_globals import infer_required_headers

    prelude, includes = infer_required_headers([], [], binary_format="pe")
    assert prelude == []
    assert "#include <windows.h>" in includes


def test_link_stubs_are_generated_for_undefined_symbols(tmp_path):
    from src.analysis.reconstructor import _synthesize_link_stubs

    stderr = (
        "undefined reference to `DAT_00413098'\n"
        "undefined reference to `operator_new'\n"
        "undefined reference to `WinMain@16'\n"
    )
    path = _synthesize_link_stubs(stderr, tmp_path)
    assert path is not None
    text = path.read_text()
    assert "DAT_00413098" in text
    assert "operator_new" in text
    assert "WinMain" in text


def test_code_block_extraction_never_returns_json():
    from src.agents.cloudflare_ai import extract_code_block

    assert extract_code_block('```json\n{"code": "x"}\n```') == ""
    assert "void f" in extract_code_block("```c\nvoid f(void) {}\n```")


def test_json_extraction_strips_control_characters():
    from src.agents.cloudflare_ai import extract_json_object

    parsed = extract_json_object('{"code": "a\x00b"}')
    assert parsed["code"] == "ab"


def test_pe32_type_widths_are_llp64_aware():
    from src.analysis.type_flow_unifier import _normalize_c_type

    assert _normalize_c_type("long", pointer_size=4, binary_format="pe") == (
        "int32_t",
        4,
    )
    assert _normalize_c_type("unsigned long", pointer_size=4, binary_format="pe") == (
        "uint32_t",
        4,
    )
    assert _normalize_c_type("char *", pointer_size=4, binary_format="pe") == (
        "char *",
        4,
    )
    assert _normalize_c_type("size_t", pointer_size=4, binary_format="pe") == (
        "size_t",
        4,
    )
    # PE64 is LLP64: pointers are 8 bytes but long is still 4.
    assert _normalize_c_type("long", pointer_size=8, binary_format="pe") == (
        "int32_t",
        4,
    )
    assert _normalize_c_type("char *", pointer_size=8, binary_format="pe") == (
        "char *",
        8,
    )


def test_pe32_typeflow_recovers_4_byte_pointer_fields():
    from src.analysis.type_flow_unifier import recover_project_structs

    funcs = [{
        "name": "f",
        "decompiled": "void f(void) { char *p = 0; *(long *)(p + 4) = 1; }",
    }]
    result = recover_project_structs(funcs, pointer_size=4, binary_format="pe")
    widths = [field.width for struct in result.structs for field in struct.fields]
    assert widths
    assert all(width == 4 for width in widths)


def test_openai_compatible_provider_resolution():
    from src.agents.ai_provider import OpenAICompatibleProvider, resolve_ai_provider

    provider = resolve_ai_provider(
        provider="openai-compatible",
        model="local-model",
        api_base="http://127.0.0.1:9/v1",
        api_key_env="ANGERONA_TEST_KEY",
    )
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.base_url == "http://127.0.0.1:9/v1"
    assert provider.model == "local-model"


def test_non_loopback_ai_endpoint_is_refused_by_default():
    import pytest

    from src.agents.ai_provider import resolve_ai_provider

    with pytest.raises(ValueError, match="non-loopback"):
        resolve_ai_provider(
            provider="openai-compatible",
            model="remote-model",
            api_base="http://example.com/v1",
        )


def test_model_preprocessor_directives_are_stripped_and_rejected():
    from src.analysis.reconstructor import (
        _strip_leading_includes_and_dupes,
        _valid_reconstructed_code,
    )

    text = '#define F "/etc/passwd"\n#include F\nvoid f(void) { return; }'
    cleaned = _strip_leading_includes_and_dupes(text)
    assert "#" not in cleaned
    assert not _valid_reconstructed_code(text, "f")


def test_language_hints_identify_pyinstaller_dotnet_go():
    from src.analysis.compiler_matcher import DetectedBuildProfile, _detect_language_hints

    pyi = DetectedBuildProfile(binary_path="")
    _detect_language_hints(b"PyInstaller PYZ-00 MEIPASS python3 pyi-", pyi)
    assert (pyi.language, pyi.compiler_family) == ("python", "pyinstaller")

    dotnet = DetectedBuildProfile(binary_path="")
    _detect_language_hints(
        b"System.Private.CoreLib System.Runtime", dotnet
    )
    assert (dotnet.language, dotnet.compiler_family) == ("csharp", "dotnet-aot")

    go = DetectedBuildProfile(binary_path="")
    _detect_language_hints(
        b"go1.22.2 runtime.main runtime.goexit gopclntab", go
    )
    assert (go.language, go.compiler_family) == ("go", "go")


def test_packing_detection_recognizes_runtime_images():
    from src.analysis.packing_detect import detect_packing

    pyi = detect_packing(b"PyInstaller PYZ-00 MEIPASS")
    assert pyi.family == "pyinstaller"
    assert pyi.strength >= 0.9

    go = detect_packing(b"go1.22.2 runtime.main runtime.goexit")
    assert go.family == "go-runtime"
    assert go.strength <= 0.15

    dotnet = detect_packing(b"System.Private.CoreLib System.Runtime")
    assert dotnet.family == "dotnet-aot"
    assert dotnet.strength <= 0.15


def test_disassembly_creates_real_instruction_nodes():
    from src.analysis.cfg_spine import CFGSpine
    from src.models.analysis_graph import AnalysisGraph

    data = {
        "metadata": {"name": "t", "image_base": "0x1000", "pointer_size": 4},
        "functions": [{
            "name": "f",
            "entry": "0x1000",
            "size": 3,
            "callees": [],
            "callers": [],
            "xrefs_to": [],
            "disassembly": [
                {"address": "0x1000", "mnemonic": "mov", "operands": "eax, 1", "size": 2},
                {"address": "0x1002", "mnemonic": "ret", "operands": "", "size": 1},
            ],
        }],
        "imports": [],
        "exports": [],
        "symbols": [],
        "strings": [],
    }
    graph = AnalysisGraph()
    graph.from_engine_json(data)
    fn = graph.get_node("function:0x1000")
    assert fn is not None
    instructions = [
        n for n in graph.neighbors(fn.id, edge_kind="contains")
        if n.kind == "instruction"
    ]
    assert len(instructions) == 2
    cfg = CFGSpine(graph).build_function_cfg(fn)
    assert cfg.blocks
    assert any(len(block.instructions) >= 1 for block in cfg.blocks.values())


def test_graph_sqlite_snapshot_is_queryable(tmp_path):
    import sqlite3

    from src.models.analysis_graph import AnalysisGraph, Edge, Node

    graph = AnalysisGraph()
    graph.add_node(Node(id="function:a", kind="function", address="0x1000", name="a"))
    graph.add_node(Node(id="function:b", kind="function", address="0x2000", name="b"))
    graph.add_edge(Edge(src="function:a", dst="function:b", kind="calls"))
    db = tmp_path / "graph.sqlite3"
    graph.save_sqlite(db)
    conn = sqlite3.connect(db)
    try:
        rows = conn.execute(
            "SELECT src FROM edges WHERE dst=? AND kind='calls'",
            ("function:b",),
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("function:a",)]


def test_msvc_class_vftable_names_are_recovered():
    from src.models.analysis_graph import AnalysisGraph
    from src.models.cpp_recovery import CppRecoveryAgent

    agent = CppRecoveryAgent(AnalysisGraph())
    assert agent._is_vtable_name("CIDMStaticControl::vftable")
    assert (
        agent._extract_class_from_vtable_name("CIDMStaticControl::vftable")
        == "CIDMStaticControl"
    )
    assert agent._is_vtable_name("CAboutDlg::vftable_meta_ptr")


def test_normalize_disasm_accepts_engine_dict_instructions():
    from src.analysis.library_signatures import _normalize_disasm

    def insns(base: int):
        return [
            {"address": hex(base), "mnemonic": "PUSH", "operands": "RBP"},
            {"address": hex(base + 1), "mnemonic": "MOV", "operands": "RBP, RSP"},
            {"address": hex(base + 4), "mnemonic": "CALL", "operands": hex(base + 0x2000)},
        ]

    a = _normalize_disasm(insns(0x1000))
    b = _normalize_disasm(insns(0x5000))
    assert a == b, "normalization must be relocation-invariant"
    assert "0x" not in a
    assert "address" not in a
    assert a.startswith("push GEN_REG")
    # Same function expressed as text lines must normalize identically.
    text = _normalize_disasm(["PUSH RBP", "MOV RBP, RSP", "CALL 0x12000"])
    assert text == a


def test_normalize_disasm_accepts_engine_dict_instructions_str_json():
    import json as _json

    from src.analysis.library_signatures import _normalize_disasm

    payload = _json.dumps([
        {"address": "0x1000", "mnemonic": "RET", "operands": ""},
    ])
    assert _normalize_disasm(payload) == "ret"


def test_machine_graded_corpus_report_passes():
    import subprocess
    import sys as _sys
    from pathlib import Path as _Path

    root = _Path(__file__).resolve().parents[1]
    corpus = root / "benchmarks" / "ctf_corpus"
    if not (
        (corpus / "flare_frog" / "frog.exe").is_file()
        and (corpus / "google_x86perm.bin").is_file()
    ):
        import pytest as _pytest

        _pytest.skip("corpus binaries not present (gitignored; download first)")
    result = subprocess.run(
        [_sys.executable, str(root / "scripts" / "ctf_corpus_report.py")],
        capture_output=True,
        text=True,
        cwd=root,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    assert "PASS" in result.stdout


def test_packing_gate_refuses_x86perm():
    from src.analysis.reconstructor import ReconstructConfig

    cfg = ReconstructConfig()
    assert cfg.allow_packed_reconstruction is False


def test_text_artifacts_are_not_c_targets(tmp_path):
    from src.analysis.compiler_matcher import detect_build_profile

    text = tmp_path / "rule.yara"
    text.write_text("rule a { condition: true }", encoding="utf-8")
    profile = detect_build_profile(text)
    assert profile.binary_format == "text"
    assert profile.language == "yara"
    assert any("YARA" in item for item in profile.evidence)

    blob = tmp_path / "firmware.bin"
    blob.write_bytes(b"\x00\x01\x02\x03\xff\xfe" * 64)
    profile = detect_build_profile(blob)
    assert profile.binary_format == "raw"
    assert profile.language == "unknown"


def test_html_and_js_text_artifacts_are_classified(tmp_path):
    from src.analysis.compiler_matcher import detect_build_profile

    page = tmp_path / "page.html"
    page.write_text("<html><script>var x = 1;</script></html>", encoding="utf-8")
    assert detect_build_profile(page).language == "html"

    js = tmp_path / "x.js"
    js.write_text("function a() { var b = 2; }\n", encoding="utf-8")
    assert detect_build_profile(js).language == "javascript"


def test_msvc_classes_are_harvested_from_decompiled_vftable_text():
    from src.models.analysis_graph import AnalysisGraph
    from src.models.cpp_recovery import CppRecoveryAgent

    data = {
        "metadata": {"name": "mfc", "image_base": "0x400000", "pointer_size": 4},
        "functions": [{
            "name": "f",
            "entry": "0x401000",
            "decompiled": "void f(void) { void *p = (void *)&CIDMStaticControl::vftable; }",
            "callees": [],
            "callers": [],
            "xrefs_to": [],
        }],
        "imports": [],
        "exports": [],
        "symbols": [],
        "strings": [],
    }
    graph = AnalysisGraph()
    graph.from_engine_json(data)
    classes = CppRecoveryAgent(graph).build_hierarchy()
    assert "CIDMStaticControl" in classes
    assert classes["CIDMStaticControl"].role_reason == "decompiled_vftable_text_only"


def test_openai_compatible_provider_chat_parses_response():
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from src.agents.ai_provider import OpenAICompatibleProvider

    captured = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            captured["body"] = json.loads(self.rfile.read(length))
            body = json.dumps({
                "model": "local-model",
                "choices": [{
                    "message": {"content": "{\"ok\": true}"},
                    "finish_reason": "stop",
                }],
                "usage": {
                    "prompt_tokens": 3,
                    "completion_tokens": 4,
                    "total_tokens": 7,
                },
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        provider = OpenAICompatibleProvider(
            base_url=f"http://127.0.0.1:{server.server_port}/v1",
            api_key="test",
            model="local-model",
        )
        response = provider.chat(
            [{"role": "user", "content": "hi"}],
            model="local-model",
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert response.content == "{\"ok\": true}"
    assert response.total_tokens == 7
    assert provider.usage.calls == 1
    assert captured["body"]["messages"][0]["content"] == "hi"


def test_materialize_binary_evidence_refuses_native_without_raising(tmp_path):
    from src.analysis.android_binary_inventory import materialize_binary_evidence

    root = tmp_path / "android_artifacts"
    root.mkdir()
    (root / "libnative.so").write_bytes(b"\x7fELF" + b"\x00" * 64)
    inventory = materialize_binary_evidence(root, native_lane_refused=True)
    records = inventory.get("files", [])
    assert any(
        record.get("limitation") == "native-lane-refused" for record in records
    )
