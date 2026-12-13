#!/usr/bin/env python3
"""End-to-end Angerona harness for Windows PE installers.

This is a *driver* around Angerona's own modules; it does not reimplement the
analysis or the AI reconstruction. It fills the gaps the CLI does not yet cover
on Windows:

  1. Windows shims for the POSIX-only paths (analyzeHeadless.bat, directory
     fsync, fcntl-based observability, UTF-8 file writes).
  2. PE overlay extraction using the same footer/record format that the
     decompiled installer unpacker uses (marker + u32 offset + zlib records).
  3. Full Ghidra decompiler export through `GhidraEngine` and
     `_export_analysis_into`.
  4. AI reconstruction through `reconstruct_binary` + CloudflareAIClient.

Usage (from the repository root):

    python scripts/angerona_autore.py C:\\path\\to\\installer.exe \
        --creds C:\\path\\to\\cloudflare_creds.txt \
        --output reversed/installer_run \
        --max-functions 40

Use `--max-functions 0` for all application functions (slow and expensive).
Use `--skip-reconstruct` for a deterministic-only export.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time
import types
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


# ---------------------------------------------------------------------------
# Windows shims
# ---------------------------------------------------------------------------

def install_windows_shims() -> None:
    if os.name != "nt":
        return

    # 1. fcntl is imported at module import time by export/observability.
    if "fcntl" not in sys.modules:
        fcntl_stub = types.ModuleType("fcntl")
        fcntl_stub.LOCK_EX = 2
        fcntl_stub.LOCK_UN = 8
        fcntl_stub.flock = lambda fd, op: None
        sys.modules["fcntl"] = fcntl_stub

    # 2. Ghidra's Unix launcher cannot be executed by CreateProcess.
    from src.config import Config

    def _windows_analyze_headless(self):
        if not self.ghidra_install:
            return None
        name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
        return Path(self.ghidra_install) / "support" / name

    Config.analyze_headless = property(_windows_analyze_headless)

    # 3. Workspace directory fsync via os.open(O_DIRECTORY) is POSIX-only.
    import src.workspace as workspace_mod
    import src.models.checkpoint_db as checkpoint_mod

    class _NullLedger:
        trace_id = "0" * 32

        def emit(self, **kwargs):
            return {"sequence": 0, **kwargs}

        def verify(self):
            return {"valid": True, "events": 0, "trace_id": self.trace_id}

        def import_child_spools(self, root):
            return 0

        def rebuild_mirror(self):
            return None

        def events(self, *, since=0, limit=1000):
            return []

        def start_span(self, **kwargs):
            return _NullSpan()

        def close(self):
            return None

    class _NullSpan:
        span_id = "0" * 32

        def event(self, *args, **kwargs):
            return None

        def finish(self, *args, **kwargs):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    null = _NullLedger()
    workspace_mod.ledger_for_workspace = lambda root: null
    checkpoint_mod.ledger_for_workspace = lambda root: null
    workspace_mod.RunWorkspace.observability = property(lambda self: null)

    def _save_meta_windows(self) -> None:
        import uuid

        from src.observability import content_descriptor

        with self._meta_lock:
            target = self.root / "run.json"
            before = content_descriptor(target.read_bytes()) if target.exists() else None
            tmp = self.root / f".run.json.{uuid.uuid4().hex}.tmp"
            try:
                with tmp.open("w", encoding="utf-8") as handle:
                    json.dump(self.meta, handle, indent=2)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, target)
            finally:
                tmp.unlink(missing_ok=True)
            after = content_descriptor(target.read_bytes())
            self.observability.emit(
                component="workspace",
                category="state",
                action="run_metadata_replaced",
                attributes={"path": "run.json", "before": before, "after": after},
            )

    workspace_mod.RunWorkspace._save_meta = _save_meta_windows

    # 4. Windows defaults to cp1252 for text files; decompiled code is UTF-8.
    orig_write_text = Path.write_text
    orig_read_text = Path.read_text

    def _write_text_utf8(self, data, encoding=None, errors=None, newline=None):
        return orig_write_text(
            self, data, encoding=encoding or "utf-8",
            errors=errors or "replace", newline=newline,
        )

    def _read_text_utf8(self, encoding=None, errors=None):
        return orig_read_text(
            self, encoding=encoding or "utf-8",
            errors=errors or "replace",
        )

    Path.write_text = _write_text_utf8
    Path.read_text = _read_text_utf8


# ---------------------------------------------------------------------------
# PE overlay extraction
# ---------------------------------------------------------------------------

def _pe_sections(data: bytes) -> list[dict]:
    if data[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return []
    count = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    table = e_lfanew + 24 + opt_size
    sections = []
    for index in range(count):
        off = table + index * 40
        name = data[off:off + 8].rstrip(b"\x00").decode("latin-1", "replace")
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append({
            "name": name, "vsize": vsize, "va": va,
            "rawsize": rawsize, "rawptr": rawptr,
        })
    return sections


def extract_pe_overlay(
    binary: Path,
    outdir: Path,
    *,
    marker: bytes = b"!--END FILE--!",
    search_tail: int = 0x5000,
) -> dict:
    """Extract zlib-compressed records from a PE overlay footer.

    The footer format is the one recovered from the IDM installer stub:
      [records...] [u32 payload_offset] [marker] [u32?]
    Each record:
      u32 out_size, u32 comp_size, 8 metadata dwords, zlib data.
    """
    data = binary.read_bytes()
    marker_at = data.rfind(marker)
    if marker_at < 0 or marker_at < len(data) - search_tail:
        return {"status": "not_applicable", "reason": "marker not found in tail"}
    payload_offset = struct.unpack_from("<I", data, marker_at - 4)[0]
    if not 0 < payload_offset < marker_at:
        return {"status": "not_applicable", "reason": "invalid payload offset"}

    outdir.mkdir(parents=True, exist_ok=True)
    offset = payload_offset
    index = 0
    rows = []
    total = 0
    while offset + 0x20 <= marker_at and index < 4096:
        out_size, comp_size = struct.unpack_from("<II", data, offset)
        if not (0 < out_size < 512 * 1024 * 1024 and 0 < comp_size < 512 * 1024 * 1024):
            break
        compressed = data[offset + 0x20:offset + 0x20 + comp_size]
        if len(compressed) != comp_size:
            break
        raw = None
        for wbits in (15, -15, 31):
            try:
                raw = zlib.decompress(compressed, wbits)
                break
            except Exception:
                continue
        if raw is None:
            break
        target = outdir / f"payload_{index:04d}.bin"
        target.write_bytes(raw)
        total += len(raw)
        rows.append({
            "index": index,
            "file": target.name,
            "out_size": len(raw),
            "comp_size": comp_size,
            "offset": offset,
            "sha256": __import__("hashlib").sha256(raw).hexdigest(),
        })
        offset += 0x20 + comp_size
        index += 1

    manifest = {
        "status": "ok" if rows else "empty",
        "binary": str(binary),
        "marker_offset": marker_at,
        "payload_offset": payload_offset,
        "file_count": len(rows),
        "total_bytes": total,
        "files": rows,
    }
    (outdir / "PAYLOAD_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    return manifest


# ---------------------------------------------------------------------------
# Ghidra export
# ---------------------------------------------------------------------------

def export_decompiled(binary: Path, outdir: Path, *, force: bool = False) -> dict:
    from src.analysis.export import _export_analysis_into
    from src.config import load_config
    from src.engines.ghidra import GhidraEngine

    engine = GhidraEngine(load_config("ghidra"))
    data = engine.analyze(str(binary), decompile=True, max_functions=0, force=force)
    manifest = _export_analysis_into(
        engine, str(binary), outdir,
        decompile=True, max_functions=0, analysis_data=data,
        producer="angerona_harness_export",
    )
    return {
        "manifest": manifest,
        "analysis_json": str(outdir / "analysis.json"),
        "functions": len(data.get("functions", [])),
        "decompiled": sum(1 for f in data.get("functions", []) if f.get("decompiled")),
    }


# ---------------------------------------------------------------------------
# AI reconstruction (tool's own reconstruct_binary)
# ---------------------------------------------------------------------------

def reconstruct(
    binary: Path,
    analysis_json: Path,
    creds: Path,
    outdir: Path,
    *,
    max_functions: int,
    max_rounds: int,
    primary_model: str,
    reviewer_model: str,
    repair_model: str,
    thinking: str,
    verify_behavior: bool,
    security_review: bool,
) -> dict:
    from src.agents.cloudflare_ai import CloudflareAIClient
    from src.analysis.reconstructor import ReconstructConfig, reconstruct_binary

    cfg = ReconstructConfig(
        engine="ghidra",
        primary_model=primary_model,
        reviewer_model=reviewer_model,
        repair_model=repair_model,
        thinking=thinking,
        max_rounds=max_rounds,
        verify_behavior=verify_behavior,
        run_security_review=security_review,
        max_functions=max_functions,
        creds_file=str(creds),
        output_dir=str(outdir),
        preexported_analysis=str(analysis_json),
    )
    client = CloudflareAIClient(
        creds_file=str(creds),
        primary_model=primary_model,
        default_thinking=thinking,
    )
    result = reconstruct_binary(binary, cfg, ai_client=client, progress_cb=print)
    payload = result.as_dict()
    (outdir / "RECONSTRUCTION_RESULT.json").write_text(
        json.dumps(payload, indent=2, default=str), encoding="utf-8"
    )
    return {
        "project_dir": result.project_dir,
        "whole_build_status": result.whole_build_status,
        "summary_metrics": result.summary_metrics,
        "functions": len(result.functions),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="Target PE installer")
    parser.add_argument("--creds", help="Cloudflare credentials file")
    parser.add_argument("--output", required=True, help="Output directory")
    parser.add_argument("--max-functions", type=int, default=40,
                        help="AI reconstruction cap (0 = all; slow/expensive)")
    parser.add_argument("--max-rounds", type=int, default=2)
    parser.add_argument("--primary-model", default="@cf/zai-org/glm-5.3")
    parser.add_argument("--reviewer-model", default="@cf/deepseek-ai/deepseek-v4.1-flash-1017")
    parser.add_argument("--repair-model", default="@cf/qwen/qwen3.8-27b")
    parser.add_argument("--thinking", default="max")
    parser.add_argument("--verify-behavior", action="store_true",
                        help="Enable Unicorn/GDB/CLI behavioral verification")
    parser.add_argument("--security-review", action="store_true")
    parser.add_argument("--skip-extract", action="store_true")
    parser.add_argument("--skip-export", action="store_true")
    parser.add_argument("--skip-reconstruct", action="store_true")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    install_windows_shims()
    binary = Path(args.binary).expanduser().resolve()
    if not binary.is_file():
        print(f"error: binary not found: {binary}", file=sys.stderr)
        return 2
    output = Path(args.output).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)

    report: dict = {
        "binary": str(binary),
        "sha256": __import__("hashlib").sha256(binary.read_bytes()).hexdigest(),
        "started": time.strftime("%Y-%m-%d %H:%M:%S"),
        "steps": {},
    }

    if not args.skip_extract:
        print("[harness] extracting PE overlay ...", flush=True)
        overlay = extract_pe_overlay(binary, output / "extracted_payload")
        report["steps"]["overlay"] = overlay
        print(
            f"[harness] overlay: {overlay.get('status')} "
            f"files={overlay.get('file_count', 0)} "
            f"bytes={overlay.get('total_bytes', 0)}",
            flush=True,
        )

    analysis_json = output / "decompiled" / "analysis.json"
    if not args.skip_export:
        print("[harness] Ghidra full decompile export ...", flush=True)
        export_result = export_decompiled(
            binary, output / "decompiled", force=args.force
        )
        report["steps"]["export"] = export_result
        analysis_json = Path(export_result["analysis_json"])
        print(
            f"[harness] export: {export_result['functions']} functions, "
            f"{export_result['decompiled']} decompiled",
            flush=True,
        )
    elif not args.skip_reconstruct and not analysis_json.is_file():
        print(f"error: --skip-export but {analysis_json} is missing", file=sys.stderr)
        return 2

    if not args.skip_reconstruct:
        if not args.creds:
            print("error: --creds is required unless --skip-reconstruct", file=sys.stderr)
            return 2
        print("[harness] AI reconstruction ...", flush=True)
        report["steps"]["reconstruct"] = reconstruct(
            binary, analysis_json, Path(args.creds), output / "reconstructed",
            max_functions=args.max_functions,
            max_rounds=args.max_rounds,
            primary_model=args.primary_model,
            reviewer_model=args.reviewer_model,
            repair_model=args.repair_model,
            thinking=args.thinking,
            verify_behavior=args.verify_behavior,
            security_review=args.security_review,
        )
        print(f"[harness] reconstruct: {report['steps']['reconstruct']}", flush=True)

    report["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
    (output / "HARNESS_REPORT.json").write_text(
        json.dumps(report, indent=2, default=str), encoding="utf-8"
    )
    print(f"[harness] report: {output / 'HARNESS_REPORT.json'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
