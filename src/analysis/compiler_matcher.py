"""Compiler, architecture, ABI, and optimization auto-matcher for reconstruction.

Structural binary diffing (Google BinDiff and Angerona Native StructDiff) is
sensitive to toolchain drift: compiling exact original source with the wrong
compiler (GCC vs Clang), wrong optimization level (-O0 vs -O2), or wrong
architecture/hardening flags produces visibly different CFGs and instruction
streams.

This module inspects the target binary to infer its toolchain profile and
generates ranked, host-available compiler build candidates so reconstruction
verification compiles with the closest matching toolchain and optimization level.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..subprocess_observability import observed_run
from .compiler_personality import CompilerPersonalityDetector


_ELF_MACHINES = {
    3: "i386",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv64",
}

_GCC_COMMENT_RE = re.compile(rb"GCC:\s*\([^)]*\)\s*([0-9][0-9.\-+a-zA-Z~]*)")
_CLANG_COMMENT_RE = re.compile(rb"(?:clang|LLVM)\s+version\s+([0-9][0-9.\-+a-zA-Z~]*)", re.I)
_RUSTC_COMMENT_RE = re.compile(rb"rustc\s+version\s+([0-9][0-9.\-+a-zA-Z~]*)")
_MSVC_MARKER_RE = re.compile(rb"(?:Microsoft\s+\(R\)\s+Optimizing\s+Compiler|VCRUNTIME140|ucrtbase\.dll)", re.I)
_DOTNET_SINGLEFILE_BUNDLE_SIG = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)
_DOTNET_SINGLEFILE_BUNDLE_SIG_SHORT = bytes.fromhex(
    "8b1202b96a612038727b930214d7a032"
)
_DART_AOT_MARKERS = (
    b"_kDartVmSnapshotData",
    b"_kDartVmSnapshotInstructions",
    b"_kDartIsolateSnapshotData",
    b"_kDartIsolateSnapshotInstructions",
)


@dataclass
class DetectedBuildProfile:
    """Inferred target binary format, architecture, compiler, and build flags."""

    binary_path: str
    binary_format: str = "unknown"       # elf | pe | macho | raw
    architecture: str = "unknown"        # x86_64 | i386 | aarch64 | arm | unknown
    language: str = "c"                  # c | cpp | rust | go | dart | dotnet | csharp | python
    compiler_family: str = "unknown"     # gcc | clang | msvc | rustc | go | flutter-aot | dotnet-singlefile | unknown
    compiler_version: str = ""
    is_pie: bool = True
    has_stack_protector: bool = False
    is_stripped: bool | None = None
    estimated_opt_order: list[str] = field(default_factory=lambda: ["-O0", "-O1", "-O2", "-Os"])
    evidence: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if isinstance(self.compiler_version, (bytes, bytearray)):
            self.compiler_version = bytes(self.compiler_version).decode("utf-8", errors="replace")

    @property
    def c_applicable(self) -> bool:
        return self.language in {"c", "cpp"}

    def as_dict(self) -> dict[str, Any]:
        version_str = (
            bytes(self.compiler_version).decode("utf-8", errors="replace")
            if isinstance(self.compiler_version, (bytes, bytearray))
            else str(self.compiler_version)
        )
        return {
            "binary_path": self.binary_path,
            "binary_format": self.binary_format,
            "architecture": self.architecture,
            "language": self.language,
            "compiler_family": self.compiler_family,
            "compiler_version": version_str,
            "c_applicable": self.c_applicable,
            "is_pie": self.is_pie,
            "has_stack_protector": self.has_stack_protector,
            "is_stripped": self.is_stripped,
            "estimated_opt_order": list(self.estimated_opt_order),
            "evidence": [
                e.decode("utf-8", errors="replace") if isinstance(e, (bytes, bytearray)) else str(e)
                for e in self.evidence
            ],
        }


@dataclass(frozen=True)
class BuildCandidate:
    """One concrete host compiler + flag configuration to test."""

    compiler: str
    flags: tuple[str, ...]
    opt_level: str
    label: str
    compiler_family: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "compiler": self.compiler,
            "flags": list(self.flags),
            "opt_level": self.opt_level,
            "label": self.label,
            "compiler_family": self.compiler_family,
        }


@dataclass
class CompileOutcome:
    """Result of compiling reconstructed C/C++ with one :class:`BuildCandidate`."""

    ok: bool
    candidate: BuildCandidate
    output_binary: Path | None = None
    stderr: str = ""
    returncode: int = -1

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "candidate": self.candidate.as_dict(),
            "output_binary": str(self.output_binary) if self.output_binary else "",
            "returncode": self.returncode,
            "stderr_tail": self.stderr[-600:] if self.stderr else "",
        }


def _host_arch() -> str:
    m = platform.machine().lower()
    return {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "x64": "x86_64",
        "aarch64": "aarch64",
        "arm64": "aarch64",
        "i386": "i386",
        "i686": "i386",
    }.get(m, m)


def _host_binary_format() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "pe"
    if sys_name == "darwin":
        return "macho"
    return "elf"


def _detect_elf_details(data: bytes, profile: DetectedBuildProfile) -> None:
    profile.binary_format = "elf"
    if len(data) < 52:
        return
    endian = "<" if data[5] == 1 else ">"
    e_type = struct.unpack_from(f"{endian}H", data, 16)[0]
    e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
    profile.architecture = _ELF_MACHINES.get(e_machine, f"elf_machine_{e_machine}")
    # ET_EXEC (2) -> non-PIE; ET_DYN (3) -> PIE or shared library
    profile.is_pie = (e_type == 3)
    profile.evidence.append(f"ELF e_type={e_type} ({'PIE/DSO' if profile.is_pie else 'ET_EXEC'}), arch={profile.architecture}")

    # Inspect ELF sections via pyelftools if available (handles .comment, .symtab, C++)
    try:
        import io
        from elftools.elf.elffile import ELFFile

        ef = ELFFile(io.BytesIO(data))
        symtab = ef.get_section_by_name(".symtab")
        profile.is_stripped = symtab is None
        if profile.is_stripped:
            profile.evidence.append("no .symtab section (stripped)")
        comment = ef.get_section_by_name(".comment")
        if comment is not None:
            raw_comment = comment.data()
            m_clang = _CLANG_COMMENT_RE.search(raw_comment)
            m_gcc = _GCC_COMMENT_RE.search(raw_comment)
            m_rust = _RUSTC_COMMENT_RE.search(raw_comment)
            if m_rust:
                profile.compiler_family = "rustc"
                profile.language = "rust"
                profile.compiler_version = m_rust.group(1).decode("ascii", errors="ignore")
                profile.evidence.append(f".comment matched rustc {profile.compiler_version}")
            elif m_clang:
                profile.compiler_family = "clang"
                profile.compiler_version = m_clang.group(1).decode("ascii", errors="ignore")
                profile.evidence.append(f".comment matched clang {profile.compiler_version}")
            elif m_gcc:
                profile.compiler_family = "gcc"
                profile.compiler_version = m_gcc.group(1).decode("ascii", errors="ignore")
                profile.evidence.append(f".comment matched gcc {profile.compiler_version}")

        # Inspect imports / dynamic symbols for stack protector and C++
        dynsym = ef.get_section_by_name(".dynsym")
        sym_names: set[str] = set()
        for sec in (dynsym, symtab):
            if sec is not None:
                for sym in sec.iter_symbols():
                    if sym.name:
                        sym_names.add(sym.name)
        if "__stack_chk_fail" in sym_names:
            profile.has_stack_protector = True
            profile.evidence.append("__stack_chk_fail present")
        # Exclude standard glibc CRT symbols (__cxa_finalize, __cxa_atexit) present in plain C binaries
        _cpp_markers = ("__gxx_personality", "__cxa_throw", "__cxa_begin_catch", "__cxa_allocate_exception")
        if any(n.startswith("_Z") or any(m in n for m in _cpp_markers) for n in sym_names):
            if profile.language == "c":
                profile.language = "cpp"
                profile.evidence.append("C++ mangled/runtime symbols detected")

        # Heuristic optimization hint from .text prologue patterns (x86_64)
        text = ef.get_section_by_name(".text")
        if text is not None and profile.architecture == "x86_64":
            tb = text.data()
            # Unoptimized GCC/Clang heavily emits push rbp; mov rbp, rsp (55 48 89 e5)
            # and stack-slot spills (mov DWORD PTR [rbp-...]).
            fp_prologues = tb.count(b"\x55\x48\x89\xe5")
            endbr_fp = tb.count(b"\xf3\x0f\x1e\xfa\x55\x48\x89\xe5")
            endbr_total = tb.count(b"\xf3\x0f\x1e\xfa")
            if fp_prologues >= 2 and (endbr_total == 0 or (endbr_fp / max(1, endbr_total)) >= 0.45):
                profile.estimated_opt_order = ["-O0", "-O1", "-O2", "-Os"]
                profile.evidence.append(f"frame-pointer prologues frequent ({fp_prologues}) -> prioritizing -O0/-O1")
            else:
                profile.estimated_opt_order = ["-O2", "-O1", "-Os", "-O0"]
                profile.evidence.append("frame pointers omitted -> prioritizing -O2/-O1/-Os")
        return
    except Exception:
        pass

    # Fallback raw-byte scan if pyelftools is unavailable
    profile.evidence.append("pyelftools unavailable; ELF details degraded")
    if b"__stack_chk_fail" in data:
        profile.has_stack_protector = True
    if _CLANG_COMMENT_RE.search(data):
        profile.compiler_family = "clang"
        profile.evidence.append("raw scan matched clang")
    elif _GCC_COMMENT_RE.search(data):
        profile.compiler_family = "gcc"
        profile.evidence.append("raw scan matched gcc")


def _detect_pe_details(data: bytes, profile: DetectedBuildProfile) -> None:
    profile.binary_format = "pe"
    if len(data) >= 0x40:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 6 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
            machine = struct.unpack_from("<H", data, pe_off + 4)[0]
            profile.architecture = {0x8664: "x86_64", 0x014C: "i386", 0xAA64: "aarch64"}.get(
                machine, f"pe_machine_0x{machine:x}"
            )
            coff = pe_off + 4
            if coff + 16 <= len(data):
                symbol_count = struct.unpack_from("<I", data, coff + 12)[0]
                profile.is_stripped = symbol_count == 0
                profile.evidence.append(
                    f"PE COFF symbol table entries={symbol_count}"
                )
    if _MSVC_MARKER_RE.search(data):
        profile.compiler_family = "msvc"
        profile.evidence.append("PE MSVC runtime markers present")
    elif _CLANG_COMMENT_RE.search(data):
        profile.compiler_family = "clang"
    elif _GCC_COMMENT_RE.search(data):
        profile.compiler_family = "gcc"


def _detect_language_hints(data: bytes, profile: DetectedBuildProfile) -> None:
    """Detect high-level language/runtime from binary strings and headers.

    Compiler-family detection alone mislabels PyInstaller as C/MSVC, .NET AOT as
    C/unknown, and Go as C/unknown.  These hints are intentionally conservative
    and recorded as evidence.
    """
    # Scan the full buffer: runtime markers may live in large overlays or
    # debug sections far beyond the first 8 MiB.
    sample = data
    lower = sample.lower()
    if any(marker in sample for marker in _DART_AOT_MARKERS):
        profile.language = "dart"
        profile.compiler_family = "flutter-aot"
        profile.evidence.append("Flutter/Dart AOT snapshot symbols (_kDart*Snapshot*) present")
        return
    if (
        _DOTNET_SINGLEFILE_BUNDLE_SIG in sample
        or _DOTNET_SINGLEFILE_BUNDLE_SIG_SHORT in sample
    ):
        profile.language = "dotnet"
        profile.compiler_family = "dotnet-singlefile"
        profile.evidence.append(".NET single-file BundleHeader signature present")
        return
    if (
        b"pyinstaller" in lower
        or b"pyz-00" in lower
        or b"meipass" in lower
        or (b"python3" in lower and b"pyi-" in lower)
    ):
        profile.language = "python"
        profile.compiler_family = "pyinstaller"
        profile.evidence.append("PyInstaller/Python runtime markers present")
        return
    if (
        b"system.private.corelib" in lower
        and b"system.runtime" in lower
    ):
        profile.language = "csharp"
        profile.compiler_family = "dotnet-aot"
        profile.evidence.append(".NET NativeAOT/CoreLib markers present")
        return
    if b"mscoree.dll" in lower or b"_corexemain" in lower:
        profile.language = "csharp"
        profile.compiler_family = "dotnet"
        profile.evidence.append("CLR/.NET managed entrypoint markers present")
        return
    if (
        b"rust_begin_unwind" in lower
        or b"core::panicking" in lower
        or b"/rustc/" in lower
    ):
        profile.language = "rust"
        profile.compiler_family = "rustc"
        rustc_match = _RUSTC_COMMENT_RE.search(data)
        if rustc_match:
            profile.compiler_version = rustc_match.group(1).decode("utf-8", errors="ignore")
            profile.evidence.append(f"rustc version {profile.compiler_version}")
        profile.evidence.append("Rust panic/runtime markers present")
        return
    if (
        re.search(rb"go1\.\d+", sample)
        and (b"runtime.main" in lower or b"runtime.goexit" in lower or b"gopclntab" in lower)
    ):
        profile.language = "go"
        profile.compiler_family = "go"
        go_match = re.search(rb"go1\.\d+(?:\.\d+)?", data)
        if go_match:
            profile.compiler_version = go_match.group().decode("ascii", errors="ignore")
            profile.evidence.append(f"Go version {profile.compiler_version}")
        profile.evidence.append("Go runtime/pclntab markers present")
        return
    if b"nimmain" in lower or b"/usr/lib/nim" in lower:
        profile.language = "nim"
        profile.compiler_family = "nim"
        profile.evidence.append("Nim runtime/symbol markers present")
        return
    if b"zig" in lower and (b"ziglang" in lower or b"zig startup" in lower):
        profile.language = "zig"
        profile.compiler_family = "zig"
        profile.evidence.append("Zig runtime markers present")
        return
    if re.search(rb"\bTForm\b", sample) and (b"borland" in lower or b"vcl" in lower):
        profile.language = "delphi"
        profile.compiler_family = "delphi"
        profile.evidence.append("Delphi/VCL runtime markers present")
        return
    if b"pkg/prelude/bootstrap.js" in lower or (b"node.js" in lower and b"pkg" in lower):
        profile.language = "javascript"
        profile.compiler_family = "node-pkg"
        profile.evidence.append("Node.js pkg runtime markers present")
        return


def _classify_text_artifact(data: bytes, printable_ratio: float) -> tuple[str, str, str] | None:
    """Classify printable text artifacts that are not native binaries.

    Ordered by marker strength: YARA's grammar is the most specific
    (``rule <ident> {``), markup/PHP next, then Python (``def`` + ``import``
    before PowerShell so Python scripts that *invoke* powershell stay
    Python), then PowerShell, then generic JavaScript, then Verilog.
    Returns ``(binary_format, language, evidence)`` when the bytes are
    text, or ``None`` when the artifact should be treated as raw binary
    data.
    """
    if printable_ratio < 0.9:
        return None
    sample = data[: min(len(data), 64 * 1024)]
    lower = sample.lower()
    if re.search(rb"\brule\s+[A-Za-z_][A-Za-z0-9_]*\s*\{", sample):
        return "text", "yara", "YARA rule source detected"
    if b"<html" in lower or b"<!doctype html" in lower:
        return "text", "html", "HTML document detected"
    if b"<?php" in lower:
        return "text", "php", "PHP source detected"
    if b"def " in lower and b"import " in lower:
        return "text", "python", "Python source detected"
    if b"invoke-expression" in lower or b"powershell" in lower:
        return "text", "powershell", "PowerShell script detected"
    if lower.startswith(b"#!/usr/bin/env node") or (
        b"function " in lower
        and (b"var " in lower or b"=>" in lower or b"const " in lower or b"let " in lower)
    ):
        return "text", "javascript", "JavaScript source detected"
    if b"module " in lower and (b"always @(" in lower or b"endmodule" in lower):
        return "text", "verilog", "Verilog HDL source detected"
    return "text", "unknown", f"printable ratio {printable_ratio:.2f}"


def detect_build_profile(
    binary_path: str | Path,
    *,
    engine_metadata: dict[str, Any] | None = None,
) -> DetectedBuildProfile:
    """Inspect ``binary_path`` and infer its compiler, arch, language, and flags."""
    p = Path(binary_path)
    profile = DetectedBuildProfile(binary_path=str(p))
    if not p.is_file():
        return profile

    data = p.read_bytes()
    if data[:4] == b"\x7fELF":
        _detect_elf_details(data, profile)
    elif data[:2] == b"MZ":
        _detect_pe_details(data, profile)
    elif data[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}:
        profile.binary_format = "macho"
        profile.compiler_family = "clang"
        if len(data) >= 8:
            endian = "<" if data[:4] in {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"} else ">"
            cputype = struct.unpack_from(f"{endian}I", data, 4)[0]
            profile.architecture = {
                0x0100000C: "aarch64",
                0x01000007: "x86_64",
                7: "i386",
                12: "arm",
            }.get(cputype, "aarch64" if data[:4] in {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"} else "x86_64")
        else:
            profile.architecture = "aarch64" if data[:4] in {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"} else "x86_64"
    else:
        profile.binary_format = "raw"
        # Text artifacts (source, scripts, markup) are not native binaries;
        # neither is an unrecognized binary blob (firmware image, disk dump,
        # encrypted section export). Both must be refused for C
        # reconstruction, so neither may keep the default language="c".
        sample_len = min(len(data), 4096)
        printable = sum(
            1
            for byte in data[:sample_len]
            if 32 <= byte < 127 or byte in (9, 10, 13)
        )
        ratio = (printable / sample_len) if sample_len else 0.0
        classification = _classify_text_artifact(data, ratio)
        if classification is not None:
            binary_format, language, evidence = classification
            profile.binary_format = binary_format
            profile.language = language
            profile.evidence.append(evidence)
        else:
            profile.language = "unknown"
            profile.evidence.append(
                "unrecognized binary blob; no ELF/PE/Mach-O header, not text"
            )

    if profile.binary_format in {"raw", "text"}:
        # Text artifacts and unknown blobs never get runtime-marker
        # overrides: an HTML page mentioning "pyinstaller" is still HTML.
        return profile

    _detect_language_hints(data, profile)

    # Cross-check with existing CompilerPersonalityDetector when still unknown
    if profile.compiler_family == "unknown":
        try:
            det = CompilerPersonalityDetector(sample_bytes=data[:2_000_000]).detect_personality()
            if det.compiler and det.compiler_confidence > 0.0 and not (
                profile.binary_format == "elf" and det.compiler.lower() == "msvc"
            ):
                profile.compiler_family = det.compiler
                profile.evidence.append(f"CompilerPersonalityDetector={det.compiler} ({det.compiler_confidence:.2f})")
        except Exception:
            pass

    # Merge engine metadata hints if supplied
    if engine_metadata:
        comp = str(engine_metadata.get("compiler") or "").lower()
        if profile.compiler_family == "unknown":
            if "clang" in comp or "llvm" in comp:
                profile.compiler_family = "clang"
            elif "gcc" in comp or "gnu" in comp:
                profile.compiler_family = "gcc"
            elif "visual" in comp or "msvc" in comp:
                profile.compiler_family = "msvc"

    return profile


def candidate_profiles(
    profile: DetectedBuildProfile,
    *,
    max_candidates: int = 6,
    allow_alt_compiler: bool = True,
) -> list[BuildCandidate]:
    """Return ranked, host-available compiler + flag profiles matching ``profile``."""
    is_cpp = profile.language == "cpp"
    host = _host_arch()
    host_fmt = _host_binary_format()

    if profile.binary_format in {"raw", "text"}:
        return []

    # Determine base hardening/PIE flags to mirror the original binary
    base_flags: list[str] = []
    if profile.binary_format == "elf":
        if not profile.is_pie:
            base_flags.append("-no-pie")
        if profile.has_stack_protector:
            base_flags.append("-fstack-protector-strong")
        else:
            base_flags.append("-fno-stack-protector")

    # Select candidate compiler executables available on host
    compilers: list[tuple[str, str, list[str]]] = []  # (exe, family, extra_target_flags)

    def _add(exe: str, fam: str, extra: list[str] | None = None) -> None:
        if shutil.which(exe) is not None:
            compilers.append((exe, fam, list(extra or [])))

    def _has_cross_sysroot(triple: str) -> bool:
        return (
            shutil.which(f"{triple}-gcc") is not None
            or shutil.which(f"{triple}-ld") is not None
            or Path(f"/usr/{triple}").is_dir()
        )

    is_native_match = (
        profile.binary_format in {host_fmt, "unknown"}
        and profile.architecture in {host, "unknown"}
    )

    if profile.binary_format == "pe" and not is_native_match:
        if profile.architecture == "x86_64":
            _add("x86_64-w64-mingw32-g++" if is_cpp else "x86_64-w64-mingw32-gcc", "gcc")
            if _has_cross_sysroot("x86_64-w64-mingw32"):
                _add("clang++" if is_cpp else "clang", "clang", ["--target=x86_64-w64-mingw32"])
        elif profile.architecture == "i386":
            _add("i686-w64-mingw32-g++" if is_cpp else "i686-w64-mingw32-gcc", "gcc")
            if _has_cross_sysroot("i686-w64-mingw32"):
                _add("clang++" if is_cpp else "clang", "clang", ["--target=i686-w64-mingw32"])
        elif profile.architecture == "aarch64":
            _add("aarch64-w64-mingw32-g++" if is_cpp else "aarch64-w64-mingw32-gcc", "gcc")
    elif profile.binary_format == "macho" and not is_native_match:
        # Only allow genuine osxcross toolchains on non-macOS hosts; never native Linux gcc/clang!
        if profile.architecture == "aarch64":
            _add("oa64-clang++" if is_cpp else "oa64-clang", "clang")
        elif profile.architecture == "x86_64":
            _add("o64-clang++" if is_cpp else "o64-clang", "clang")
    elif profile.binary_format == "elf" and not is_native_match:
        if profile.architecture == "aarch64":
            _add("aarch64-linux-gnu-g++" if is_cpp else "aarch64-linux-gnu-gcc", "gcc")
            if _has_cross_sysroot("aarch64-linux-gnu"):
                _add("clang++" if is_cpp else "clang", "clang", ["--target=aarch64-linux-gnu"])
        elif profile.architecture == "x86_64" and host_fmt != "elf":
            _add("x86_64-linux-gnu-g++" if is_cpp else "x86_64-linux-gnu-gcc", "gcc")
        elif profile.architecture == "i386" and host_fmt == "elf" and host == "x86_64":
            _add("g++" if is_cpp else "gcc", "gcc", ["-m32"])
            _add("clang++" if is_cpp else "clang", "clang", ["-m32"])
        elif profile.architecture == "arm":
            _add("arm-linux-gnueabihf-g++" if is_cpp else "arm-linux-gnueabihf-gcc", "gcc")
        elif profile.architecture == "riscv64":
            _add("riscv64-linux-gnu-g++" if is_cpp else "riscv64-linux-gnu-gcc", "gcc")

    # Native host compilers ONLY when binary format AND architecture match host!
    if is_native_match:
        preferred_order = (
            [("clang++" if is_cpp else "clang", "clang"), ("g++" if is_cpp else "gcc", "gcc")]
            if profile.compiler_family == "clang"
            else [("g++" if is_cpp else "gcc", "gcc"), ("clang++" if is_cpp else "clang", "clang")]
        )
        seen_exes = {c[0] for c in compilers}
        for exe, fam in preferred_order:
            if exe not in seen_exes:
                _add(exe, fam)

    if not compilers:
        # Never fall back to a native compiler for a foreign binary format or
        # architecture: a PE/Mach-O target compiled as host ELF is not evidence,
        # and neither is an ARM/RISC-V ELF compiled as host x86-64.
        if not is_native_match:
            return []
        # Last-resort fallback to whatever gcc/clang exists for native host targets
        for exe, fam in (("gcc", "gcc"), ("clang", "clang")):
            _add(exe, fam)

    if not allow_alt_compiler and compilers:
        compilers = compilers[:1]

    candidates: list[BuildCandidate] = []
    opt_levels = profile.estimated_opt_order or ["-O0", "-O1", "-O2", "-Os"]

    # Primary compiler gets full optimization sweep first
    if compilers:
        exe, fam, extra = compilers[0]
        for opt in opt_levels:
            flags = tuple(extra + [opt, "-g"] + base_flags)
            candidates.append(
                BuildCandidate(
                    compiler=exe,
                    flags=flags,
                    opt_level=opt,
                    label=f"{exe} {opt}",
                    compiler_family=fam,
                )
            )

    # Alternate compiler gets top 2 optimization levels
    for exe, fam, extra in compilers[1:]:
        for opt in opt_levels[:2]:
            flags = tuple(extra + [opt, "-g"] + base_flags)
            candidates.append(
                BuildCandidate(
                    compiler=exe,
                    flags=flags,
                    opt_level=opt,
                    label=f"{exe} {opt}",
                    compiler_family=fam,
                )
            )

    return candidates[:max_candidates]


def _sandbox_wrap_compile(cmd: list[str], source_dirs: list[Path], out_dir: Path) -> list[str]:
    from . import sandbox

    if not sandbox.available():
        raise RuntimeError("bubblewrap is unavailable; sandboxed compilation was requested")
    compiler = shutil.which(cmd[0])
    if compiler is None:
        raise RuntimeError(f"compiler unavailable: {cmd[0]}")
    ro_binds = sorted({d.resolve() for d in source_dirs if d.exists()})
    return sandbox.wrap([str(Path(compiler).absolute()), *cmd[1:]], writable_dirs=[out_dir.resolve()], readonly_binds=ro_binds)


def compile_with_candidate(
    sources: list[str | Path],
    output_binary: str | Path,
    candidate: BuildCandidate,
    *,
    include_dirs: list[str | Path] | None = None,
    tolerant_link: bool = True,
    auto_main: bool = True,
    use_sandbox: bool = True,
    timeout: int = 120,
) -> CompileOutcome:
    """Compile one or more C/C++ sources using a specific :class:`BuildCandidate`."""
    src_paths = [Path(s).resolve() for s in sources]
    out_path = Path(output_binary).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    inc_paths = [Path(d).resolve() for d in (include_dirs or [])]

    with tempfile.TemporaryDirectory(dir=out_path.parent) as stage_dir:
        stage = Path(stage_dir)
        compile_inputs = list(src_paths)
        if auto_main:
            has_main = any(
                re.search(r"\bint\s+main\s*\(", sp.read_text(encoding="utf-8", errors="ignore"))
                for sp in src_paths
                if sp.is_file()
            )
            if not has_main:
                stub = stage / "_angerona_stub_main.c"
                stub.write_text("int main(void) { return 0; }\n", encoding="utf-8")
                compile_inputs.append(stub)

        cmd: list[str] = [candidate.compiler]
        cmd.extend(candidate.flags)
        for inc in inc_paths:
            cmd.extend(["-I", str(inc)])
        cmd.extend(str(p) for p in compile_inputs)
        staged_output = stage / out_path.name
        cmd.extend(["-o", str(staged_output)])
        if tolerant_link:
            cmd.append("-Wl,--unresolved-symbols=ignore-all")

        try:
            final_cmd = (
                _sandbox_wrap_compile(cmd, [p.parent for p in src_paths] + inc_paths, out_path.parent)
                if use_sandbox
                else cmd
            )
            proc = observed_run(
                final_cmd,
                env={"PATH": os.defpath, "LC_ALL": "C"} if use_sandbox else None,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except Exception as exc:
            return CompileOutcome(ok=False, candidate=candidate, stderr=str(exc), returncode=-1)

        ok = proc.returncode == 0 and staged_output.is_file()
        if ok:
            try:
                staged_output.replace(out_path)
            except OSError as exc:
                return CompileOutcome(ok=False, candidate=candidate, stderr=str(exc), returncode=-1)
        return CompileOutcome(
            ok=ok,
            candidate=candidate,
            output_binary=out_path if ok else None,
            stderr=(proc.stderr or proc.stdout or "").strip(),
            returncode=proc.returncode,
        )


def sweep_best_build(
    target_binary: str | Path,
    sources: list[str | Path],
    work_dir: str | Path,
    scorer: Callable[[Path, BuildCandidate], float],
    *,
    include_dirs: list[str | Path] | None = None,
    tolerant_link: bool = True,
    auto_main: bool = True,
    max_candidates: int = 4,
    early_stop_score: float = 0.96,
) -> tuple[CompileOutcome | None, float, list[dict[str, Any]]]:
    """Compile reconstructed sources across matched toolchain candidates and return the highest-scoring build."""
    profile = detect_build_profile(target_binary)
    candidates = candidate_profiles(profile, max_candidates=max_candidates)
    wdir = Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)

    best_outcome: CompileOutcome | None = None
    best_score = -1.0
    history: list[dict[str, Any]] = []

    for idx, cand in enumerate(candidates):
        out_bin = wdir / f"cand_{idx}_{cand.compiler}_{cand.opt_level.lstrip('-')}.out"
        outcome = compile_with_candidate(
            sources,
            out_bin,
            cand,
            include_dirs=include_dirs,
            tolerant_link=tolerant_link,
            auto_main=auto_main,
        )
        score = 0.0
        if outcome.ok and outcome.output_binary is not None:
            try:
                score = float(scorer(outcome.output_binary, cand))
            except Exception:
                score = 0.0
        history.append(
            {
                "candidate": cand.as_dict(),
                "compiled": outcome.ok,
                "score": round(score, 4),
                "error": "" if outcome.ok else outcome.stderr[:300],
            }
        )
        if outcome.ok and score > best_score:
            best_score = score
            best_outcome = outcome
            if best_score >= early_stop_score:
                break

    return best_outcome, max(0.0, best_score), history
