"""Compiler personality / obfuscation detection.

Heuristically determines the toolchain personality of a binary (compiler,
linker, packer, protector) and flags likely obfuscation indicators.

Based on Chapter 19/20 vocabulary of *The IDA Pro Book*: compiler-specific
artifacts (startup signatures, runtime library names, section names, entry-point
patterns) are observable evidence, while obfuscation raises entropy, anti-
analysis strings, and control-flow anomalies.
"""

from __future__ import annotations

import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


_DOTNET_BUNDLE_SIG = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)


def _shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy of ``data`` in bits per byte.

    Uses C-backed ``Counter`` for speed; for very large files (>2 MiB), computes
    entropy on a bounded stratified head/mid/tail sample (1.5 MiB total) so
    100+ MiB bundles finish in milliseconds.
    """
    n = len(data)
    if n == 0:
        return 0.0
    if n > 2_097_152:
        chunk = 524_288
        mid = (n - chunk) // 2
        sample = data[:chunk] + data[mid:mid + chunk] + data[-chunk:]
    else:
        sample = data
    counts = Counter(sample)
    total = len(sample)
    entropy = 0.0
    for c in counts.values():
        p = c / total
        entropy -= p * math.log2(p)
    return entropy


def _parse_binary_structure(data: bytes) -> dict[str, Any]:
    """Lightweight, zero-dependency ELF / PE / Mach-O header & section parser."""
    info: dict[str, Any] = {
        "fmt": "unknown",
        "sections": [],
        "section_names": [],
        "stripped": None,
        "has_imports": False,
        "has_rich_header": False,
        "is_dotnet_clr": False,
        "is_dotnet_bundle": False,
    }
    n = len(data)
    if n < 0x20:
        return info

    # ---- ELF (32/64, LE/BE) ----
    if data[:4] == b"\x7fELF" and n >= 0x34 and data[4] in (1, 2) and data[5] in (1, 2):
        info["fmt"] = "elf"
        is_64 = data[4] == 2
        endian = "little" if data[5] == 1 else "big"
        if is_64 and n >= 0x40:
            shoff = int.from_bytes(data[0x28:0x30], endian)
            shentsize = int.from_bytes(data[0x3A:0x3C], endian)
            shnum = int.from_bytes(data[0x3C:0x3E], endian)
            shstrndx = int.from_bytes(data[0x3E:0x40], endian)
        elif not is_64:
            shoff = int.from_bytes(data[0x20:0x24], endian)
            shentsize = int.from_bytes(data[0x2E:0x30], endian)
            shnum = int.from_bytes(data[0x30:0x32], endian)
            shstrndx = int.from_bytes(data[0x32:0x34], endian)
        else:
            return info

        if not shoff or not shentsize or shnum == 0 or shoff + min(shnum, 512) * shentsize > n:
            # Section headers stripped/absent -> binary is stripped of symtab.
            info["stripped"] = True
            return info

        shnum_capped = min(shnum, 512)

        def _elf_sh(idx: int) -> tuple[int, int, int, int, int]:
            off = shoff + idx * shentsize
            if is_64:
                name_off = int.from_bytes(data[off:off + 4], endian)
                sh_type = int.from_bytes(data[off + 4:off + 8], endian)
                flags = int.from_bytes(data[off + 8:off + 16], endian)
                raw_ptr = int.from_bytes(data[off + 24:off + 32], endian)
                size = int.from_bytes(data[off + 32:off + 40], endian)
            else:
                name_off = int.from_bytes(data[off:off + 4], endian)
                sh_type = int.from_bytes(data[off + 4:off + 8], endian)
                flags = int.from_bytes(data[off + 8:off + 12], endian)
                raw_ptr = int.from_bytes(data[off + 16:off + 20], endian)
                size = int.from_bytes(data[off + 20:off + 24], endian)
            return name_off, sh_type, flags, raw_ptr, size

        str_data = b""
        if 0 <= shstrndx < shnum_capped:
            _, _, _, sp, ss = _elf_sh(shstrndx)
            if 0 <= sp < n and ss > 0:
                str_data = data[sp:min(n, sp + ss)]

        has_symtab = False
        has_dynamic = False
        sections: list[dict[str, Any]] = []
        names: list[str] = []
        for i in range(shnum_capped):
            name_off, sh_type, flags, raw_ptr, size = _elf_sh(i)
            if sh_type == 2:  # SHT_SYMTAB
                has_symtab = True
            if sh_type in (6, 11):  # SHT_DYNAMIC / SHT_DYNSYM
                has_dynamic = True
            name = ""
            if 0 <= name_off < len(str_data):
                end = str_data.find(b"\x00", name_off)
                name = str_data[name_off:end if end >= 0 else None].decode(
                    "ascii", errors="ignore"
                )
            if name:
                names.append(name)
            is_exec = bool(flags & 0x4)
            ent = 0.0
            if is_exec and size > 512 and 0 <= raw_ptr < n:
                ent = _shannon_entropy(data[raw_ptr:min(n, raw_ptr + min(size, 65536))])
            sections.append({
                "name": name,
                "exec": is_exec,
                "raw_size": size,
                "entropy": ent,
            })
        info["sections"] = sections
        info["section_names"] = names
        info["stripped"] = not has_symtab
        info["has_imports"] = has_dynamic
        return info

    # ---- PE (PE32 / PE32+) ----
    if data[:2] == b"MZ" and n >= 0x40:
        pe_off = int.from_bytes(data[0x3C:0x40], "little")
        if 0x40 <= pe_off <= n - 24 and data[pe_off:pe_off + 4] == b"PE\x00\x00":
            info["fmt"] = "pe"
            if b"Rich" in data[0x40:pe_off]:
                info["has_rich_header"] = True
            coff = pe_off + 4
            n_sect = min(int.from_bytes(data[coff + 2:coff + 4], "little"), 128)
            ptr_symtab = int.from_bytes(data[coff + 8:coff + 12], "little")
            num_syms = int.from_bytes(data[coff + 12:coff + 16], "little")
            opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
            opt_off = coff + 20

            # Optional header: Import Dir (#1) and CLR Runtime Header (#14)
            if opt_size >= 112 and opt_off + opt_size <= n:
                magic = int.from_bytes(data[opt_off:opt_off + 2], "little")
                if magic == 0x10B:
                    num_dirs_off = opt_off + 92
                    dir_base = opt_off + 96
                elif magic == 0x20B:
                    num_dirs_off = opt_off + 108
                    dir_base = opt_off + 112
                else:
                    num_dirs_off = -1
                    dir_base = -1
                if num_dirs_off >= 0 and num_dirs_off + 4 <= opt_off + opt_size:
                    num_dirs = int.from_bytes(data[num_dirs_off:num_dirs_off + 4], "little")
                    if num_dirs > 1 and dir_base + 16 <= opt_off + opt_size:
                        imp_rva = int.from_bytes(data[dir_base + 8:dir_base + 12], "little")
                        if imp_rva != 0:
                            info["has_imports"] = True
                    if num_dirs > 14 and dir_base + 15 * 8 <= opt_off + opt_size:
                        clr_rva = int.from_bytes(data[dir_base + 14 * 8:dir_base + 14 * 8 + 4], "little")
                        clr_sz = int.from_bytes(data[dir_base + 14 * 8 + 4:dir_base + 15 * 8], "little")
                        if clr_rva != 0 and clr_sz >= 0x48:
                            info["is_dotnet_clr"] = True

            sect_off = opt_off + opt_size
            sections = []
            names = []
            has_debug_section = False
            for i in range(n_sect):
                o = sect_off + i * 40
                if o + 40 > n:
                    break
                name = data[o:o + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                raw_size = int.from_bytes(data[o + 16:o + 20], "little")
                raw_ptr = int.from_bytes(data[o + 20:o + 24], "little")
                chars = int.from_bytes(data[o + 36:o + 40], "little")
                is_exec = bool(chars & 0x20000000)
                if name:
                    names.append(name)
                    low = name.lower()
                    if low.startswith(".debug") or low in {".stab", ".stabstr"}:
                        has_debug_section = True
                ent = 0.0
                if is_exec and raw_size > 512 and 0 <= raw_ptr < n:
                    ent = _shannon_entropy(data[raw_ptr:min(n, raw_ptr + min(raw_size, 65536))])
                sections.append({
                    "name": name,
                    "exec": is_exec,
                    "raw_size": raw_size,
                    "entropy": ent,
                })
            info["sections"] = sections
            info["section_names"] = names
            info["stripped"] = (ptr_symtab == 0 or num_syms == 0) and not has_debug_section
            if _DOTNET_BUNDLE_SIG in data:
                info["is_dotnet_bundle"] = True
            return info

    # ---- Mach-O (thin 32/64 LE/BE or universal fat picking first slice) ----
    magic4 = data[:4]
    slice_off = 0
    if magic4 in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca") and n >= 28:
        nfat = int.from_bytes(data[4:8], "big")
        if 1 <= nfat <= 16:
            first_off = int.from_bytes(data[16:20], "big")
            if first_off < n - 32 and data[first_off:first_off + 4] in (
                b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
            ):
                slice_off = first_off
                magic4 = data[slice_off:slice_off + 4]

    if magic4 in (
        b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
    ):
        info["fmt"] = "macho"
        is_64 = magic4 in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        endian = "<" if magic4 in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else ">"
        hdr_size = 32 if is_64 else 28
        if slice_off + hdr_size > n:
            return info
        ncmds = struct.unpack_from(f"{endian}I", data, slice_off + 16)[0]
        cur = slice_off + hdr_size
        sections = []
        names = []
        nsyms = 0
        has_symtab = False
        has_dysymtab = False
        nlocalsym = 0
        has_dwarf = False
        for _ in range(min(ncmds, 256)):
            if cur + 8 > n:
                break
            cmd, cmdsize = struct.unpack_from(f"{endian}II", data, cur)
            if cmdsize < 8 or cur + cmdsize > n:
                break
            if cmd == 0x02 and cmdsize >= 24:  # LC_SYMTAB
                has_symtab = True
                nsyms = struct.unpack_from(f"{endian}I", data, cur + 12)[0]
            elif cmd == 0x0B and cmdsize >= 80:  # LC_DYSYMTAB
                has_dysymtab = True
                nlocalsym = struct.unpack_from(f"{endian}I", data, cur + 12)[0]
            elif cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
                segname = data[cur + 8:cur + 24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                if segname == "__DWARF":
                    has_dwarf = True
                if segname:
                    names.append(segname)
                initprot = struct.unpack_from(f"{endian}I", data, cur + 60)[0]
                nsects = min(struct.unpack_from(f"{endian}I", data, cur + 64)[0], 64)
                sec_cur = cur + 72
                for _s in range(nsects):
                    if sec_cur + 80 > cur + cmdsize:
                        break
                    sectname = data[sec_cur:sec_cur + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                    s_size = struct.unpack_from(f"{endian}Q", data, sec_cur + 40)[0]
                    s_off = struct.unpack_from(f"{endian}I", data, sec_cur + 48)[0]
                    if sectname:
                        names.append(sectname)
                    is_exec = bool(initprot & 0x4)
                    ent = 0.0
                    if is_exec and s_size > 512 and slice_off + s_off < n:
                        ent = _shannon_entropy(data[slice_off + s_off:min(n, slice_off + s_off + min(s_size, 65536))])
                    sections.append({"name": sectname, "exec": is_exec, "raw_size": s_size, "entropy": ent})
                    sec_cur += 80
            elif cmd == 0x01 and cmdsize >= 56:  # LC_SEGMENT (32-bit)
                segname = data[cur + 8:cur + 24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                if segname == "__DWARF":
                    has_dwarf = True
                if segname:
                    names.append(segname)
                initprot = struct.unpack_from(f"{endian}I", data, cur + 44)[0]
                nsects = min(struct.unpack_from(f"{endian}I", data, cur + 48)[0], 64)
                sec_cur = cur + 56
                for _s in range(nsects):
                    if sec_cur + 68 > cur + cmdsize:
                        break
                    sectname = data[sec_cur:sec_cur + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                    s_size = struct.unpack_from(f"{endian}I", data, sec_cur + 36)[0]
                    s_off = struct.unpack_from(f"{endian}I", data, sec_cur + 40)[0]
                    if sectname:
                        names.append(sectname)
                    is_exec = bool(initprot & 0x4)
                    ent = 0.0
                    if is_exec and s_size > 512 and slice_off + s_off < n:
                        ent = _shannon_entropy(data[slice_off + s_off:min(n, slice_off + s_off + min(s_size, 65536))])
                    sections.append({"name": sectname, "exec": is_exec, "raw_size": s_size, "entropy": ent})
                    sec_cur += 68
            elif cmd in (0x0C, 0x80000018, 0x8000001F):  # LC_LOAD_DYLIB etc.
                info["has_imports"] = True
            cur += cmdsize

        info["sections"] = sections
        info["section_names"] = names
        if not has_symtab or nsyms == 0:
            info["stripped"] = True
        elif has_dysymtab:
            info["stripped"] = (nlocalsym == 0) and not has_dwarf
        else:
            info["stripped"] = not has_dwarf
        return info

    return info


@dataclass
class CompilerPersonality:
    """Detected toolchain personality and confidence."""

    compiler: str | None = None
    compiler_confidence: float = 0.0
    linker: str | None = None
    linker_confidence: float = 0.0
    packer: str | None = None
    packer_confidence: float = 0.0
    protector: str | None = None
    protector_confidence: float = 0.0
    language_runtime: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class ObfuscationProfile:
    """Obfuscation and anti-analysis heuristics."""

    entropy: float = 0.0
    high_entropy: bool = False
    stripped: bool = False
    section_anomalies: list[str] = field(default_factory=list)
    anti_debug_strings: list[str] = field(default_factory=list)
    vm_bytecode_signatures: list[str] = field(default_factory=list)
    import_table_tiny: bool = False
    import_table_huge: bool = False
    suspected_obfuscation: bool = False
    suggested_backend: str = "none"


class CompilerPersonalityDetector:
    """Detect compiler / packer / protector from binary content and metadata."""

    # Compiler signatures: library names, authentic binary section patterns, strings.
    _COMPILER_HINTS: dict[str, dict[str, list[str]]] = {
        "msvc": {
            "libs": [
                "msvcrt", "msvcr", "msvcp", "vcruntime",
                "ucrtbase", "kernel32", "ntdll",
            ],
            "sections": [r"^\.pdata$", r"^\.xdata$", r"^\.rdata$"],
            "strings": ["Visual C++", "Microsoft Visual", "__scrt_common_main"],
        },
        "gcc": {
            "libs": ["libc.so", "libgcc_s", "libstdc++", "ld-linux", "__libc_start_main"],
            "sections": [r"^\.gcc_except_table$", r"^\.gnu\.", r"^\.note\.gnu\."],
            "strings": ["GCC:", "__GLIBC__"],
        },
        "clang": {
            "libs": ["libc++", "clang_rt", "libsystem.b.dylib"],
            "sections": [r"^__llvm_prf", r"^__llvm_cov"],
            "strings": ["clang version", "Apple clang", "Apple LLVM"],
        },
        "delphi": {
            "libs": ["borlndmm"],
            "sections": [r"^\.itext$"],
            "strings": ["Borland", "Embarcadero Delphi", "Delphi"],
        },
        "go": {
            "libs": [],
            "sections": [r"^\.go_buildinfo$", r"^\.gosymtab$", r"^\.gopclntab$", r"^__gopclntab$"],
            "strings": ["go.buildid", "runtime.main", "runtime.goexit", "go.buildinfo"],
        },
        "rust": {
            "libs": [],
            "sections": [r"^\.rustc$"],
            "strings": [
                "rust_panic", "rust_begin_unwind", "RUST_BACKTRACE",
                "rustc/", "core::panicking", ".cargo/registry",
            ],
        },
    }

    # Anchored structural section-name patterns for authentic packer/protector detection.
    _PACKER_SECTION_PATTERNS: dict[str, list[re.Pattern[str]]] = {
        "upx": [re.compile(r"^UPX[0-9!]$", re.I)],
        "petite": [re.compile(r"^\.petite$", re.I)],
        "aspack": [re.compile(r"^\.?aspack$", re.I), re.compile(r"^\.adata$", re.I)],
        "themida": [re.compile(r"^\.themida$", re.I), re.compile(r"^\.winlice", re.I)],
        "vmp": [re.compile(r"^\.vmp[0-9]+$", re.I)],
        "enigma": [re.compile(r"^\.enigma[0-9]*$", re.I)],
        "mpress": [re.compile(r"^\.mpress[0-9]*$", re.I)],
    }

    _PROTECTOR_SECTION_PATTERNS: dict[str, list[re.Pattern[str]]] = {
        "vmp": [re.compile(r"^\.vmp[0-9]+$", re.I)],
        "themida": [re.compile(r"^\.themida$", re.I), re.compile(r"^\.winlice", re.I)],
        "safengine": [re.compile(r"^\.se[0-9]*$", re.I)],
        "obsidium": [re.compile(r"^\.obsidium$", re.I)],
        "telock": [re.compile(r"^\.telock$", re.I)],
    }

    # Exact case-sensitive token hints used ONLY when analyzing unstructured/synthetic inputs.
    _PACKER_HINTS: dict[str, list[str]] = {
        "upx": ["UPX!", "UPX0", "UPX1", "UPX2", "upx -d"],
        "petite": ["Petite", ".petite"],
        "aspack": ["ASPack", ".aspack"],
        "themida": ["Themida", "WinLicense", ".themida"],
        "vmp": ["VMProtect", ".vmp0", ".vmp1"],
        "enigma": ["Enigma", ".enigma1"],
        "arma": ["Armadillo"],
    }

    _PROTECTOR_HINTS: dict[str, list[str]] = {
        "vmp": ["VMProtect", ".vmp0", ".vmp1"],
        "themida": ["Themida", "WinLicense", ".themida"],
        "safengine": ["Safengine"],
        "obsidium": ["Obsidium", ".obsidium"],
        "telock": ["tElock", ".telock"],
    }

    _ANTI_DEBUG_STRINGS: tuple[str, ...] = (
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtGlobalFlag",
        "QueryInformationProcess", "SetInformationThread", "OutputDebugString",
        "FindWindow", "NtSetInformationThread", "HideThreadFromDebugger",
        "IsProcessorFeaturePresent",
    )

    _VM_SIGNATURES: dict[str, list[str]] = {
        "x86_vm": ["PUSHEBP", "POPEBP", "VM_ENTER", "vm_enter"],
        "dotnet": ["mscorlib", "System.Reflection", "System.Private.CoreLib"],
        "java": ["java/lang", "Ljavax"],
        "solana_bpf": [" BPF]", "solana_program", "solana_sdk"],
        "evm": ["PUSH1", "PUSH2", "SSTORE", "JUMPI"],
    }

    _DELPHI_RTL_BPL_RE = re.compile(r"\brtl\d{2,3}\.bpl\b", re.IGNORECASE)
    _GO_VERSION_RE = re.compile(r"\bgo1\.\d+(?:\.\d+)?\b")

    def __init__(self, sample_bytes: bytes | None = None, strings: list[str] | None = None) -> None:
        self.sample = sample_bytes or b""
        self._bin = _parse_binary_structure(self.sample)
        self._fmt: str = str(self._bin["fmt"])
        self._is_structured_binary: bool = self._fmt in {"elf", "pe", "macho"}
        self._section_names: list[str] = list(self._bin["section_names"])
        self._sections: list[dict[str, Any]] = list(self._bin["sections"])
        self._stripped_from_headers: bool | None = self._bin["stripped"]
        self._is_dotnet_clr: bool = bool(self._bin["is_dotnet_clr"])
        self._is_dotnet_bundle: bool = bool(self._bin["is_dotnet_bundle"])
        # Fast C-level whole-buffer byte probes (milliseconds even on 100 MB files)
        # so large Rust/Dart binaries whose markers sit mid-file still classify accurately.
        self._has_rust_bytes: bool = bool(
            self.sample
            and (
                b"rustc/" in self.sample
                or b"core::panicking" in self.sample
                or b"rust_begin_unwind" in self.sample
            )
        )
        self._has_dart_aot_bytes: bool = bool(
            self.sample
            and (
                b"_kDartVmSnapshotData" in self.sample
                or b"_kDartIsolateSnapshotData" in self.sample
            )
        )

        if strings is None:
            self.strings = self._extract_bounded_strings(self.sample) if self.sample else []
        else:
            self.strings = list(strings)

        # Bound string scanning so 100+ MiB bundles with millions of extracted
        # strings never stall triage for 55-79 seconds.
        if len(self.strings) > 25_000:
            scan_strings = self.strings[:12_500] + self.strings[-12_500:]
        else:
            scan_strings = self.strings
        self._exact_strings: set[str] = {s.strip() for s in scan_strings if s}
        joined = "\n".join(scan_strings)
        if len(joined) > 4_194_304:
            joined = joined[:2_097_152] + "\n" + joined[-2_097_152:]
        self._joined_strings = joined
        self._lower_strings = joined.lower()

    @staticmethod
    def _extract_bounded_strings(data: bytes) -> list[str]:
        if not data:
            return []
        if len(data) > 1_048_576:
            buf = data[:524_288] + b"\x00" + data[-524_288:]
        else:
            buf = data
        return [m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{5,120}", buf)[:20_000]]

    @classmethod
    def from_file(cls, path: str | Path, strings: list[str] | None = None) -> "CompilerPersonalityDetector":
        """Create a detector from a file path."""
        p = Path(path)
        data = b""
        if p.exists():
            data = p.read_bytes()
        return cls(sample_bytes=data, strings=strings)

    @classmethod
    def from_profile(cls, profile: dict[str, Any]) -> "CompilerPersonalityDetector":
        """Create a detector from an existing triage profile dictionary."""
        strings = profile.get("strings", []) or []
        data = b""
        if profile.get("sample_bytes"):
            data = profile["sample_bytes"]
        elif profile.get("path"):
            p = Path(profile["path"])
            if p.exists():
                data = p.read_bytes()
        return cls(sample_bytes=data, strings=strings)

    def detect(self) -> dict[str, Any]:
        """Run all detection heuristics and return a combined report."""
        personality = self.detect_personality()
        obfuscation = self.detect_obfuscation()
        suggestion = self.suggest_backend(obfuscation)
        return {
            "compiler": {
                "name": personality.compiler,
                "confidence": round(personality.compiler_confidence, 3),
            },
            "linker": {
                "name": personality.linker,
                "confidence": round(personality.linker_confidence, 3),
            },
            "packer": {
                "name": personality.packer,
                "confidence": round(personality.packer_confidence, 3),
            },
            "protector": {
                "name": personality.protector,
                "confidence": round(personality.protector_confidence, 3),
            },
            "language_runtime": personality.language_runtime,
            "obfuscation": {
                "entropy": round(obfuscation.entropy, 3),
                "high_entropy": obfuscation.high_entropy,
                "stripped": obfuscation.stripped,
                "section_anomalies": obfuscation.section_anomalies,
                "anti_debug_strings": obfuscation.anti_debug_strings,
                "vm_bytecode_signatures": obfuscation.vm_bytecode_signatures,
                "import_table_tiny": obfuscation.import_table_tiny,
                "import_table_huge": obfuscation.import_table_huge,
                "suspected_obfuscation": obfuscation.suspected_obfuscation,
            },
            "suggested_backend": suggestion,
            "notes": personality.notes,
        }

    def detect_personality(self) -> CompilerPersonality:
        """Infer compiler/linker/packer/protector from binary headers and strings."""
        scores: dict[str, float] = {}
        notes: list[str] = []
        sec_set = set(self._section_names)

        for compiler, hints in self._COMPILER_HINTS.items():
            score = 0.0
            for lib in hints["libs"]:
                if lib.lower() in self._lower_strings:
                    score += 0.2
            # Match section patterns strictly against parsed binary section headers!
            if self._is_structured_binary:
                for section_re in hints["sections"]:
                    if any(re.search(section_re, sec) for sec in self._section_names):
                        score += 0.15
            for s in hints["strings"]:
                if s in self._joined_strings:
                    score += 0.25
            scores[compiler] = score

        # Delphi confirmation: require authentic Delphi/Borland evidence (never generic strings).
        delphi_confirmed = bool(
            "borlndmm" in self._lower_strings
            or self._DELPHI_RTL_BPL_RE.search(self._joined_strings)
            or "Borland" in self._joined_strings
            or "Delphi" in self._joined_strings
            or ".itext" in sec_set
            or (self._fmt == "pe" and {"CODE", "DATA", "BSS"}.issubset(sec_set))
        )
        if not delphi_confirmed:
            scores["delphi"] = 0.0
        elif self._fmt == "pe" and {"CODE", "DATA", "BSS"}.issubset(sec_set):
            scores["delphi"] = max(scores["delphi"], 0.65)

        # Format-specific structural compiler boosts
        if self._fmt == "pe" and self._bin.get("has_rich_header"):
            scores["msvc"] = scores.get("msvc", 0.0) + 0.35
        if self._fmt == "macho":
            # Apple Mach-O binaries default to Apple Clang unless Rust/Go/GCC explicitly matched.
            if "__TEXT" in sec_set:
                scores["clang"] = scores.get("clang", 0.0) + 0.30
            # Never assign MSVC to ELF/Mach-O
            scores["msvc"] = 0.0
        elif self._fmt == "elf":
            scores["msvc"] = 0.0
        if self._GO_VERSION_RE.search(self._joined_strings) and (
            "runtime." in self._joined_strings or ".gopclntab" in sec_set or "__gopclntab" in sec_set
        ):
            scores["go"] = max(scores.get("go", 0.0) + 0.35, 0.70)
        if self._has_rust_bytes:
            scores["rust"] = max(scores.get("rust", 0.0) + 0.5, 0.75)

        # Managed .NET CLR / .NET 8 single-file assemblies
        if self._is_dotnet_clr or self._is_dotnet_bundle:
            scores["dotnet"] = 0.95

        # Prefer Go/Rust/.NET over generic CRT compilers (e.g. MSVC/GCC) when strongly evidenced.
        if scores.get("dotnet", 0.0) >= 0.9:
            compiler = "dotnet"
            compiler_confidence = min(scores["dotnet"], 1.0)
        elif scores.get("rust", 0.0) >= 0.5:
            compiler = "rust"
            compiler_confidence = min(scores["rust"], 1.0)
        elif scores.get("go", 0.0) >= 0.5:
            compiler = "go"
            compiler_confidence = min(scores["go"], 1.0)
        else:
            best_c = max(scores, key=lambda k: scores[k]) if scores else None
            best_score = scores.get(best_c, 0.0) if best_c else 0.0
            if best_score > 0.0:
                compiler = best_c
                compiler_confidence = min(best_score, 1.0)
            else:
                compiler = None
                compiler_confidence = 0.0

        if compiler and compiler_confidence < 0.15:
            notes.append(f"{compiler} hint detected but confidence is low")

        packer, packer_confidence = self._detect_packer()
        protector, protector_confidence = self._detect_protector()
        linker = self._detect_linker(compiler)
        language_runtime = self._detect_language_runtime()

        if packer_confidence > 0.5:
            notes.append(f"likely packed with {packer} (confidence {packer_confidence:.2f})")
        if protector_confidence > 0.5:
            notes.append(f"likely protected with {protector} (confidence {protector_confidence:.2f})")

        return CompilerPersonality(
            compiler=compiler,
            compiler_confidence=compiler_confidence,
            linker=linker,
            packer=packer,
            packer_confidence=packer_confidence,
            protector=protector,
            protector_confidence=protector_confidence,
            language_runtime=language_runtime,
            notes=notes,
        )

    def detect_obfuscation(self) -> ObfuscationProfile:
        """Compute obfuscation heuristics using real headers + entropy."""
        whole_entropy = _shannon_entropy(self.sample)
        max_exec_entropy = 0.0
        if self._is_structured_binary and not (self._is_dotnet_clr or self._is_dotnet_bundle):
            max_exec_entropy = max(
                (float(s["entropy"]) for s in self._sections if s.get("exec") and s.get("raw_size", 0) > 512),
                default=0.0,
            )
        entropy = max(whole_entropy, max_exec_entropy)
        high_entropy = entropy >= 7.2
        anti_debug = [s for s in self._ANTI_DEBUG_STRINGS if s in self._joined_strings]
        vm_sigs: list[str] = []
        for vm, hints in self._VM_SIGNATURES.items():
            if any(h in self._joined_strings for h in hints):
                vm_sigs.append(vm)
        if (self._is_dotnet_clr or self._is_dotnet_bundle) and "dotnet" not in vm_sigs:
            vm_sigs.append("dotnet")

        section_anomalies = self._section_anomalies()
        if self._stripped_from_headers is not None:
            stripped = self._stripped_from_headers
        else:
            stripped = len(self.strings) < 30 and len(section_anomalies) == 0 and len(self.sample) > 4096

        import_count = self._rough_import_count()
        has_header_imports = bool(self._bin.get("has_imports"))
        import_table_tiny = (
            not has_header_imports
            and import_count < 3
            and len(self.sample) > 8192
            and not (self._is_dotnet_clr or self._is_dotnet_bundle)
        )
        import_table_huge = import_count > 512

        packer_name, _packer_score = self._detect_packer()
        protector_name, protector_score = self._detect_protector()
        suspected = bool(
            high_entropy
            or packer_name
            or protector_name
            or anti_debug
            or import_table_tiny
            or section_anomalies
        )

        backend = "none"
        if "vmp" in set(vm_sigs) or protector_score > 0.5:
            backend = "bochs_idb"
        elif "dotnet" in vm_sigs or "java" in vm_sigs:
            backend = "none"  # managed runtime: need different engine
        elif high_entropy:
            backend = "bochs_idb"

        return ObfuscationProfile(
            entropy=round(entropy, 3),
            high_entropy=high_entropy,
            stripped=stripped,
            section_anomalies=section_anomalies,
            anti_debug_strings=anti_debug,
            vm_bytecode_signatures=vm_sigs,
            import_table_tiny=import_table_tiny,
            import_table_huge=import_table_huge,
            suspected_obfuscation=suspected,
            suggested_backend=backend,
        )

    def suggest_backend(self, obfuscation: ObfuscationProfile | None = None) -> str:
        """Suggest an execution backend based on detected personality."""
        if obfuscation is None:
            obfuscation = self.detect_obfuscation()
        if obfuscation.vm_bytecode_signatures:
            if "solana_bpf" in obfuscation.vm_bytecode_signatures:
                return "custom_isa:solana-bpf"
            if "evm" in obfuscation.vm_bytecode_signatures:
                return "custom_isa:evm"
        if obfuscation.suspected_obfuscation and obfuscation.suggested_backend:
            return obfuscation.suggested_backend
        return "none"

    def _detect_packer(self) -> tuple[str | None, float]:
        if self._is_structured_binary:
            best_name: str | None = None
            best_score = 0.0
            for name, patterns in self._PACKER_SECTION_PATTERNS.items():
                hits = sum(
                    1
                    for sec in self._section_names
                    if any(pat.match(sec) for pat in patterns)
                )
                score = min(1.0, hits * 0.6)
                if name == "upx" and (b"UPX!" in self.sample[:4096] or b"UPX!" in self.sample[-4096:]):
                    score = max(score, 0.9)
                if score > best_score:
                    best_score = score
                    best_name = name
            return best_name, best_score
        return self._best_match(self._PACKER_HINTS)

    def _detect_protector(self) -> tuple[str | None, float]:
        if self._is_structured_binary:
            best_name: str | None = None
            best_score = 0.0
            for name, patterns in self._PROTECTOR_SECTION_PATTERNS.items():
                hits = sum(
                    1
                    for sec in self._section_names
                    if any(pat.match(sec) for pat in patterns)
                )
                score = min(1.0, hits * 0.6)
                if score > best_score:
                    best_score = score
                    best_name = name
            return best_name, best_score
        return self._best_match(self._PROTECTOR_HINTS)

    def _best_match(self, table: dict[str, list[str]]) -> tuple[str | None, float]:
        """Exact case-sensitive token matching for unstructured/synthetic inputs."""
        best_name: str | None = None
        best_score = 0.0
        for name, hints in table.items():
            score = sum(0.5 for h in hints if h in self._exact_strings)
            if score > best_score:
                best_score = score
                best_name = name
        return best_name, min(best_score, 1.0)

    def _detect_linker(self, compiler: str | None) -> str | None:
        if compiler == "gcc":
            return "ld/gnu"
        if compiler == "clang":
            return "ld64" if self._fmt == "macho" else "ld.lld"
        if compiler == "msvc":
            return "link"
        if compiler == "go":
            return "go linker"
        if compiler == "rust":
            return "lld"
        if compiler == "dotnet":
            return "clr"
        return None

    def _detect_language_runtime(self) -> str | None:
        if self._is_dotnet_clr or self._is_dotnet_bundle:
            return "dotnet"
        if self._has_dart_aot_bytes:
            return "dart"
        lower = self._lower_strings
        if "go.buildid" in lower or (
            self._GO_VERSION_RE.search(self._joined_strings) and "runtime." in self._joined_strings
        ):
            return "go"
        if self._has_rust_bytes or any(
            m in self._joined_strings
            for m in ("rustc/", "rust_panic", "rust_begin_unwind", "core::panicking")
        ):
            return "rust"
        if "msvcrt" in lower and "msvcp" in lower:
            return "msvc_cpp"
        if "libstdc++" in lower or "libc++" in lower:
            return "cpp_stdlib"
        if any(s in lower for s in ("pyinstaller", "py_initialize")):
            return "python"
        if any(s in lower for s in ("jvm", "java/lang")):
            return "java"
        if any(s in lower for s in ("mscorlib", "system.private.corelib")):
            return "dotnet"
        if "solana_program" in lower:
            return "solana_rust_c"
        return None

    def _section_anomalies(self) -> list[str]:
        anomalies: list[str] = []
        if self._is_structured_binary:
            for sec in self._section_names:
                for pname, patterns in self._PACKER_SECTION_PATTERNS.items():
                    if any(pat.match(sec) for pat in patterns):
                        anomalies.append(f"packer section: {sec} ({pname})")
                        break
            if not (self._is_dotnet_clr or self._is_dotnet_bundle):
                for s in self._sections:
                    if s.get("exec") and s.get("raw_size", 0) > 512 and float(s.get("entropy", 0.0)) >= 7.2:
                        anomalies.append(
                            f"high-entropy executable section: {s['name']} ({s['entropy']:.2f})"
                        )
            return anomalies

        # Unstructured/synthetic inputs: only flag explicit packer section tokens.
        for tok in ("UPX0", "UPX1", ".petite", ".aspack", ".vmp0", ".vmp1", ".themida"):
            if tok in self._exact_strings:
                anomalies.append(f"packer section: {tok}")
        return anomalies

    def _rough_import_count(self) -> int:
        lower = self._lower_strings
        common_imports = (
            "kernel32", "ntdll", "user32", "advapi32", "shell32",
            "msvcrt", "libc.so", "libpthread", "libdl", "libsystem",
        )
        count = 0
        for imp in common_imports:
            count += lower.count(imp)
        return count
