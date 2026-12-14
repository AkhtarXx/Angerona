"""Packing/protector multi-signal detector (roadmap Phase 7).

Research basis (research/agnostic/packing-obfuscation_vetted.md):
  Lyda & Hamrock (>6.8 entropy is packing-suspicious); section names (.vmp*,
  UPX0/1, .themida, .aspack, .enigma, .obsidium); import-count 1–8 anomaly;
  TLS callbacks; EP position outside code section; overlay anomaly;
  virtual-vs-raw size ratio.

The detector emits a :class:`PackingReport` — never a yes/no verdict. Strength
is a score 0..1, family is the matched packer name or "" when ambiguous, and
each contributing signal is itemized so the analyst sees exactly what fired.
"""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path


_KNOWN_PACKER_SECTION_PATTERNS = [
    (re.compile(r"^UPX[0-9!]?$", re.I), "upx"),
    (re.compile(r"^\.vmp\d+$", re.I), "vmprotect"),
    (re.compile(r"^\.themida$", re.I), "themida"),
    (re.compile(r"^\.winlice", re.I), "winlicense"),
    (re.compile(r"^aspack", re.I), "aspack"),
    (re.compile(r"^\.mpress", re.I), "mpress"),
    (re.compile(r"^\.enigma", re.I), "enigma"),
    (re.compile(r"^\.obsidium", re.I), "obsidium"),
    (re.compile(r"^\.taz$", re.I), "tazer"),
    (re.compile(r"^\.petite", re.I), "petite"),
    (re.compile(r"^\.adata$", re.I), "asprotect"),
]


@dataclass
class PackingSignal:
    name: str
    value: float
    weight: float
    note: str = ""

    def as_dict(self) -> dict:
        return {"name": self.name, "value": round(self.value, 3),
                "weight": self.weight, "note": self.note}


@dataclass
class PackingReport:
    strength: float                   # 0..1 (0=unpacked, 1=definitely packed)
    family: str = ""                  # "upx" | "vmprotect" | "themida" | "" (ambiguous)
    signals: list[PackingSignal] = field(default_factory=list)
    sections: list[str] = field(default_factory=list)

    @property
    def is_packed(self) -> bool:
        if self.family in {"go-runtime", "dotnet-aot", "dotnet-managed"}:
            return False
        return self.strength >= 0.5

    def as_dict(self) -> dict:
        return {
            "strength": round(self.strength, 3),
            "family": self.family,
            "is_packed": self.is_packed,
            "signals": [s.as_dict() for s in self.signals],
            "sections": self.sections,
        }


_DOTNET_BUNDLE_SIG = bytes.fromhex(
    "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
)


def _has_pe_clr_header(data: bytes) -> bool:
    """Return True if PE DataDirectory[14] (COM/CLR runtime header) is populated."""
    pe_off, _ = _find_pe_header(data)
    if pe_off is None:
        return False
    coff = pe_off + 4
    if coff + 20 > len(data):
        return False
    opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    opt_off = coff + 20
    if opt_size < 216 or opt_off + opt_size > len(data):
        return False
    magic = int.from_bytes(data[opt_off:opt_off + 2], "little")
    if magic == 0x10B:
        num_dirs_off = opt_off + 92
        clr_dir_off = opt_off + 96 + 14 * 8
    elif magic == 0x20B:
        num_dirs_off = opt_off + 108
        clr_dir_off = opt_off + 112 + 14 * 8
    else:
        return False
    if clr_dir_off + 8 > opt_off + opt_size or clr_dir_off + 8 > len(data):
        return False
    num_dirs = int.from_bytes(data[num_dirs_off:num_dirs_off + 4], "little")
    if num_dirs <= 14:
        return False
    clr_rva = int.from_bytes(data[clr_dir_off:clr_dir_off + 4], "little")
    clr_size = int.from_bytes(data[clr_dir_off + 4:clr_dir_off + 8], "little")
    return clr_rva != 0 and clr_size >= 0x48


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from collections import Counter

    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def _find_pe_header(data: bytes) -> tuple[int | None, int | None]:
    """Find NT headers offset for a PE. Returns (pe_off, nt_off)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None, None
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if pe_off + 4 > len(data):
        return None, None
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None, pe_off
    return pe_off, pe_off


def _pe_sections(data: bytes) -> list[dict]:
    """Parse PE sections for entropy/import analysis."""
    off, pe_off = _find_pe_header(data)
    if off is None:
        return []
    coff = pe_off + 4
    if coff + 20 > len(data):
        return []
    n_sect = int.from_bytes(data[coff + 2:coff + 4], "little")
    n_sect = min(n_sect, 128)
    opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    sect_off = coff + 20 + opt_size
    sections = []
    for i in range(n_sect):
        o = sect_off + i * 40
        if o + 40 > len(data):
            break
        name = data[o:o + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        vsize = int.from_bytes(data[o + 8:o + 12], "little")
        vaddr = int.from_bytes(data[o + 12:o + 16], "little")
        raw_size = int.from_bytes(data[o + 16:o + 20], "little")
        raw_ptr = int.from_bytes(data[o + 20:o + 24], "little")
        characteristics = int.from_bytes(data[o + 36:o + 40], "little")
        chunk = data[raw_ptr:raw_ptr + min(raw_size, 64 * 1024)]
        sections.append({"name": name, "vsize": vsize, "vaddr": vaddr,
                          "raw_size": raw_size, "raw_ptr": raw_ptr,
                          "flags": 0x4 if characteristics & 0x20000000 else 0,
                          "entropy": _entropy(chunk)})
    return sections


def _elf_sections(data: bytes) -> list[dict]:
    """Parse ELF32/ELF64 section headers for entropy/flags analysis."""
    if len(data) < 0x40 or data[:4] != b"\x7fELF":
        return []
    is_64 = data[4] == 2
    little = data[5] != 2
    endian = "little" if little else "big"
    try:
        if is_64:
            shoff = int.from_bytes(data[0x28:0x30], endian)
            shentsize = int.from_bytes(data[0x3A:0x3C], endian)
            shnum = int.from_bytes(data[0x3C:0x3E], endian)
            if shnum > 128:
                shnum = 128
            shstrndx = int.from_bytes(data[0x3E:0x40], endian)
        else:
            shoff = int.from_bytes(data[0x20:0x24], endian)
            shentsize = int.from_bytes(data[0x2E:0x30], endian)
            shnum = int.from_bytes(data[0x30:0x32], endian)
            if shnum > 128:
                shnum = 128
            shstrndx = int.from_bytes(data[0x32:0x34], endian)
    except (IndexError, ValueError):
        return []
    if not shoff or not shentsize or shnum <= 0 or shoff + shnum * shentsize > len(data):
        return []

    def _section(index: int) -> dict:
        off = shoff + index * shentsize
        if is_64:
            name_off = int.from_bytes(data[off:off + 4], endian)
            flags = int.from_bytes(data[off + 8:off + 16], endian)
            addr = int.from_bytes(data[off + 16:off + 24], endian)
            raw_ptr = int.from_bytes(data[off + 24:off + 32], endian)
            size = int.from_bytes(data[off + 32:off + 40], endian)
        else:
            name_off = int.from_bytes(data[off:off + 4], endian)
            flags = int.from_bytes(data[off + 8:off + 12], endian)
            addr = int.from_bytes(data[off + 12:off + 16], endian)
            raw_ptr = int.from_bytes(data[off + 16:off + 20], endian)
            size = int.from_bytes(data[off + 20:off + 24], endian)
        return {"name_off": name_off, "flags": flags, "vaddr": addr,
                "raw_ptr": raw_ptr, "raw_size": size, "vsize": size}

    try:
        strtab = _section(shstrndx)
        str_off = int(strtab["raw_ptr"])
        str_size = int(strtab["raw_size"])
        str_data = data[str_off:str_off + str_size]
    except (IndexError, ValueError):
        return []
    sections = []
    for i in range(shnum):
        try:
            s = _section(i)
        except (IndexError, ValueError):
            break
        name_off = int(s["name_off"])
        name = ""
        if 0 <= name_off < len(str_data):
            end = str_data.find(b"\x00", name_off)
            name = str_data[name_off:end if end >= 0 else None].decode(
                "ascii", errors="ignore"
            )
        chunk = data[int(s["raw_ptr"]):int(s["raw_ptr"]) + min(int(s["raw_size"]), 64 * 1024)]
        sections.append({
            "name": name,
            "vsize": int(s["vsize"]),
            "vaddr": int(s["vaddr"]),
            "raw_size": int(s["raw_size"]),
            "raw_ptr": int(s["raw_ptr"]),
            "flags": int(s["flags"]),
            "entropy": _entropy(chunk),
        })
    return sections


def _pe_import_count(data: bytes) -> int:
    """crude import parsing: count import table entries."""
    pe_off, _ = _find_pe_header(data)
    if pe_off is None:
        return 0
    coff = pe_off + 4
    opt_off = coff + 20
    opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    if opt_off + opt_size > len(data):
        return 0
    # import dir is data dir entry #1 at opt + 96 (PE32) or + 112 (PE32+)
    magic = int.from_bytes(data[opt_off:opt_off + 2], "little")
    off_entry = opt_off + (96 if magic == 0x10b else 112)
    if off_entry + 8 > len(data):
        return 0
    imp_rva = int.from_bytes(data[off_entry:off_entry + 4], "little")
    if not imp_rva:
        return 0
    return imp_rva  # returning RVA here only as a presence signal


def detect_packing(data: bytes) -> PackingReport:
    """Score packing across PE-section signals. Higher strength = stronger suspect."""
    if not data:
        return PackingReport(strength=0.0)

    signals: list[PackingSignal] = []

    # 1. PE/ELF sections + entropy
    sections = _pe_sections(data)
    elf_sections = False
    if not sections and data[:4] == b"\x7fELF":
        sections = _elf_sections(data)
        elf_sections = True
    has_high_entropy_exec = False
    if sections:
        names = {s["name"] for s in sections}
        # 1a. known packer section names
        for s in sections:
            for pattern, family in _KNOWN_PACKER_SECTION_PATTERNS:
                if pattern.match(s["name"]):
                    signals.append(PackingSignal(
                        name="known-packer-section",
                        value=0.95, weight=0.55,
                        note=f"{family} section marker {s['name']!r}"))
        # 1b. per-section entropy. Non-executable data sections (`.rodata`,
        # `.rdata`, resources) routinely exceed 6.8 without any packing, so a
        # high-entropy data section alone must not claim the binary is packed.
        text_entropy = max(
            (
                s["entropy"]
                for s in sections
                if s["name"].lower() in {".text", "text", ".code", "code", "__text"}
            ),
            default=0.0,
        )
        for s in sections:
            executable_section = bool(int(s.get("flags") or 0) & 0x4)
            if executable_section and s["raw_size"] > 512 and s["entropy"] >= 7.0:
                has_high_entropy_exec = True
            if s["entropy"] >= 6.8 and s["raw_size"] > 512:
                if executable_section or (
                    text_entropy >= 6.5
                    and s["name"].lower() in {".text", "text", ".code", "code", "__text"}
                ):
                    weight = 0.30
                elif text_entropy >= 6.5:
                    weight = 0.15
                else:
                    # High-entropy data with a low-entropy code section is
                    # normal (embedded blobs, tables, crypto constants).
                    weight = 0.08
                signals.append(PackingSignal(
                    name="high-entropy-section", value=s["entropy"] / 8.0,
                    weight=weight, note=f"{s['name']} entropy={s['entropy']:.2f}"))
        # 1c. virtual-vs-raw size ratio (sparse/raw→virtual expansion suggests
        # packing only on executable sections; non-executable .data/.bss/.rsrc
        # routinely expand virtually for zero-initialized BSS globals).
        for s in sections:
            executable_section = bool(int(s.get("flags") or 0) & 0x4)
            if (
                executable_section
                and s["raw_size"] > 0
                and s["vsize"] > s["raw_size"] * 4
                and s["vsize"] > 4096
            ):
                signals.append(PackingSignal(
                    name="raw-vs-virtual-expansion",
                    value=min(1.0, s["vsize"] / max(s["raw_size"] * 4, 1)),
                    weight=0.10,
                    note=f"{s['name']} vsize={s['vsize']} vs raw={s['raw_size']}"))
        # 1d. classes: no obvious import section signal
        # count import table presence
        if _pe_import_count(data):
            signals.append(PackingSignal(
                name="import-table-present",
                value=0.05, weight=-0.10,
                note="import table found; only 1-8 resolved imports typical of packing"))
        if elf_sections:
            standard_exec = {
                ".text", ".init", ".fini", ".plt", ".plt.got", ".plt.sec",
                ".init_array", ".fini_array",
            }
            for s in sections:
                suspicious_name = bool(
                    re.search(
                        r"(encrypt|pack|vm|obfus|protect|shell|stub)",
                        s["name"],
                        re.IGNORECASE,
                    )
                )
                if (
                    s["name"] not in standard_exec
                    and int(s.get("flags") or 0) & 0x4  # SHF_EXECINSTR
                    and s["raw_size"] > 512
                    and (suspicious_name or s["entropy"] >= 6.8)
                ):
                    signals.append(PackingSignal(
                        name="nonstandard-executable-section",
                        value=max(0.6, min(1.0, s["entropy"] / 8.0)),
                        weight=0.55,
                        note=f"{s['name']} executable entropy={s['entropy']:.2f}"))

    # 2. overlay: bytes after the last documented section end
    if sections:
        last_end = max(s["raw_ptr"] + s["raw_size"] for s in sections)
        # The ELF section header table legitimately lives after the content
        # sections; do not count it as an overlay anomaly.
        if data[:4] == b"\x7fELF" and len(data) >= 0x3E:
            shoff = int.from_bytes(data[0x28:0x30], "little" if data[5] != 2 else "big")
            shentsize = int.from_bytes(data[0x3A:0x3C], "little" if data[5] != 2 else "big")
            shnum = int.from_bytes(data[0x3C:0x3E], "little" if data[5] != 2 else "big")
            shdr_end = shoff + shentsize * shnum
            if shoff and shdr_end == len(data):
                last_end = max(last_end, shdr_end)
        overlay = len(data) - last_end
        if overlay > 128:
            signals.append(PackingSignal(
                name="overlay-anomaly",
                value=min(1.0, overlay / 16384),
                weight=0.10,
                note=f"{overlay} bytes after last section"))

    # 3. entrypoint position: last section + initially writable is typical
    # skip full EP resolution as a further strengthening (already strong from 1+2)

    # 4. TLS callbacks: PE32+ TLS dir entry (#9)
    pe_off, _ = _find_pe_header(data)
    if pe_off is not None:
        coff = pe_off + 4
        opt_off = coff + 20
        opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
        magic = int.from_bytes(data[opt_off:opt_off + 2], "little")
        tls_off = opt_off + (96 + 9 * 8 if magic == 0x10b else 112 + 9 * 8)
        if tls_off + 4 <= len(data):
            tls_rva = int.from_bytes(data[tls_off:tls_off + 4], "little")
            if tls_rva:
                signals.append(PackingSignal(
                    name="tls-callbacks", value=0.4, weight=0.20,
                    note="TLS callback table present (protector classes use it)"))

    # Authentic UPX header/trailer magic check (e.g., UPX-packed ELF with stripped shdrs).
    # Bounded strictly to the first/last 4 KiB to avoid random hits in large binaries.
    if (
        (data[:4] == b"\x7fELF" or pe_off is not None)
        and not any(s.name == "known-packer-section" for s in signals)
        and (b"UPX!" in data[:4096] or b"UPX!" in data[-4096:])
    ):
        signals.append(PackingSignal(
            name="known-packer-header",
            value=0.95,
            weight=0.55,
            note="upx header marker 'UPX!'",
        ))

    # Aggregate
    if signals:
        weight_sum = sum(abs(s.weight) for s in signals)
        # Signed aggregation: negative-weight signals (import table, runtime
        # image) reduce strength; positive signals increase it.
        raw = sum(s.weight * s.value for s in signals) / max(weight_sum, 0.01)
        strength = min(1.0, max(0.0, raw))
    else:
        strength = 0.0
    # family: if any signal identified a specific packer, name it; else ""
    family = ""
    for s in signals:
        if s.name in {"known-packer-section", "known-packer-header", "nonstandard-executable-section"}:
            m = re.search(r"(upx|vmprotect|themida|winlicense|aspack|mpress|enigma|obsidium|tazer|petite|asprotect|encrypted)", s.note)
            if m:
                family = m.group(1).lower()
                break

    strong_packing_evidence = any(
        s.name in {"known-packer-section", "known-packer-header", "nonstandard-executable-section"}
        for s in signals
    )

    # Non-executable-section-only heuristics (.rsrc/.rdata entropy, overlay,
    # TLS callbacks, non-exec expansion) must never inflate strength > 0.45
    # unless an executable code section has entropy >= 7.0 or a known packer
    # signature/section marker fired.
    if not strong_packing_evidence and not has_high_entropy_exec and not family:
        strength = min(strength, 0.45)

    # Runtime-image overrides: high entropy is normal for Go/.NET AOT/classic
    # .NET CLR assemblies (which store IL + embedded resources inside .text),
    # while a PyInstaller executable is a self-extracting Python runtime.
    # Bound lowercasing on very large files (>8 MiB) to head + tail slices.
    if len(data) <= 8 * 1024 * 1024:
        lower = data.lower()
    else:
        lower = data[: 2 * 1024 * 1024].lower() + b"\x00" + data[-2 * 1024 * 1024 :].lower()

    has_pyi_cookie = b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-262144:]
    pyinstaller_markers = sum(
        1 for marker in (b"pyinstaller", b"pyz-00", b"meipass") if marker in lower
    )
    is_dotnet_bundle = _DOTNET_BUNDLE_SIG in data
    is_classic_dotnet = (
        _has_pe_clr_header(data)
        or (
            b"BSJB" in data
            and (
                b"mscoree.dll" in lower
                or b"_corexemain" in lower
                or b"_cordllmain" in lower
            )
        )
    )
    if has_pyi_cookie or pyinstaller_markers >= 2 or (
        pyinstaller_markers >= 1
        and any(s.name == "overlay-anomaly" for s in signals)
    ):
        family = "pyinstaller"
        strength = max(strength, 0.9)
        signals.append(PackingSignal(
            name="runtime-packer-pyinstaller", value=1.0, weight=0.55,
            note="PyInstaller/Python self-extracting runtime"))
    elif (
        not strong_packing_evidence
        and re.search(rb"go1\.\d+", data[: 4 * 1024 * 1024] if len(data) > 8 * 1024 * 1024 else data)
        and (b"runtime.main" in lower or b"runtime.goexit" in lower or b"gopclntab" in lower)
    ):
        family = "go-runtime"
        strength = min(strength, 0.15)
        signals.append(PackingSignal(
            name="runtime-image-go", value=0.0, weight=-0.30,
            note="Go runtime image; section entropy is not a packer signal"))
    elif not strong_packing_evidence and (
        is_dotnet_bundle
        or (b"System.Private.CoreLib" in data and b"System.Runtime" in data)
        or (b"system.private.corelib" in lower and b"system.runtime" in lower)
    ):
        family = "dotnet-aot"
        strength = min(strength, 0.15)
        signals.append(PackingSignal(
            name="runtime-image-dotnet-aot", value=0.0, weight=-0.30,
            note=".NET NativeAOT / single-file runtime image; section entropy is not a packer signal"))
    elif not strong_packing_evidence and is_classic_dotnet:
        family = "dotnet-managed"
        strength = min(strength, 0.15)
        signals.append(PackingSignal(
            name="runtime-image-dotnet-managed", value=0.0, weight=-0.30,
            note="Classic .NET CLR assembly; managed IL/resources in .text are not packing"))

    return PackingReport(strength=strength, family=family,
                          signals=signals, sections=[s["name"] for s in sections])


def detect_packing_file(path: str | Path) -> PackingReport:
    return detect_packing(Path(path).read_bytes())
