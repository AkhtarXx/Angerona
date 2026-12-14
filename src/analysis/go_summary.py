"""Go binary user-package, crypto/string constant, and selective Ghidra target summary.

Builds on :mod:`src.analysis.prod_binary_recovery` ``.gopclntab`` extraction and
extends it across Go 1.2–1.24 (``0xfffffffb``, ``0xfffffffa``, ``0xfffffff0``,
``0xfffffff1``) for both ELF and PE binaries:

- Separates user code (``main.*`` and main module packages) from third-party
  dependencies and Go runtime/stdlib functions.
- Computes function byte sizes from sorted ``functab`` entries.
- Extracts ``go.buildinfo`` version, module path, and dependencies.
- Surfaces ``crypto/*``, ``encoding/*``, ``hash/*``, and ``compress/*`` stdlib
  packages linked into the binary.
- Mines high-signal strings and crypto/XOR/base64/S-box constants from
  ``.rodata`` (ELF) or ``.rdata`` (PE) annotated with exact virtual addresses.
- Emits a ready-to-pass ``target_functions`` / ``recommended_ghidra_targets``
  list (top 25 user functions) for selective Ghidra decompilation.
"""

from __future__ import annotations

import io
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.analysis.prod_binary_recovery import (
    _GO_PCLNTAB_MAGICS,
    _find_pclntab_blob,
    recover_go_metadata,
)

_GO_RUNTIME_ONLY_PREFIXES = (
    "runtime.", "runtime/", "internal/", "type:", "type..", "go:", "go.",
    "vendor/", "syscall.", "sync.", "reflect.", "os.", "io.", "fmt.",
    "strings.", "bytes.", "strconv.", "unicode.", "math.", "sort.", "time.",
    "errors.", "context.", "net.", "net/", "crypto/", "encoding/", "bufio.",
    "path.", "path/", "filepath.", "flag.", "log.", "regexp.", "compress/",
    "hash/", "archive/", "container/", "database/", "debug/", "embed.",
    "html/", "image/", "index/", "mime/", "plugin.", "slices.", "maps.",
    "cmp.", "iter.", "text/", "testing.", "unsafe.", "expvar.",
)

_CRYPTO_ENCODING_PREFIXES = (
    "crypto/", "encoding/", "hash/", "compress/", "math/big",
    "golang.org/x/crypto/",
)

_KNOWN_CRYPTO_PATTERNS: list[tuple[str, bytes]] = [
    ("AES_SBOX", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("CHACHA20_SIGMA", b"expand 32-byte k"),
    ("CHACHA20_TAU", b"expand 16-byte k"),
    ("SHA256_H0_LE", struct.pack("<II", 0x6A09E667, 0xBB67AE85)),
    ("SHA256_K0_LE", struct.pack("<II", 0x428A2F98, 0x71374491)),
    ("MD5_INIT_LE", struct.pack("<IIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)),
    ("BASE64_STD", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    ("BASE64_URL", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"),
    ("BASE32_STD", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
]

_NOISE_STRING_SUBSTRS = (
    "runtime.", "internal/", "reflect.", "syscall.", "sync.", "/usr/local/go/",
    "GOROOT", "GOPATH", "type..", "go.itab.", "go.string.", "bad g status",
    "fatal error:", "goroutine ", "panic: ", "invalid memory address",
    "slice bounds out of range", "index out of range", "fmtFlags", "reflectlite",
    "malloc during signal", "findrunnable", "dodeltimer", "bad use of bucket",
    "advertise error", "wait for GC cycle", "gc gp in", "SetIterKey", "MapKeys",
    "clearflags", "floatToken", "complexTokens", "sortkey",
)


@dataclass
class GoFunctionDetail:
    name: str
    address: int
    size: int
    category: str  # user_main | third_party | stdlib | runtime
    package: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "address": hex(self.address),
            "size": self.size,
            "category": self.category,
            "package": self.package,
        }


def _extract_package(func_name: str) -> str:
    """Extract the Go package prefix from a pclntab function symbol name."""
    # e.g. "main.(*Grid).Solve" -> "main"
    # e.g. "crypto/aes.NewCipher" -> "crypto/aes"
    # e.g. "github.com/foo/bar.(*Baz).Run" -> "github.com/foo/bar"
    if not func_name:
        return ""
    slash = func_name.rfind("/")
    dot = func_name.find(".", max(0, slash))
    if dot > 0:
        return func_name[:dot]
    return func_name


def _classify_symbol(name: str, main_mod: str = "") -> str:
    if name.startswith("main.") or (main_mod and (name.startswith(main_mod + ".") or name.startswith(main_mod + "/"))):
        return "user_main"
    if name.startswith(("runtime.", "runtime/", "internal/", "type:", "type..", "go:", "go.")):
        return "runtime"
    if any(name.startswith(p) for p in _GO_RUNTIME_ONLY_PREFIXES):
        return "stdlib"
    pkg = _extract_package(name)
    if "/" in pkg and "." in pkg.split("/", 1)[0]:
        return "third_party"
    if pkg in {"C", "_cgo"} or name.startswith("_cgo"):
        return "runtime"
    if "." in name and not name.startswith("_"):
        # Unqualified short package names not in stdlib are often local/user packages
        first_seg = pkg.split("/", 1)[0]
        if first_seg in {"vendor", "syscall", "runtime", "internal", "reflect", "fmt", "os", "io", "net", "sync", "time", "math", "sort", "flag", "log", "path", "bufio", "bytes", "strings", "strconv", "unicode", "errors", "context", "regexp", "crypto", "encoding", "compress", "hash", "archive", "html", "image", "mime", "text", "debug", "database", "container", "index", "embed", "slices", "maps", "cmp", "iter", "unsafe", "testing", "plugin", "expvar"}:
            return "stdlib"
        return "user_main" if main_mod and first_seg == main_mod else "third_party"
    return "stdlib"


def _parse_all_pclntab_functions(
    blob: bytes,
    ver_label: str,
    end: str,
    main_mod: str = "",
) -> tuple[list[GoFunctionDetail], list[str]]:
    """Parse all functions (with computed sizes) across Go 1.2–1.24 pclntab layouts."""
    if len(blob) < 16:
        return [], []
    ptr_sz = blob[7]
    if ptr_sz not in (4, 8):
        return [], []
    ptr_fmt = (end + "Q") if ptr_sz == 8 else (end + "I")

    raw_entries: list[tuple[int, str]] = []
    sentinel_end_va = 0
    source_files: list[str] = []

    try:
        if ver_label in {"go1.18-1.19", "go1.20+"} and len(blob) >= 8 + 8 * ptr_sz:
            hdr = [struct.unpack_from(ptr_fmt, blob, 8 + k * ptr_sz)[0] for k in range(8)]
            nfunc, nfiles, text_start, fn_name_off, _cu_off, filetab_off, _pctab_off, pcln_off = hdr
            if 0 < nfunc < 500_000 and fn_name_off < len(blob) and pcln_off < len(blob):
                limit = min(nfunc, 60_000)
                for i in range(limit):
                    ent_pos = pcln_off + i * 8
                    if ent_pos + 8 > len(blob):
                        break
                    entry_off, func_info_off = struct.unpack_from(end + "II", blob, ent_pos)
                    fi_pos = pcln_off + func_info_off
                    if fi_pos + 8 > len(blob):
                        continue
                    _fe, name_off = struct.unpack_from(end + "Ii", blob, fi_pos)
                    npos = fn_name_off + name_off
                    if 0 <= npos < len(blob):
                        nul = blob.find(b"\x00", npos, min(len(blob), npos + 512))
                        if nul > npos:
                            fname = blob[npos:nul].decode("utf-8", errors="ignore")
                            if fname:
                                raw_entries.append((text_start + entry_off, fname))
                # Trailing sentinel gives end of last function
                sent_pos = pcln_off + limit * 8
                if sent_pos + 4 <= len(blob):
                    sentinel_end_va = text_start + struct.unpack_from(end + "I", blob, sent_pos)[0]
                if 0 < filetab_off < len(blob):
                    cur = filetab_off
                    for _ in range(min(nfiles, 300)):
                        nul = blob.find(b"\x00", cur, min(len(blob), cur + 256))
                        if nul <= cur:
                            break
                        s = blob[cur:nul].decode("utf-8", errors="ignore")
                        if s.endswith((".go", ".s", ".c")):
                            source_files.append(s)
                        cur = nul + 1

        elif ver_label == "go1.16-1.17" and len(blob) >= 8 + 7 * ptr_sz:
            hdr = [struct.unpack_from(ptr_fmt, blob, 8 + k * ptr_sz)[0] for k in range(7)]
            nfunc, nfiles, fn_name_off, _cu_off, filetab_off, _pctab_off, pcln_off = hdr
            if 0 < nfunc < 500_000 and fn_name_off < len(blob) and pcln_off < len(blob):
                limit = min(nfunc, 60_000)
                stride = 2 * ptr_sz
                for i in range(limit):
                    ent_pos = pcln_off + i * stride
                    if ent_pos + stride > len(blob):
                        break
                    entry_va, func_info_off = struct.unpack_from(ptr_fmt + ptr_fmt[1], blob, ent_pos)
                    fi_pos = pcln_off + func_info_off
                    if fi_pos + ptr_sz + 4 > len(blob):
                        continue
                    name_off = struct.unpack_from(end + "i", blob, fi_pos + ptr_sz)[0]
                    npos = fn_name_off + name_off
                    if 0 <= npos < len(blob):
                        nul = blob.find(b"\x00", npos, min(len(blob), npos + 512))
                        if nul > npos:
                            fname = blob[npos:nul].decode("utf-8", errors="ignore")
                            if fname:
                                raw_entries.append((entry_va, fname))
                sent_pos = pcln_off + limit * stride
                if sent_pos + ptr_sz <= len(blob):
                    sentinel_end_va = struct.unpack_from(ptr_fmt, blob, sent_pos)[0]
                if 0 < filetab_off < len(blob):
                    cur = filetab_off
                    for _ in range(min(nfiles, 300)):
                        nul = blob.find(b"\x00", cur, min(len(blob), cur + 256))
                        if nul <= cur:
                            break
                        s = blob[cur:nul].decode("utf-8", errors="ignore")
                        if s.endswith((".go", ".s", ".c")):
                            source_files.append(s)
                        cur = nul + 1

        elif ver_label == "go1.2-1.15" and len(blob) >= 8 + ptr_sz:
            nfunc = struct.unpack_from(ptr_fmt, blob, 8)[0]
            if 0 < nfunc < 500_000:
                limit = min(nfunc, 60_000)
                base_ft = 8 + ptr_sz
                stride = 2 * ptr_sz
                for i in range(limit):
                    ent_pos = base_ft + i * stride
                    if ent_pos + stride > len(blob):
                        break
                    entry_va, func_info_off = struct.unpack_from(ptr_fmt + ptr_fmt[1], blob, ent_pos)
                    if func_info_off + ptr_sz + 4 > len(blob):
                        continue
                    name_off = struct.unpack_from(end + "i", blob, func_info_off + ptr_sz)[0]
                    if 0 <= name_off < len(blob):
                        nul = blob.find(b"\x00", name_off, min(len(blob), name_off + 512))
                        if nul > name_off:
                            fname = blob[name_off:nul].decode("utf-8", errors="ignore")
                            if fname:
                                raw_entries.append((entry_va, fname))
                sent_pos = base_ft + limit * stride
                if sent_pos + ptr_sz <= len(blob):
                    sentinel_end_va = struct.unpack_from(ptr_fmt, blob, sent_pos)[0]
    except Exception:
        pass

    raw_entries.sort(key=lambda item: item[0])
    details: list[GoFunctionDetail] = []
    for i, (va, fname) in enumerate(raw_entries):
        if i + 1 < len(raw_entries):
            sz = max(0, raw_entries[i + 1][0] - va)
        elif sentinel_end_va > va:
            sz = sentinel_end_va - va
        else:
            sz = 0
        # Guard against bogus inter-segment gaps inflating function size
        if sz > 16 * 1024 * 1024:
            sz = 0
        cat = _classify_symbol(fname, main_mod)
        details.append(
            GoFunctionDetail(
                name=fname,
                address=va,
                size=sz,
                category=cat,
                package=_extract_package(fname),
            )
        )
    return details, source_files


def _parse_buildinfo(data: bytes) -> dict[str, Any]:
    """Extract Go version, module path, and dependency lines from go.buildinfo."""
    go_version = ""
    main_module = ""
    deps: list[str] = []

    m_gv = re.search(rb"go1\.\d{1,2}(?:\.\d{1,2})?", data)
    if m_gv:
        go_version = m_gv.group(0).decode("ascii", errors="ignore")

    m_path = re.search(rb"(?:^|\n)path\t([A-Za-z0-9_.\-/]+)\n", data)
    if m_path:
        main_module = m_path.group(1).decode("ascii", errors="ignore")
    else:
        m_mod = re.search(rb"(?:^|\n)mod\t([A-Za-z0-9_.\-/]+)\t", data)
        if m_mod:
            main_module = m_mod.group(1).decode("ascii", errors="ignore")

    for m_dep in re.finditer(rb"(?:^|\n)dep\t([A-Za-z0-9_.\-/]+)\t([A-Za-z0-9_.+\-]+)", data):
        mod = m_dep.group(1).decode("ascii", errors="ignore")
        ver = m_dep.group(2).decode("ascii", errors="ignore")
        entry = f"{mod}@{ver}"
        if entry not in deps:
            deps.append(entry)
        if len(deps) >= 100:
            break

    return {
        "go_version": go_version,
        "main_module": main_module,
        "dependencies": deps,
    }


def _extract_rodata_segments(data: bytes) -> list[tuple[str, int, bytes]]:
    """Return ``[(section_name, base_va, bytes)]`` for ELF .rodata or PE .rdata."""
    segments: list[tuple[str, int, bytes]] = []
    if data[:4] == b"\x7fELF":
        try:
            from elftools.elf.elffile import ELFFile
            ef = ELFFile(io.BytesIO(data))
            for sec_name in (".rodata", ".data.rel.ro", ".data"):
                sec = ef.get_section_by_name(sec_name)
                if sec is not None:
                    raw = sec.data()
                    if raw:
                        segments.append((sec_name, int(sec["sh_addr"]), raw[:4 * 1024 * 1024]))
        except Exception:
            pass
    elif data[:2] == b"MZ" and len(data) >= 0x80:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 <= len(data) and data[pe_off:pe_off + 4] == b"PE\x00\x00":
            num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
            opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
            opt_off = pe_off + 24
            magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
            is_pe64 = magic == 0x20B
            img_base = (
                struct.unpack_from("<Q", data, opt_off + 24)[0]
                if is_pe64 and opt_off + 32 <= len(data)
                else (struct.unpack_from("<I", data, opt_off + 28)[0] if opt_off + 32 <= len(data) else 0)
            )
            sec_off = opt_off + opt_sz
            for i in range(min(num_sec, 96)):
                so = sec_off + i * 40
                if so + 40 > len(data):
                    break
                sname = data[so:so + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                _vs, vaddr, raw_sz, raw_ptr = struct.unpack_from("<IIII", data, so + 8)
                if sname.lower() in {".rdata", ".rodata", ".data"} and raw_sz > 0 and raw_ptr + raw_sz <= len(data):
                    segments.append((sname, img_base + vaddr, data[raw_ptr:raw_ptr + min(raw_sz, 4 * 1024 * 1024)]))

    if not segments and data:
        segments.append(("raw", 0, data[:2 * 1024 * 1024]))
    return segments


def _mine_rodata_artifacts(data: bytes) -> dict[str, Any]:
    """Mine crypto constants, base64/hex literals, and high-signal strings by VA."""
    segments = _extract_rodata_segments(data)
    crypto_constants: list[dict[str, Any]] = []
    interesting_strings: list[dict[str, Any]] = []
    seen_str: set[str] = set()

    for sec_name, base_va, raw in segments:
        # 1. Exact binary crypto / encoding constant signatures
        for label, needle in _KNOWN_CRYPTO_PATTERNS:
            idx = raw.find(needle)
            if idx >= 0:
                crypto_constants.append({
                    "kind": label,
                    "section": sec_name,
                    "va": hex(base_va + idx),
                    "preview": needle[:32].hex() if label.endswith(("_LE", "_SBOX")) else needle.decode("ascii", errors="ignore"),
                })

        # 2. High-signal printable strings from .rodata / .rdata
        if sec_name not in (".rodata", ".rdata", "raw"):
            continue
        for m in re.finditer(rb"[\x20-\x7e]{6,140}", raw):
            s = m.group(0).decode("ascii", errors="ignore").strip()
            if not s or s in seen_str:
                continue
            if any(noise in s for noise in _NOISE_STRING_SUBSTRS):
                continue
            # Prioritize high-signal strings (flags, prompts, URLs, hex/base64, XOR/crypto hints)
            tag = ""
            if re.search(r"(?:flag|ctf|key|secret|password|passcode|correct|wrong|checksum|decrypt|encrypt|xor|aes|sha256|token|http://|https://)", s, re.IGNORECASE):
                tag = "keyword"
            elif re.fullmatch(r"[0-9a-fA-F]{32,128}", s):
                tag = "hex_constant"
            elif re.fullmatch(r"[A-Za-z0-9+/=_-]{24,120}", s) and any(c.isdigit() for c in s) and any(c.isalpha() for c in s) and (s.endswith("=") or len(s) in (32, 44, 64)):
                tag = "base64_or_token"
            if tag:
                seen_str.add(s)
                interesting_strings.append({
                    "va": hex(base_va + m.start()),
                    "section": sec_name,
                    "kind": tag,
                    "value": s,
                })
                if len(interesting_strings) >= 120:
                    break
        if len(interesting_strings) >= 120:
            break

    return {
        "crypto_constants": crypto_constants,
        "interesting_strings": interesting_strings,
    }


def _prioritize_ghidra_targets(user_fns: list[GoFunctionDetail], limit: int = 25) -> list[GoFunctionDetail]:
    """Rank user functions so main.main and core challenge logic come first."""
    def _rank(fn: GoFunctionDetail) -> tuple[int, int, str]:
        name = fn.name
        if name == "main.main":
            return (0, -fn.size, name)
        if name.startswith("main.") and not name.startswith("main.init"):
            return (1, -fn.size, name)
        if fn.category == "user_main" and not name.endswith(".init"):
            return (2, -fn.size, name)
        if name.startswith("main.init"):
            return (3, -fn.size, name)
        return (4, -fn.size, name)

    ordered = sorted(user_fns, key=_rank)
    return ordered[:limit]


def format_go_summary(report: dict[str, Any]) -> str:
    """Render a crisp Markdown summary for a Go binary."""
    lines: list[str] = ["# Go Binary Analysis Summary", ""]
    lines.append(f"- **Binary**: `{report.get('binary', '')}`")
    if not report.get("is_go_binary"):
        lines.append("- **Status**: Not a Go binary (`.gopclntab` not found)")
        return "\n".join(lines) + "\n"

    lines.append(
        f"- **Go Version**: `{report.get('go_version') or 'unknown'}` "
        f"(pclntab `{report.get('pclntab_version', '')}`, {report.get('ptr_size', 8) * 8}-bit, "
        f"regabi={report.get('uses_regabi', True)})"
    )
    if report.get("main_module"):
        lines.append(f"- **Main Module**: `{report['main_module']}`")
    lines.append(
        f"- **Functions**: {report.get('total_functions', 0)} total | "
        f"**{len(report.get('user_functions', []))} user** | "
        f"{len(report.get('third_party_functions', []))} third-party | "
        f"{report.get('runtime_stdlib_count', 0)} runtime/stdlib filtered"
    )
    crypto_pkgs = report.get("crypto_encoding_packages") or []
    if crypto_pkgs:
        lines.append(f"- **Crypto / Encoding Packages**: {', '.join(f'`{p}`' for p in crypto_pkgs[:20])}")

    targets = report.get("recommended_ghidra_targets") or []
    if targets:
        lines.append("")
        lines.append("## Recommended Selective Ghidra Targets")
        for t in targets[:25]:
            lines.append(f"- `{t['address']}` ({t['size']} B) — `{t['name']}`")

    consts = report.get("crypto_constants") or []
    if consts:
        lines.append("")
        lines.append("## Crypto / Encoding Constants (`.rodata`/`.rdata`)")
        for c in consts[:15]:
            lines.append(f"- `{c['va']}` `{c['kind']}` ({c['section']}): `{c['preview']}`")

    strs = report.get("interesting_strings") or []
    if strs:
        lines.append("")
        lines.append("## High-Signal `.rodata` Strings")
        for s in strs[:20]:
            lines.append(f"- `{s['va']}` [{s['kind']}]: `{s['value'][:100]}`")

    return "\n".join(lines) + "\n"


def summarize_go_binary(
    binary_path: str | Path,
    *,
    max_targets: int = 25,
) -> dict[str, Any]:
    """Analyze a Go binary and return a structured user-package summary + Ghidra target list."""
    bp = Path(binary_path).expanduser().resolve()
    if not bp.is_file():
        return {"binary": str(bp), "is_go_binary": False, "error": f"file not found: {bp}"}

    data = bp.read_bytes()
    found = _find_pclntab_blob(data)
    if found is None:
        return {
            "binary": str(bp),
            "is_go_binary": False,
            "user_functions": [],
            "target_functions": [],
            "recommended_ghidra_targets": [],
            "summary_markdown": format_go_summary({"binary": str(bp), "is_go_binary": False}),
        }

    blob, ver_label, end = found
    ptr_sz = blob[7]
    binfo = _parse_buildinfo(data)
    main_mod = binfo["main_module"]

    # Parse all functions across all Go pclntab versions (1.2 through 1.24)
    all_fns, source_files = _parse_all_pclntab_functions(blob, ver_label, end, main_mod=main_mod)

    # Also consult prod_binary_recovery when our extended parser saw nothing (belt-and-suspenders)
    if not all_fns:
        base_meta = recover_go_metadata(bp)
        for f in base_meta.user_functions:
            all_fns.append(
                GoFunctionDetail(
                    name=f.name,
                    address=f.entry_va,
                    size=0,
                    category="user_main" if f.category == "user_main" else "third_party",
                    package=_extract_package(f.name),
                )
            )
        if not source_files:
            source_files = list(base_meta.source_files)

    user_fns = [f for f in all_fns if f.category == "user_main"]
    third_party_fns = [f for f in all_fns if f.category == "third_party"]
    stdlib_fns = [f for f in all_fns if f.category == "stdlib"]
    runtime_fns = [f for f in all_fns if f.category == "runtime"]

    # Identify linked crypto / encoding / hash / compress packages
    crypto_pkgs = sorted({
        f.package
        for f in all_fns
        if any(f.package.startswith(p) or f.name.startswith(p) for p in _CRYPTO_ENCODING_PREFIXES)
    })

    # User packages summary
    user_packages: dict[str, int] = {}
    for f in user_fns:
        user_packages[f.package] = user_packages.get(f.package, 0) + 1

    # Selective Ghidra target list (prefer user_fns, fall back to third_party if main stripped)
    target_pool = user_fns if user_fns else third_party_fns
    ranked_targets = _prioritize_ghidra_targets(target_pool, limit=max_targets)
    # Ready-to-pass target_functions list (hex VAs for stripped Go binaries, plus names in details)
    target_addresses = [hex(t.address) for t in ranked_targets]
    target_names = [t.name for t in ranked_targets]

    rodata = _mine_rodata_artifacts(data)
    uses_regabi = ver_label in {"go1.18-1.19", "go1.20+"} or (binfo["go_version"] >= "go1.17")

    report: dict[str, Any] = {
        "binary": str(bp),
        "is_go_binary": True,
        "pclntab_version": ver_label,
        "go_version": binfo["go_version"],
        "main_module": main_mod,
        "dependencies": binfo["dependencies"],
        "ptr_size": ptr_sz,
        "uses_regabi": uses_regabi,
        "total_functions": len(all_fns),
        "user_function_count": len(user_fns),
        "third_party_function_count": len(third_party_fns),
        "runtime_stdlib_count": len(stdlib_fns) + len(runtime_fns),
        "user_packages": user_packages,
        "crypto_encoding_packages": crypto_pkgs,
        "user_functions": [f.as_dict() for f in user_fns[:300]],
        "third_party_functions": [f.as_dict() for f in third_party_fns[:100]],
        "source_files": [s for s in source_files if not s.startswith("/usr/local/go/")][:100],
        "recommended_ghidra_targets": [t.as_dict() for t in ranked_targets],
        "target_functions": target_addresses,
        "target_function_names": target_names,
        "crypto_constants": rodata["crypto_constants"],
        "interesting_strings": rodata["interesting_strings"],
    }
    report["summary_markdown"] = format_go_summary(report)
    return report
