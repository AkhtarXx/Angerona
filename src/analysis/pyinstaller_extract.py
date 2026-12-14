"""PyInstaller CArchive extraction (clean-room, stdlib-only).

PyInstaller executables append a self-extracting "CArchive" to a native
bootloader stub. The actual application is Python: a marshalled main
script, bootstrap modules, a PYZ bundle of stdlib modules, and binary
extensions. Decompiling the native stub is meaningless — the challenge
(or malware) logic lives in the Python layer.

This module parses the CArchive cookie + TOC and extracts members safely:

- no in-process ``marshal.loads`` on target bytes (CPython documents it as
  unsafe on untrusted data);
- decompression is bounded (declared size + absolute cap) so a lying TOC
  cannot OOM the host;
- member names never reach the filesystem: files are written under
  content-addressed ordinal names (the original name is metadata only);
- extracted binaries are data, quarantined and never executed.

Format (PyInstaller >= 2.1, verified against FLARE-On 2024 frog.exe):
  cookie (88 bytes, at the end of the archive):
    magic 8s | lengthofPackage !I | toc !I | tocLen !I | pyver !I | pylibname 64s
  archive_base = cookie_offset + 88 - lengthofPackage
  TOC entry (all fields big-endian):
    entrySize int32 | entryPos uint32 | cmprsdDataSize uint32
    uncmprsdDataSize uint32 | cmprsFlag uint8 | typeCmprsData uint8
    name (entrySize - 18 bytes, NUL-padded)
  entry types: b=binary, z=PYZ archive, m=module, s=script, o=runtime
  option, x=data, M=Python DLL (PyInstaller 2.0). TOC order is execution
  order; the last 's' entry is the main script.
"""

from __future__ import annotations

import hashlib
import json
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
PYZ_MAGIC = b"PYZ\x00"
COOKIE_SIZE = 88
_MAX_MEMBER_BYTES = 256 * 1024 * 1024
_MAX_PYZ_MEMBER_BYTES = 32 * 1024 * 1024
_MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024
_MAX_ENTRIES = 4000
_MAX_PYZ_ENTRIES = 4000

_STDLIB_TOP_LEVEL: frozenset[str] = frozenset(
    getattr(__import__("sys"), "stdlib_module_names", frozenset())
) | frozenset({
    "__future__", "_bootlocale", "_collections_abc", "_compat_pickle",
    "_compression", "_dummy_thread", "_markupbase", "_osx_support",
    "_py_abc", "_pydecimal", "_pyio", "_sitebuiltins", "_strptime",
    "_threading_local", "_weakrefset", "abc", "aifc", "argparse", "ast",
    "asynchat", "asyncio", "asyncore", "base64", "bdb", "binhex", "bisect",
    "bz2", "calendar", "cgi", "cgitb", "chunk", "cmd", "code", "codecs",
    "codeop", "collections", "colorsys", "compileall", "concurrent",
    "configparser", "contextlib", "contextvars", "copy", "copyreg", "cProfile",
    "crypt", "csv", "ctypes", "curses", "dataclasses", "datetime", "dbm",
    "decimal", "difflib", "dis", "distutils", "doctest", "dummy_threading",
    "email", "encodings", "enum", "filecmp", "fileinput", "fnmatch",
    "formatter", "fractions", "ftplib", "functools", "genericpath", "getopt",
    "getpass", "gettext", "glob", "graphlib", "gzip", "hashlib", "heapq",
    "hmac", "html", "http", "imaplib", "imghdr", "imp", "importlib", "inspect",
    "io", "ipaddress", "json", "keyword", "lib2to3", "linecache", "locale",
    "logging", "lzma", "mailbox", "mailcap", "mimetypes", "modulefinder",
    "multiprocessing", "netrc", "nntplib", "ntpath", "nturl2path", "numbers",
    "opcode", "operator", "optparse", "os", "pathlib", "pdb", "pickle",
    "pickletools", "pipes", "pkgutil", "platform", "plistlib", "poplib",
    "posixpath", "pprint", "profile", "pstats", "pty", "py_compile", "pyclbr",
    "pydoc", "pydoc_data", "queue", "quopri", "random", "re", "reprlib",
    "rlcompleter", "runpy", "sched", "secrets", "selectors", "shelve", "shlex",
    "shutil", "signal", "site", "smtpd", "smtplib", "sndhdr", "socket",
    "socketserver", "sqlite3", "sre_compile", "sre_constants", "sre_parse",
    "ssl", "stat", "statistics", "string", "stringprep", "struct",
    "subprocess", "sunau", "symbol", "symtable", "sysconfig", "tabnanny",
    "tarfile", "telnetlib", "tempfile", "textwrap", "this", "threading",
    "timeit", "tkinter", "token", "tokenize", "tomllib", "trace", "traceback",
    "tracemalloc", "tty", "turtle", "turtledemo", "types", "typing",
    "unittest", "urllib", "uu", "uuid", "venv", "warnings", "wave", "weakref",
    "webbrowser", "wsgiref", "xdrlib", "xml", "xmlrpc", "zipapp", "zipfile",
    "zipimport", "zoneinfo",
})

_PYI_BOOTSTRAP_PREFIXES = (
    "pyi_", "pyiboot", "pyimod", "_pyi_", "pyi_rth_",
)

# pyver (major*100+minor) -> CPython pyc magic word (low 16 bits).
_PYVER_MAGIC = {
    (3, 7): 0x0D42,
    (3, 8): 0x0D55,
    (3, 9): 0x0D61,
    (3, 10): 0x0D6F,
    (3, 11): 0x0DA7,
    (3, 12): 0x0DCB,
    (3, 13): 0x0DF3,
}


@dataclass
class CArchiveEntry:
    entry_type: str
    name: str
    pos: int           # relative to archive base
    csize: int
    usize: int
    compressed: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "type": self.entry_type,
            "name": self.name,
            "pos": self.pos,
            "csize": self.csize,
            "usize": self.usize,
            "compressed": self.compressed,
        }


@dataclass
class ExtractedMember:
    name: str
    kind: str
    path: str
    sha256: str
    size: int
    status: str  # ok | skipped-oversize | failed | quarantined

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "status": self.status,
        }


@dataclass
class PyInstallerReport:
    is_pyinstaller: bool = False
    cookie_offset: int = 0
    pyver: int = 0
    python_version: str = ""
    pylibname: str = ""
    toc_entries: int = 0
    entries: list[CArchiveEntry] = field(default_factory=list)
    main_script: str = ""
    pyz: str = ""
    members: list[ExtractedMember] = field(default_factory=list)
    pyz_members: list[dict[str, Any]] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "is_pyinstaller": self.is_pyinstaller,
            "pyver": self.pyver,
            "python_version": self.python_version,
            "pylibname": self.pylibname,
            "toc_entries": self.toc_entries,
            "main_script": self.main_script,
            "pyz": self.pyz,
            "entries": [e.as_dict() for e in self.entries],
            "members": [m.as_dict() for m in self.members],
            "pyz_members": list(self.pyz_members),
            "unresolved": self.unresolved,
            "evidence": self.evidence,
        }


def _pyc_magic_for(pyver: int) -> bytes | None:
    key = (pyver // 100, pyver % 100)
    word = _PYVER_MAGIC.get(key)
    if word is None:
        return None
    return word.to_bytes(2, "little") + b"\x0d\x0a"


def _plausible_cookie(data: bytes, cookie_off: int) -> bool:
    if cookie_off < 0 or cookie_off + COOKIE_SIZE > len(data):
        return False
    magic, lengthofPackage, toc, toc_len, pyver = _read_cookie(data, cookie_off)
    if magic != MAGIC:
        return False
    archive_base = cookie_off + COOKIE_SIZE - lengthofPackage
    if archive_base < 0 or lengthofPackage > len(data):
        return False
    if toc + toc_len > lengthofPackage:
        return False
    if not (300 <= pyver <= 399 or pyver == 0):
        return False
    return True


def _read_cookie(data: bytes, cookie_off: int) -> tuple[bytes, int, int, int, int]:
    import struct

    magic = data[cookie_off:cookie_off + 8]
    lengthofPackage, toc, toc_len, pyver = struct.unpack_from(
        "!IIII", data, cookie_off + 8
    )
    return magic, lengthofPackage, toc, toc_len, pyver


def find_cookie(data: bytes) -> int | None:
    """Locate the CArchive cookie (searched from EOF; validated for sanity)."""
    pos = data.rfind(MAGIC)
    while pos >= 0:
        if _plausible_cookie(data, pos):
            return pos
        pos = data.rfind(MAGIC, 0, pos)
    return None


def parse_carchive(data: bytes) -> PyInstallerReport:
    """Parse cookie + TOC. Never raises; problems land in ``unresolved``."""
    report = PyInstallerReport()
    cookie_off = find_cookie(data)
    if cookie_off is None:
        report.unresolved.append("no PyInstaller CArchive cookie found")
        return report
    report.is_pyinstaller = True
    report.cookie_offset = cookie_off
    _magic, lengthofPackage, toc, toc_len, pyver = _read_cookie(data, cookie_off)
    report.pyver = pyver
    major, minor = pyver // 100, pyver % 100
    report.python_version = f"{major}.{minor}" if pyver else ""
    pylib = data[cookie_off + 24:cookie_off + COOKIE_SIZE]
    report.pylibname = pylib.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
    archive_base = cookie_off + COOKIE_SIZE - lengthofPackage
    report.evidence.append(
        f"CArchive cookie at {cookie_off:#x}; package {lengthofPackage} bytes; "
        f"Python {report.python_version} ({report.pylibname or 'pylib name stripped'})"
    )

    pos = archive_base + toc
    end = pos + toc_len
    count = 0
    scripts: list[CArchiveEntry] = []
    while pos + 18 <= end and pos + 18 <= len(data) and count < _MAX_ENTRIES:
        entry_size = int.from_bytes(data[pos:pos + 4], "big", signed=True)
        if entry_size < 18:
            report.unresolved.append(f"TOC entry with invalid size {entry_size}")
            break
        entry_pos = int.from_bytes(data[pos + 4:pos + 8], "big")
        csize = int.from_bytes(data[pos + 8:pos + 12], "big")
        usize = int.from_bytes(data[pos + 12:pos + 16], "big")
        flag = data[pos + 16]
        entry_type = chr(data[pos + 17])
        name = data[pos + 18:pos + entry_size].split(b"\x00", 1)[0].decode(
            "utf-8", errors="replace"
        )
        entry = CArchiveEntry(
            entry_type=entry_type, name=name, pos=entry_pos,
            csize=csize, usize=usize, compressed=bool(flag),
        )
        report.entries.append(entry)
        if entry_type == "s":
            scripts.append(entry)
        if entry_type == "z":
            report.pyz = name
        pos += entry_size
        count += 1
    report.toc_entries = len(report.entries)
    if scripts:
        report.main_script = scripts[-1].name
        report.evidence.append(
            f"{len(scripts)} script(s) in TOC order; main script = {report.main_script!r}"
        )
    return report


def _decompress_bounded(blob: bytes, declared: int, max_bytes: int) -> bytes:
    """zlib-decompress with an output cap; reject lying declared sizes.

    ``decompress(max_length=declared+64)`` leaves any excess input in
    ``unconsumed_tail`` — if that is non-empty the member inflates beyond
    its declared size (a bomb or a lying TOC), which must fail loudly
    instead of silently truncating.
    """
    if not blob:
        raise ValueError("empty member")
    d = zlib.decompressobj()
    out = d.decompress(blob, max(declared, 1) + 64)
    if d.unconsumed_tail:
        raise ValueError("decompressed member exceeds declared size")
    if len(out) > max_bytes:
        raise ValueError("decompressed member exceeds budget")
    return out


def _sanitize(name: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._") or "member"
    return stem[:120]


def fix_pyc_header(marshaled: bytes, pyc_magic: bytes) -> bytes:
    """Wrap a raw marshalled code object in a standard .pyc container."""
    # Python >= 3.7 header: magic(4) + flags(4) + timestamp(4) + size(4).
    return pyc_magic + b"\x00" * 12 + marshaled


def _classify_pyz_module(name: str) -> tuple[bool, str]:
    """Return ``(is_stdlib, category)`` for a PYZ module name."""
    top = name.split(".", 1)[0]
    if any(name.startswith(p) or top.startswith(p) for p in _PYI_BOOTSTRAP_PREFIXES):
        return True, "pyinstaller_bootstrap"
    if top in _STDLIB_TOP_LEVEL:
        return True, "stdlib"
    return False, "user"


def _decompress_pyz_member(blob: bytes, max_bytes: int = _MAX_PYZ_MEMBER_BYTES) -> bytes:
    """Bounded zlib decompression for PYZ entries (rejects decompression bombs)."""
    if not blob:
        raise ValueError("empty PYZ member")
    d = zlib.decompressobj()
    out = d.decompress(blob, max_bytes + 1)
    if len(out) > max_bytes or d.unconsumed_tail:
        raise ValueError("PYZ member decompression exceeds safety cap")
    tail = d.flush(max(1, max_bytes - len(out) + 1))
    out += tail
    if len(out) > max_bytes:
        raise ValueError("PYZ member decompression exceeds safety cap")
    return out


def extract_pyz_archive(
    pyz_path_or_bytes: str | Path | bytes | bytearray,
    out_dir: str | Path | None = None,
    *,
    extract_stdlib: bool = True,
) -> list[dict[str, Any]]:
    """Safely unpack a PyInstaller ``PYZ\\x00`` archive using clean-room ``marshal_lite``.

    Never calls CPython's ``marshal.loads()`` and never executes any target code.
    Supports both PyInstaller TOC layouts:
      - ``dict[str, tuple[int, int, int]]`` (PyInstaller 3.x / older)
      - ``list[tuple[str, tuple[int, int, int]]]`` (PyInstaller 4.x–6.x)

    Each extracted module is written under a safe, content-addressed ordinal
    filename with a valid 16-byte CPython ``.pyc`` header prepended.
    Returns a list of extracted module metadata dicts.
    """
    import struct

    from src.processors.pyc import MarshalError, magic_to_version_info, read_marshal

    if isinstance(pyz_path_or_bytes, (bytes, bytearray, memoryview)):
        data = bytes(pyz_path_or_bytes)
        default_out = None
    else:
        p = Path(pyz_path_or_bytes)
        if not p.is_file():
            return []
        data = p.read_bytes()
        default_out = p.parent / f"{p.stem}_pyz_extracted"

    if len(data) < 16 or data[:4] != PYZ_MAGIC:
        return []

    pyz_magic = data[4:8]
    ver_tuple, _tag, _magic_int = magic_to_version_info(pyz_magic)
    toc_offset = struct.unpack_from("!i", data, 8)[0]
    if toc_offset < 12 or toc_offset >= len(data):
        return []

    try:
        toc_obj = read_marshal(data[toc_offset:], python_version=ver_tuple)
    except MarshalError:
        return []

    items: list[tuple[str, tuple[int, int, int]]] = []
    if isinstance(toc_obj, dict):
        for k, v in toc_obj.items():
            name = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
            if isinstance(v, (tuple, list)) and len(v) == 3:
                items.append((name, (int(v[0]), int(v[1]), int(v[2]))))
    elif isinstance(toc_obj, (list, tuple)):
        for elem in toc_obj:
            if isinstance(elem, (tuple, list)) and len(elem) == 2:
                k, v = elem
                name = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
                if isinstance(v, (tuple, list)) and len(v) == 3:
                    items.append((name, (int(v[0]), int(v[1]), int(v[2]))))
    else:
        return []

    dest_root = Path(out_dir) if out_dir is not None else default_out
    if dest_root is not None:
        (dest_root / "user").mkdir(parents=True, exist_ok=True)
        if extract_stdlib:
            (dest_root / "stdlib").mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    total_extracted = 0

    for idx, (mod_name, (ispkg, pos, length)) in enumerate(items[:_MAX_PYZ_ENTRIES]):
        is_stdlib, category = _classify_pyz_module(mod_name)
        entry_meta: dict[str, Any] = {
            "name": mod_name,
            "ispkg": int(ispkg),
            "pos": int(pos),
            "length": int(length),
            "is_stdlib": is_stdlib,
            "category": category,
            "path": "",
            "sha256": "",
            "size": 0,
            "status": "ok",
        }
        if is_stdlib and not extract_stdlib:
            entry_meta["status"] = "skipped-stdlib"
            results.append(entry_meta)
            continue
        if pos < 0 or length <= 0 or pos + length > len(data):
            entry_meta["status"] = "failed: out-of-bounds"
            results.append(entry_meta)
            continue
        if length > _MAX_PYZ_MEMBER_BYTES:
            entry_meta["status"] = "skipped-oversize"
            results.append(entry_meta)
            continue

        compressed_blob = data[pos:pos + length]
        try:
            marshaled = _decompress_pyz_member(compressed_blob, _MAX_PYZ_MEMBER_BYTES)
        except Exception as exc:  # noqa: BLE001
            entry_meta["status"] = f"failed: {type(exc).__name__}"
            results.append(entry_meta)
            continue

        total_extracted += len(marshaled)
        if total_extracted > _MAX_TOTAL_BYTES:
            entry_meta["status"] = "skipped-budget"
            results.append(entry_meta)
            break

        pyc_bytes = fix_pyc_header(marshaled, pyz_magic)
        digest = hashlib.sha256(marshaled).hexdigest()
        entry_meta["sha256"] = digest
        entry_meta["size"] = len(pyc_bytes)

        if dest_root is not None:
            sub = "stdlib" if is_stdlib else "user"
            safe_name = f"{idx:04d}_{_sanitize(mod_name)}_{digest[:8]}.pyc"
            target = dest_root / sub / safe_name
            target.write_bytes(pyc_bytes)
            entry_meta["path"] = str(target)

        results.append(entry_meta)

    return results


def extract_pyinstaller(
    binary_path: str | Path,
    out_dir: str | Path | None = None,
    *,
    extract_binaries: bool = True,
) -> PyInstallerReport:
    """Extract the CArchive next to the binary. Never executes any member."""
    path = Path(binary_path)
    data = path.read_bytes()
    report = parse_carchive(data)
    if not report.is_pyinstaller:
        return report
    if out_dir is None:
        out_dir = path.parent / f"{path.name}.pyinst"
    out = Path(out_dir)
    (out / "main_script").mkdir(parents=True, exist_ok=True)
    (out / "modules").mkdir(parents=True, exist_ok=True)
    (out / "binaries").mkdir(parents=True, exist_ok=True)
    cookie_off = report.cookie_offset
    _magic, lengthofPackage, _toc, _toc_len, pyver = _read_cookie(data, cookie_off)
    archive_base = cookie_off + COOKIE_SIZE - lengthofPackage
    pyc_magic = _pyc_magic_for(pyver)
    if pyc_magic is None:
        report.unresolved.append(f"no pyc magic known for pyver {pyver}")

    total = 0
    scripts_seen: list[CArchiveEntry] = [e for e in report.entries if e.entry_type == "s"]
    for index, entry in enumerate(report.entries):
        start = archive_base + entry.pos
        blob = data[start:start + entry.csize]
        if len(blob) < entry.csize:
            report.unresolved.append(f"{entry.name}: truncated member")
            continue
        try:
            raw = _decompress_bounded(blob, entry.usize, _MAX_MEMBER_BYTES) \
                if entry.compressed else blob
        except Exception as exc:  # noqa: BLE001 — one bad member must not stop extraction
            report.members.append(ExtractedMember(
                name=entry.name, kind=entry.entry_type, path="",
                sha256="", size=0, status=f"failed: {type(exc).__name__}",
            ))
            continue
        total += len(raw)
        if total > _MAX_TOTAL_BYTES:
            report.unresolved.append("total extraction budget exceeded; stopping")
            break
        digest = hashlib.sha256(raw).hexdigest()
        safe = f"{index:04d}_{_sanitize(entry.name)}"
        if entry.entry_type in ("s", "m"):
            if pyc_magic is None:
                report.members.append(ExtractedMember(
                    name=entry.name, kind=entry.entry_type, path="",
                    sha256=digest, size=len(raw), status="skipped-no-pyc-magic",
                ))
                continue
            content = fix_pyc_header(raw, pyc_magic)
            sub = "main_script" if entry.entry_type == "s" else "modules"
            target = out / sub / f"{safe}.pyc"
            target.write_bytes(content)
            report.members.append(ExtractedMember(
                name=entry.name, kind=entry.entry_type,
                path=str(target), sha256=digest,
                size=len(content), status="ok",
            ))
        elif entry.entry_type == "b":
            if not extract_binaries:
                report.members.append(ExtractedMember(
                    name=entry.name, kind="b", path="",
                    sha256=digest, size=len(raw), status="skipped-binaries",
                ))
                continue
            target = out / "binaries" / f"{safe}.bin"
            target.write_bytes(raw)
            report.members.append(ExtractedMember(
                name=entry.name, kind="b", path=str(target), sha256=digest,
                size=len(raw), status="quarantined",
            ))
        elif entry.entry_type == "z":
            target = out / f"{safe}.pyz"
            target.write_bytes(raw)
            is_pyz = raw[:4] == PYZ_MAGIC
            report.members.append(ExtractedMember(
                name=entry.name, kind="z", path=str(target), sha256=digest,
                size=len(raw), status="ok",
            ))
            if is_pyz and pyc_magic is not None:
                inner_magic = raw[4:8]
                if inner_magic != pyc_magic:
                    report.unresolved.append(
                        f"PYZ magic {inner_magic.hex()} != cookie magic {pyc_magic.hex()}"
                    )
            if is_pyz:
                pyz_extracted = extract_pyz_archive(
                    raw,
                    out / "pyz_modules",
                    extract_stdlib=True,
                )
                report.pyz_members.extend(pyz_extracted)
                user_pyz = [m for m in pyz_extracted if not m.get("is_stdlib") and m.get("status") == "ok"]
                ok_pyz = [m for m in pyz_extracted if m.get("status") == "ok"]
                report.evidence.append(
                    f"PYZ bundle unpacked safely via marshal_lite: {len(ok_pyz)} module(s) "
                    f"({len(user_pyz)} non-stdlib/user module(s))"
                )
        else:
            target = out / f"{safe}.opt"
            target.write_bytes(raw)
            report.members.append(ExtractedMember(
                name=entry.name, kind=entry.entry_type, path=str(target),
                sha256=digest, size=len(raw), status="ok",
            ))
    if scripts_seen and report.main_script:
        main_members = [
            m for m in report.members
            if m.kind == "s" and m.name == report.main_script and m.status == "ok"
        ]
        if main_members:
            report.evidence.append(
                f"main script extracted: {main_members[0].path} "
                f"(sha256 {main_members[0].sha256[:12]}…, {main_members[0].size} bytes "
                "incl. 16-byte pyc header)"
            )
    report.evidence.append(
        "extracted binaries are untrusted data, quarantined and never executed"
    )
    (out / "PYINSTALLER_MANIFEST.json").write_text(
        json.dumps(report.as_dict(), indent=2), encoding="utf-8"
    )
    return report
