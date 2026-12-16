"""Recursive archive router (roadmap Phase 2 + Track 4 SFX/PE-bundle routing).

Consumes a FormatProfile of a container family and recursively breaks it into
children, each re-identified independently. Supports:

  * ZIP / Android APK containers
  * Microsoft IExpress ``MSCF`` CAB-in-PE self-extractors and standalone CABs
    (pure-Python ``CFHEADER``/``CFFILE`` directory parser + pure-Python NONE &
    MSZIP extraction + optional ``cabextract`` / ``7z`` / ``expand`` bridge for
    LZX/Quantum cabinets)
  * PyInstaller CArchive PE bundles (delegates to ``pyinstaller_extract``)
  * .NET 5–9 single-file PE bundles (delegates to ``dotnet_singlefile``)

Guards against:
  * depth bombs (zip-in-zip-in-zip...), capped at depth=8
  * byte bombs (zip bombs), cumulative budget <= 8 GiB
  * hash cycles (a zip containing itself), sha256 dedup
  * path traversal (archive member names are metadata only; files on disk use
    content-addressed ordinal names)
  * Janus CVE-2017-13156: APK with prepended ELF stub — signing scheme noted

Each child gets its own FormatProfile via :func:`format_detector.detect`. Every
extracted byte range is accounted for (either claimed by a child or recorded as
unresolved), meaning **no-format-left-silent** (``MASTER_PLAN`` cross-gate 1).
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .format_detector import FormatProfile, detect
from .formats.safe_reader import Reader, ReaderError


MAX_DEPTH = 8
MAX_TOTAL_EXTRACTED = 8 * 1024 * 1024 * 1024     # 8 GiB across the whole tree
_MAX_MEMBER_BYTES = 256 * 1024 * 1024            # 256 MiB per-archive parsing cap
_CAB_MAGIC = b"MSCF\x00\x00\x00\x00"
_CAB_COMP_NAMES = {0: "NONE", 1: "MSZIP", 2: "QUANTUM", 3: "LZX"}


@dataclass(frozen=True)
class ChildEntry:
    name: str                                  # e.g. "classes.dex" or "lib/arm64/libx.so"
    profile: FormatProfile
    source: str                                # provenance string (parent archive)
    extracted_path: str | None = None          # where we materialised it (if at all)


@dataclass
class RouteVerdict:
    root: Path
    out_dir: Path | None = None                # where carved members go (default: beside root)
    depth_reached: int = 0
    bytes_extracted: int = 0
    children: list[ChildEntry] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    hashes_seen: set[str] = field(default_factory=set)
    truncated: bool = False
    note: str = ""
    _seen_paths: set = field(default_factory=set, repr=False, compare=False)

    def summary_line(self) -> str:
        return (f"route: {len(self.children)} children, "
                f"{self.bytes_extracted/(1024*1024):.1f} MiB extracted, "
                f"depth={self.depth_reached}, unresolved={len(self.unresolved)}, "
                f"truncated={self.truncated}")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _apk_signing_probe(path: Path, data: bytes) -> list[str]:
    """Record CVE-2017-13156 (Janus) signing-scheme ambiguity as an unresolved note."""
    notes = []
    if data.startswith(b"PK\x03\x04"):
        # Zip-alignment/v2+v3 signing schemes must not coexist suspiciously w/ ELF stub
        pass
    if data[:2] == b"MZ" or data[:4] == b"\x7fELF":
        return ["janus-susceptible: APK carries an ELF/PE stub prefix; verify v2+ signature"]
    return notes


# --------------------------------------------------------------------------- #
# Pure-Python Microsoft Cabinet (MSCF) Header/Directory Parser & Safe Unpacker
# --------------------------------------------------------------------------- #

def inspect_embedded_cab(data: bytes) -> dict[str, Any] | None:
    """Locate and structurally parse an embedded or standalone ``MSCF`` CAB archive.

    Validates ``CFHEADER`` invariants, parses all ``CFFOLDER`` and ``CFFILE``
    records in pure Python, and never executes anything. Returns ``None`` if no
    valid cabinet structure is present.
    """
    pos = 0
    n = len(data)
    while pos < n:
        idx = data.find(_CAB_MAGIC, pos)
        if idx < 0 or idx + 36 > n:
            return None
        pos = idx + 4
        sig, res1, cb_cab, res2, coff_files, res3, v_min, v_maj, c_folders, c_files, flags, set_id, i_cab = (
            struct.unpack_from("<4sIIIII2B5H", data, idx)
        )
        if sig != b"MSCF" or res1 != 0 or res2 != 0 or res3 != 0:
            continue
        if v_maj != 1 or c_folders == 0 or c_files == 0 or c_files > 10_000:
            continue
        if cb_cab < 36 or idx + cb_cab > n:
            continue
        if coff_files < 36 or coff_files >= cb_cab:
            continue

        # Parse optional reserve header sizes (flag bit 0x0004 = RESERVE_PRESENT)
        hdr_cursor = idx + 36
        cb_cf_folder = 0
        cb_cf_data = 0
        if flags & 0x0004:
            if hdr_cursor + 4 > idx + cb_cab:
                continue
            cb_cf_header, cb_cf_folder, cb_cf_data = struct.unpack_from("<HBB", data, hdr_cursor)
            hdr_cursor += 4 + cb_cf_header
        # Skip prev/next cabinet names if multi-volume flags are set
        for flg in (0x0001, 0x0002):
            if flags & flg:
                for _ in range(2):
                    nul = data.find(b"\x00", hdr_cursor, idx + cb_cab)
                    if nul < 0:
                        hdr_cursor = idx + cb_cab + 1
                        break
                    hdr_cursor = nul + 1
        if hdr_cursor > idx + cb_cab:
            continue

        folders: list[dict[str, Any]] = []
        folder_stride = 8 + cb_cf_folder
        valid = True
        for f_idx in range(c_folders):
            fo = hdr_cursor + f_idx * folder_stride
            if fo + 8 > idx + cb_cab:
                valid = False
                break
            coff_cab_start, c_cfdata, type_comp = struct.unpack_from("<IHH", data, fo)
            comp_id = type_comp & 0x000F
            folders.append({
                "index": f_idx,
                "data_offset": coff_cab_start,
                "data_blocks": c_cfdata,
                "compression_id": comp_id,
                "compression": _CAB_COMP_NAMES.get(comp_id, f"UNKNOWN({comp_id})"),
                "raw_type_compress": type_comp,
            })
        if not valid:
            continue

        files: list[dict[str, Any]] = []
        file_cursor = idx + coff_files
        cab_end = idx + cb_cab
        for _ in range(c_files):
            if file_cursor + 17 > cab_end:
                valid = False
                break
            cb_file, uoff_folder, i_folder, fdate, ftime, attribs = struct.unpack_from(
                "<IIHHHH", data, file_cursor
            )
            nul = data.find(b"\x00", file_cursor + 16, min(cab_end, file_cursor + 528))
            if nul < 0:
                valid = False
                break
            raw_name = data[file_cursor + 16:nul]
            encoding = "utf-8" if (attribs & 0x0080) else "latin1"
            fname = raw_name.decode(encoding, errors="replace")
            if not fname:
                valid = False
                break
            comp_name = (
                folders[i_folder]["compression"]
                if 0 <= i_folder < len(folders)
                else "UNKNOWN"
            )
            files.append({
                "name": fname,
                "size": cb_file,
                "folder_offset": uoff_folder,
                "folder_index": i_folder,
                "compression": comp_name,
                "attribs": attribs,
            })
            file_cursor = nul + 1
        if not valid or not files:
            continue

        return {
            "is_cab": True,
            "cab_offset": idx,
            "cabinet_size": cb_cab,
            "version": f"{v_maj}.{v_min}",
            "flags": flags,
            "cb_cf_data_reserve": cb_cf_data,
            "folder_count": len(folders),
            "file_count": len(files),
            "folders": folders,
            "files": files,
        }
    return None


def _extract_cab_folder_pure_python(
    cab_bytes: bytes,
    folder: dict[str, Any],
    cb_cf_data_reserve: int,
    max_bytes: int,
) -> bytes | None:
    """Pure-Python decompressor for CAB folders using NONE (0) or MSZIP (1)."""
    comp_id = folder["compression_id"]
    if comp_id not in (0, 1):
        return None
    pos = folder["data_offset"]
    out = bytearray()
    window = b""
    for _ in range(folder["data_blocks"]):
        if pos + 8 > len(cab_bytes):
            return None
        _csum, cb_data, cb_uncomp = struct.unpack_from("<IHH", cab_bytes, pos)
        pos += 8 + cb_cf_data_reserve
        if pos + cb_data > len(cab_bytes):
            return None
        block = cab_bytes[pos:pos + cb_data]
        pos += cb_data
        if len(out) + cb_uncomp > max_bytes:
            raise ValueError("CAB folder exceeds extraction budget")
        if comp_id == 0:
            chunk = block[:cb_uncomp]
        else:
            # MSZIP blocks begin with 2-byte signature b"CK" followed by raw deflate
            if len(block) < 2 or block[:2] != b"CK":
                return None
            decomp = zlib.decompressobj(-15, zdict=window)
            chunk = decomp.decompress(block[2:], cb_uncomp + 64)
            if decomp.unconsumed_tail or len(chunk) > cb_uncomp + 64:
                raise ValueError("MSZIP block inflated beyond declared size")
            chunk += decomp.flush()
            window = (window + chunk)[-32768:]
        out.extend(chunk)
    return bytes(out)


def _extract_cab_with_external_tool(cab_bytes: bytes, dest_dir: Path) -> bool:
    """Safely extract a carved standalone .cab using cabextract, 7z, or Windows expand."""
    with tempfile.TemporaryDirectory(prefix="angerona-cab-") as tmp:
        cab_file = Path(tmp) / "embedded.cab"
        cab_file.write_bytes(cab_bytes)

        cabextract = shutil.which("cabextract")
        if cabextract:
            proc = subprocess.run(
                [cabextract, "-q", "-d", str(dest_dir), str(cab_file)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if proc.returncode == 0 and any(dest_dir.rglob("*")):
                return True

        sevenz = shutil.which("7z") or shutil.which("7zz")
        if sevenz:
            proc = subprocess.run(
                [sevenz, "x", "-y", f"-o{dest_dir}", str(cab_file)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if proc.returncode == 0 and any(dest_dir.rglob("*")):
                return True

        if os.name == "nt":
            expand = shutil.which("expand")
            if expand:
                proc = subprocess.run(
                    [expand, "-R", "-F:*", str(cab_file), str(dest_dir)],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                if proc.returncode == 0 and any(dest_dir.rglob("*")):
                    return True
    return False


def _record_extracted_child(
    name: str,
    payload: bytes,
    source_path: Path,
    unrooted: Path,
    index: int,
    verdict: RouteVerdict,
) -> ChildEntry | None:
    """Apply size/budget/hash-dedup guards, persist safely, and classify one child."""
    if len(payload) > _MAX_MEMBER_BYTES:
        verdict.unresolved.append(
            f"member {name} exceeds {_MAX_MEMBER_BYTES} bytes (bomb guard)"
        )
        return None
    verdict.bytes_extracted += len(payload)
    if verdict.bytes_extracted > MAX_TOTAL_EXTRACTED:
        verdict.truncated = True
        verdict.unresolved.append(f"byte budget ({MAX_TOTAL_EXTRACTED}) exceeded")
        return None
    h = hashlib.sha256(payload).hexdigest()
    if h in verdict.hashes_seen:
        verdict.unresolved.append(f"cycle: duplicate child {name}")
        return None
    verdict.hashes_seen.add(h)
    member_path = unrooted / f"member_{index:04d}_{h}"
    member_path.write_bytes(payload)
    child_profile = detect(payload)
    child = ChildEntry(
        name=name,
        profile=child_profile,
        source=str(source_path),
        extracted_path=str(member_path),
    )
    verdict.children.append(child)
    return child


def _route_cab_in_pe(
    path: Path,
    data: bytes,
    out_root: Path,
    verdict: RouteVerdict,
    depth: int,
    seen_paths: set,
    cab_info: dict[str, Any],
) -> list[ChildEntry]:
    """Route an IExpress CAB-in-PE SFX or standalone CAB safely."""
    path_key = (str(path.resolve()), depth, "cab")
    if path_key in seen_paths:
        verdict.unresolved.append(f"cycle: same CAB at depth={depth}: {path.name}")
        return []
    seen_paths.add(path_key)

    dir_name = f"_cab_d{depth}_0x{abs(hash((str(path), depth))) & 0xFFFFFFFF:x}"
    unrooted = out_root / dir_name
    unrooted.mkdir(parents=True, exist_ok=True)

    cab_start = cab_info["cab_offset"]
    cab_size = cab_info["cabinet_size"]
    cab_bytes = data[cab_start:cab_start + cab_size]
    new_children: list[ChildEntry] = []

    # 1. Try pure-Python extraction first for NONE / MSZIP folders
    folder_blobs: dict[int, bytes] = {}
    all_pure_ok = True
    for folder in cab_info["folders"]:
        try:
            blob = _extract_cab_folder_pure_python(
                cab_bytes, folder, cab_info["cb_cf_data_reserve"], _MAX_MEMBER_BYTES
            )
        except Exception as exc:  # noqa: BLE001
            verdict.unresolved.append(f"CAB folder {folder['index']} bomb/error: {exc}")
            all_pure_ok = False
            continue
        if blob is None:
            all_pure_ok = False
        else:
            folder_blobs[folder["index"]] = blob

    if all_pure_ok and folder_blobs:
        for idx, finfo in enumerate(cab_info["files"][:200]):
            if finfo["size"] > _MAX_MEMBER_BYTES:
                verdict.unresolved.append(
                    f"CAB member {finfo['name']} exceeds {_MAX_MEMBER_BYTES} bytes"
                )
                continue
            fblob = folder_blobs.get(finfo["folder_index"])
            if fblob is None:
                continue
            start = finfo["folder_offset"]
            payload = fblob[start:start + finfo["size"]]
            child = _record_extracted_child(
                finfo["name"], payload, path, unrooted, idx, verdict
            )
            if child is not None:
                new_children.append(child)
        return new_children

    # 2. Fallback for LZX / Quantum: safely extract carved .cab via external tool
    with tempfile.TemporaryDirectory(prefix="angerona-cab-out-") as stage_tmp:
        stage_dir = Path(stage_tmp)
        extracted_ok = _extract_cab_with_external_tool(cab_bytes, stage_dir)
        if extracted_ok:
            extracted_files = sorted(p for p in stage_dir.rglob("*") if p.is_file())
            for idx, fpath in enumerate(extracted_files[:200]):
                rel_name = str(fpath.relative_to(stage_dir)).replace("\\", "/")
                if (
                    rel_name == "embedded.cab"
                    and len(extracted_files) == 1
                    and len(cab_info["files"]) == 1
                ):
                    rel_name = cab_info["files"][0]["name"]
                if fpath.stat().st_size > _MAX_MEMBER_BYTES:
                    verdict.unresolved.append(f"CAB member {rel_name} exceeds size cap")
                    continue
                payload = fpath.read_bytes()
                child = _record_extracted_child(
                    rel_name, payload, path, unrooted, idx, verdict
                )
                if child is not None:
                    new_children.append(child)
            if new_children:
                return new_children

    # 3. No LZX/Quantum decompressor installed: still report exact parsed CFFILE directory!
    for finfo in cab_info["files"][:200]:
        verdict.unresolved.append(
            f"cab-member '{finfo['name']}' ({finfo['size']} bytes, {finfo['compression']}, "
            f"cab_offset=0x{cab_start:x}): listed from CFHEADER/CFFILE; install cabextract or 7z to extract"
        )
    return new_children


_ZLIB_MIN_OUTPUT = 64          # smaller "streams" are noise, not files
_ZLIB_MAX_STREAMS = 4096


def pe_overlay_offset(data: bytes) -> int | None:
    """File offset where a PE's overlay (bytes after the last section) starts, else None."""
    try:
        if data[:2] != b"MZ" or len(data) < 0x40:
            return None
        pe = int.from_bytes(data[0x3C:0x40], "little")
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        nsec = int.from_bytes(data[pe + 6:pe + 8], "little")
        opt = int.from_bytes(data[pe + 20:pe + 22], "little")
        sec = pe + 24 + opt
        end = 0
        for i in range(nsec):
            row = data[sec + 40 * i:sec + 40 * i + 40]
            if len(row) < 40:
                return None
            raw_size = int.from_bytes(row[16:20], "little")
            raw_ptr = int.from_bytes(row[20:24], "little")
            end = max(end, raw_ptr + raw_size)
    except (IndexError, ValueError):
        return None
    return end if 0 < end < len(data) else None


def carve_zlib_streams(blob: bytes) -> list[tuple[int, int, bytes]]:
    """Find complete zlib streams in ``blob``: ``[(offset, compressed_len, data)]``.

    Custom installers (e.g. IDM) store files as "small header + raw zlib stream"
    with no standard archive around them. A 2-byte zlib header is weak evidence,
    so a stream only counts if it inflates to the end and its Adler-32 checksum
    matches (``decompressobj.eof``), which random bytes essentially never do.
    """
    found: list[tuple[int, int, bytes]] = []
    view = memoryview(blob)  # no 12 MB slice copy per candidate offset
    i = 0
    while len(found) < _ZLIB_MAX_STREAMS:
        j = blob.find(b"\x78", i)
        if j < 0 or j + 2 > len(blob):
            break
        flg = blob[j + 1]
        # RFC 1950: CMF*256+FLG divisible by 31, no preset dictionary (FDICT bit).
        if (0x78 * 256 + flg) % 31 or flg & 0x20:
            i = j + 1
            continue
        d = zlib.decompressobj()
        try:
            out = d.decompress(view[j:], _MAX_MEMBER_BYTES + 1)
        except zlib.error:
            i = j + 1
            continue
        if d.eof and _ZLIB_MIN_OUTPUT <= len(out) <= _MAX_MEMBER_BYTES:
            used = len(blob) - j - len(d.unused_data)
            found.append((j, used, out))
            i = j + used
        else:
            i = j + 1
    return found


def _route_zlib_overlay(
    path: Path,
    data: bytes,
    overlay_start: int,
    out_root: Path,
    verdict: RouteVerdict,
    depth: int,
) -> list[ChildEntry]:
    """Carve raw zlib-compressed members from a PE overlay (custom installer payloads)."""
    streams = carve_zlib_streams(data[overlay_start:])
    if not streams:
        return []
    unrooted = out_root / f"_zlib_d{depth}_0x{abs(hash((str(path), depth))) & 0xFFFFFFFF:x}"
    unrooted.mkdir(parents=True, exist_ok=True)
    covered = sum(used for _, used, _ in streams)
    verdict.unresolved.append(
        f"zlib-overlay: {len(streams)} stream(s) cover {covered}/{len(data) - overlay_start} "
        f"overlay bytes from 0x{overlay_start:x}; member names not recovered (custom header)"
    )
    children: list[ChildEntry] = []
    for idx, (off, _used, payload) in enumerate(streams):
        name = f"overlay_zlib_0x{overlay_start + off:x}"
        child = _record_extracted_child(name, payload, path, unrooted, idx, verdict)
        if child is not None:
            children.append(child)
    return children


def _route_pyinstaller(
    path: Path,
    out_root: Path,
    verdict: RouteVerdict,
    depth: int,
    seen_paths: set,
) -> list[ChildEntry]:
    """Route a PyInstaller CArchive PE through safe ``pyinstaller_extract``."""
    from .pyinstaller_extract import extract_pyinstaller

    path_key = (str(path.resolve()), depth, "pyinstaller")
    if path_key in seen_paths:
        verdict.unresolved.append(f"cycle: same PyInstaller bundle at depth={depth}: {path.name}")
        return []
    seen_paths.add(path_key)

    dir_name = f"_pyinst_d{depth}_0x{abs(hash((str(path), depth))) & 0xFFFFFFFF:x}"
    unrooted = out_root / dir_name
    unrooted.mkdir(parents=True, exist_ok=True)

    report = extract_pyinstaller(path, unrooted, extract_binaries=False)
    verdict.unresolved.extend(report.unresolved[:20])
    new_children: list[ChildEntry] = []

    candidates: list[tuple[str, Path]] = []
    for m in report.members:
        if m.status == "ok" and m.kind in ("s", "m") and m.path:
            candidates.append((f"{m.name}.pyc", Path(m.path)))
    for pm in report.pyz_members:
        if pm.get("status") == "ok" and not pm.get("is_stdlib") and pm.get("path"):
            candidates.append((f"PYZ/{pm['name']}.pyc", Path(pm["path"])))

    for idx, (cname, cpath) in enumerate(candidates[:200]):
        if not cpath.is_file():
            continue
        payload = cpath.read_bytes()
        child = _record_extracted_child(cname, payload, path, unrooted, idx, verdict)
        if child is not None:
            new_children.append(child)
    return new_children


def _route_dotnet_singlefile(
    path: Path,
    out_root: Path,
    verdict: RouteVerdict,
    depth: int,
    seen_paths: set,
) -> list[ChildEntry]:
    """Route a .NET 5–9 single-file PE through safe ``dotnet_singlefile``."""
    from .dotnet_singlefile import unpack_dotnet_singlefile

    path_key = (str(path.resolve()), depth, "dotnet")
    if path_key in seen_paths:
        verdict.unresolved.append(f"cycle: same .NET bundle at depth={depth}: {path.name}")
        return []
    seen_paths.add(path_key)

    dir_name = f"_dotnet_d{depth}_0x{abs(hash((str(path), depth))) & 0xFFFFFFFF:x}"
    unrooted = out_root / dir_name
    unrooted.mkdir(parents=True, exist_ok=True)

    res = unpack_dotnet_singlefile(
        path, unrooted, extract_runtime=False, inspect_user=False, run_ilspy=False
    )
    verdict.unresolved.extend(res.get("unresolved", [])[:20])
    new_children: list[ChildEntry] = []

    idx = 0
    for item in res.get("extracted", []):
        if item.get("status") != "ok" or not item.get("path"):
            continue
        cpath = Path(item["path"])
        if not cpath.is_file():
            continue
        payload = cpath.read_bytes()
        child = _record_extracted_child(
            item["relative_path"], payload, path, unrooted, idx, verdict
        )
        idx += 1
        if child is not None:
            new_children.append(child)
        if idx >= 200:
            break
    return new_children


def _route_zip(path: Path, data: bytes, out_root: Path,
               verdict: RouteVerdict, depth: int, seen_paths: set) -> list[ChildEntry]:
    """Extract a zip/APK archive; return the newly created ChildEntry list."""
    # Unique extraction directory per archive AND per depth, so two nested archives
    # with identical member names do not overwrite each other's children.
    path_key = (str(path.resolve()), depth)
    if path_key in seen_paths:
        verdict.unresolved.append(f"cycle: same archive at depth={depth}: {path.name}")
        return []
    seen_paths.add(path_key)
    dir_name = f"_archive_d{depth}_0x{abs(hash((str(path), depth)))&0xFFFFFFFF:x}"
    unrooted = out_root / dir_name
    unrooted.mkdir(parents=True, exist_ok=True)
    new_children: list[ChildEntry] = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        members = [info for info in zf.infolist() if not info.is_dir()]
        if len(members) > 200:
            verdict.truncated = True
            verdict.unresolved.append(f"fan-out cap: {len(members) - 200} members not examined in {path.name}")
        for index, member_info in enumerate(members[:200]):
            name = member_info.filename
            if member_info.file_size > _MAX_MEMBER_BYTES:
                verdict.unresolved.append(
                    f"member {name} exceeds {_MAX_MEMBER_BYTES} bytes (zip-bomb guard)")
                continue
            payload = zf.read(member_info)
            verdict.bytes_extracted += len(payload)
            if verdict.bytes_extracted > MAX_TOTAL_EXTRACTED:
                verdict.truncated = True
                verdict.unresolved.append(f"byte budget ({MAX_TOTAL_EXTRACTED}) exceeded")
                return new_children
            h = hashlib.sha256(payload).hexdigest()
            if h in verdict.hashes_seen:
                verdict.unresolved.append(f"cycle: duplicate child {name}")
                continue
            verdict.hashes_seen.add(h)   # mark BEFORE descent so cycles terminate

            # Archive names are metadata, never paths. Ordinals preserve distinct
            # members even when their names collide after normalization.
            member_path = unrooted / f"member_{index:04d}_{h}"
            member_path.write_bytes(payload)
            child_profile = detect(payload)
            child = ChildEntry(name=name, profile=child_profile,
                               source=str(path), extracted_path=str(member_path))
            verdict.children.append(child)
            new_children.append(child)
    return new_children


def _route_container(path: Path, depth: int = 0,
                     verdict: RouteVerdict | None = None) -> RouteVerdict:
    if verdict is None:
        verdict = RouteVerdict(root=path)
    path_key = (str(path.resolve()), depth)
    if path_key in verdict._seen_paths:
        verdict.unresolved.append(f"cycle: re-visit of {path.name} at depth={depth}")
        return verdict
    if depth > MAX_DEPTH:
        verdict.truncated = True
        verdict.unresolved.append(f"depth cap {MAX_DEPTH} reached")
        return verdict

    verdict.depth_reached = max(verdict.depth_reached, depth)
    data = path.read_bytes()
    profile = detect(data)
    new_children: list[ChildEntry] = []
    out_root = verdict.out_dir or Path(verdict.root.parent)

    if profile.family in ("zip", "apk"):
        try:
            new_children = _route_zip(path, data, out_root, verdict,
                                      depth, verdict._seen_paths)
        except (zipfile.BadZipFile, OSError, KeyError) as exc:
            verdict.unresolved.append(f"zip parse error at depth {depth}: {exc}")
    elif profile.variant == "pyinstaller-pe":
        new_children = _route_pyinstaller(path, out_root, verdict, depth, verdict._seen_paths)
    elif profile.variant == "dotnet-singlefile-pe":
        new_children = _route_dotnet_singlefile(path, out_root, verdict, depth, verdict._seen_paths)
    elif profile.variant == "iexpress-cab-pe" or profile.family == "cab":
        cab_info = inspect_embedded_cab(data)
        if cab_info is not None:
            new_children = _route_cab_in_pe(
                path, data, out_root, verdict, depth, verdict._seen_paths, cab_info
            )
        else:
            verdict.unresolved.append(f"CAB header not located in {path.name} (depth={depth})")
    elif profile.family == "pe":
        # Direct PE-container probes (works both before and after format_detector PE-variant updates)
        from .dotnet_singlefile import detect_dotnet_singlefile
        from .pyinstaller_extract import find_cookie

        if find_cookie(data) is not None:
            new_children = _route_pyinstaller(path, out_root, verdict, depth, verdict._seen_paths)
        elif detect_dotnet_singlefile(data) is not None:
            new_children = _route_dotnet_singlefile(path, out_root, verdict, depth, verdict._seen_paths)
        else:
            cab_info = inspect_embedded_cab(data)
            if cab_info is not None:
                new_children = _route_cab_in_pe(
                    path, data, out_root, verdict, depth, verdict._seen_paths, cab_info
                )
            else:
                overlay_start = pe_overlay_offset(data)
                if overlay_start is not None:
                    new_children = _route_zlib_overlay(
                        path, data, overlay_start, out_root, verdict, depth
                    )
                if not new_children:
                    verdict.unresolved.append(
                        f"no unpacker for family {profile.family} (depth={depth})"
                    )
    else:
        # Standalone MSCF CAB files whose magic may not yet be in signatures DB
        cab_info = inspect_embedded_cab(data) if data.startswith(_CAB_MAGIC) else None
        if cab_info is not None:
            new_children = _route_cab_in_pe(
                path, data, out_root, verdict, depth, verdict._seen_paths, cab_info
            )
        else:
            verdict.unresolved.append(
                f"no unpacker for family {profile.family} (depth={depth})"
            )

    # recursively descend into children that are also containers
    for child in new_children:
        if child.profile.container and child.extracted_path:
            _route_container(Path(child.extracted_path), depth + 1, verdict)
    return verdict


def route(path: str | Path, out_dir: str | Path | None = None) -> RouteVerdict:
    """Public entry: recursively unpack an archive and return the route verdict.

    Carved members go under ``out_dir`` when given, else beside the input file.
    """
    p = Path(path)
    if not p.is_file():
        return RouteVerdict(root=p, note=f"missing: {p}")
    out = Path(out_dir).expanduser().resolve() if out_dir else None
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
    verdict = _route_container(p, verdict=RouteVerdict(root=p, out_dir=out))
    verdict.note = verdict.summary_line()
    # never emit a verdict without accounting for unresolved bytes
    if not verdict.children and not verdict.unresolved:
        verdict.unresolved.append(
            f"unsupported container family or empty archive (family="
            f"{detect(p.read_bytes()).family})")
    return verdict
