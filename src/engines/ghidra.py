"""Ghidra headless engine.

Wraps ``analyzeHeadless`` + the REDump.java GhidraScript to produce structured
JSON analysis of a binary, with on-disk caching and fast single-function
decompilation against an already-analyzed project.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from ..subprocess_observability import observed_run

from ..config import Config, load_config
from ..analysis.evidence_signing import sign_document, verify_document
from ..analysis.native_range_authority import validate_launch_authority


def _is_ebpf_binary(binary: Path) -> bool:
    """Detect a generic eBPF or Solana SBF ELF.

    A language is pinned explicitly so extension selection remains deterministic
    in headless mode.
    """
    try:
        with binary.open("rb") as fh:
            magic = fh.read(4)
            if magic != b"\x7fELF":
                return False
            # e_machine is a 2-byte little-endian field at offset 18
            fh.seek(18)
            machine = int.from_bytes(fh.read(2), "little")
            return machine in {0x00F7, 0x0107}
    except (OSError, ValueError):
        return False


class EngineError(RuntimeError):
    pass


@dataclass
class RunResult:
    ok: bool
    stdout: str
    stderr: str
    returncode: int
    seconds: float


@dataclass(frozen=True)
class FunctionEvidence:
    result: dict
    raw_canonical_bytes: bytes
    raw_result_sha256: str
    attempt_receipt: dict


def _binary_key(path: Path) -> str:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    # Cache identity is security authority for downstream evidence reuse. A
    # truncated digest is not an acceptable object identity.
    return f"{path.name}_{h.hexdigest()}_{size}"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


_REDUMP_SCHEMA = "angerona/1"


def _dump_is_complete(data: object, expected_mode: str, target_sha256: str) -> bool:
    """Return True only for a complete, untruncated REDump JSON document.

    REDump.java hand-serializes a single JSON document to the cache file
    in-place and non-atomically; a kill mid-write can leave a truncated file
    that either fails to parse or parses as a valid JSON prefix. Require the
    dump's own schema/mode markers plus a metadata sha256 that matches the
    target binary before trusting it as a cached result.
    """
    if not isinstance(data, dict):
        return False
    if data.get("schema") != _REDUMP_SCHEMA:
        return False
    if data.get("mode") != expected_mode:
        return False
    metadata = data.get("metadata")
    if not isinstance(metadata, dict):
        return False
    return str(metadata.get("sha256") or "").lower() == target_sha256


_OWNER_RE = re.compile(r'<STATE\s+NAME="OWNER"[^>]*VALUE="([^"]*)"')


def _project_owner(projects_dir: Path, project_name: str) -> str | None:
    properties = projects_dir / f"{project_name}.rep" / "project.prp"
    try:
        match = _OWNER_RE.search(properties.read_text(errors="replace"))
    except OSError:
        return None
    return match.group(1) if match else None


def _project_name_for(projects_dir: Path, key: str) -> str:
    """Select a reusable Ghidra project owned by the current OS user."""
    # The cache key deliberately includes the original filename, but Ghidra
    # project names reject characters that are valid in filenames (for
    # example the '+' characters in libc++_shared.so).  Keep the full digest
    # identity while normalizing only the project namespace.
    key = re.sub(r"[^A-Za-z0-9_.-]+", "_", key).strip("._-") or "binary"
    base = projects_dir / f"{key}.gpr"
    if not base.exists():
        return key
    user = getpass.getuser()
    base_owner = _project_owner(projects_dir, key)
    if base_owner is None or base_owner == user:
        return key

    safe_user = re.sub(r"[^A-Za-z0-9_.-]+", "_", user).strip("._-") or "user"
    candidate = f"{key}__owner_{safe_user}"
    candidate_path = projects_dir / f"{candidate}.gpr"
    cand_owner = _project_owner(projects_dir, candidate) if candidate_path.exists() else None
    if not candidate_path.exists() or cand_owner is None or cand_owner == user:
        return candidate
    raise EngineError(
        f"no writable Ghidra project namespace for {key}: both the base project "
        f"and {candidate} are owned by another user"
    )


class GhidraEngine:
    def __init__(self, config: Config | None = None):
        self.config = config or load_config()
        self._restricted_range_authority: dict | None = None
        self._restricted_address_bias = 0
        self._native_launch_authority_token: str | None = None
        self._restricted_project: tuple[str, Path] | None = None

    def configure_native_authority(self, authority: dict, authority_token: str) -> None:
        if self._native_launch_authority_token is not None:
            raise EngineError("Ghidra native launch authority is already configured")
        try:
            validate_launch_authority(authority, authority_token)
        except ValueError as exc:
            raise EngineError(str(exc)) from exc
        self._native_launch_authority_token = authority_token
        if authority.get("analysis_scope") == "selective_ranges":
            self._configure_restricted_ranges(authority)

    def configure_restricted_ranges(self, authority: dict, authority_token: str | None = None) -> None:
        """Pin a signed, target-specific selective-analysis authority before launch."""
        if authority_token is None:
            raise EngineError("Ghidra restricted mode requires a centralized launch authority token")
        self.configure_native_authority(authority, authority_token)

    def _configure_restricted_ranges(self, authority: dict) -> None:
        if self._restricted_range_authority is not None:
            raise EngineError("Ghidra restricted range authority is already configured")
        if authority.get("analysis_scope") != "selective_ranges":
            raise EngineError("Ghidra restricted mode requires selective_ranges scope")
        ranges = authority.get("allowed_executable_ranges")
        if not isinstance(ranges, list) or not ranges or not authority.get("range_authority_sha256"):
            raise EngineError("Ghidra restricted mode lacks signed allowed ranges")
        normalized = sorted(
            (int(row["address"]), int(row["size"])) for row in ranges
            if isinstance(row, dict) and int(row.get("size") or 0) > 0
        )
        if len(normalized) != len(ranges):
            raise EngineError("Ghidra restricted range authority is malformed")
        self._restricted_range_authority = {**authority, "_normalized_ranges": normalized}

    def _require_native_token(self, token: str | None) -> None:
        if self._native_launch_authority_token is None:
            if token is not None:
                raise EngineError("native authority token supplied without configured authority")
            return
        if token != self._native_launch_authority_token:
            raise EngineError("native Ghidra launch authority token mismatch")

    def _project_identity(self, project_name: str) -> dict:
        paths = [
            self.config.projects_dir / f"{project_name}.gpr",
            self.config.projects_dir / f"{project_name}.rep" / "project.prp",
        ]
        rows = []
        for path in paths:
            metadata = path.lstat()
            if path.is_symlink() or not path.is_file():
                raise EngineError("Ghidra project identity member is not a regular file")
            rows.append({"path": str(path), "sha256": _sha256_file(path), "bytes": metadata.st_size})
        return {"project_name": project_name, "members": rows}

    def _project_receipt_body(self, binary: Path, project_name: str) -> dict:
        if self._restricted_range_authority is None or self._native_launch_authority_token is None:
            raise EngineError("restricted Ghidra project receipt lacks native authority")
        exporter = self.config.scripts_dir / "REDump.java"
        headless = Path(str(self.config.analyze_headless))
        return {
            "schema": "angerona/ghidra-native-project-receipt/v1",
            "target_path": str(binary),
            "target_sha256": _sha256_file(binary),
            "target_bytes": binary.stat().st_size,
            "range_authority_sha256": self._restricted_range_authority["range_authority_sha256"],
            "native_launch_authority_token": self._native_launch_authority_token,
            "partition_sha256": self._restricted_range_authority.get("partition_sha256"),
            "partition_counts": self._restricted_range_authority.get("partition_counts"),
            "project_identity": self._project_identity(project_name),
            "exporter_path": str(exporter),
            "exporter_sha256": _sha256_file(exporter),
            "analyze_headless_path": str(headless),
            "analyze_headless_sha256": _sha256_file(headless),
            "ghidra_install": str(self.config.ghidra_install),
            "java_home": self.config.java_home,
        }

    def _write_project_receipt(self, binary: Path, project_name: str, cache_dir: Path) -> dict:
        receipt = sign_document(self._project_receipt_body(binary, project_name))
        if receipt.get("trust") != "operator_signed":
            raise EngineError("Ghidra native project receipt requires operator signing")
        path = cache_dir / "GHIDRA_NATIVE_PROJECT_RECEIPT.json"
        payload = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
        temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        with temporary.open("xb") as handle:
            handle.write(payload); handle.flush(); os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        return receipt

    def _verify_project_receipt(self, binary: Path, project_name: str, cache_dir: Path) -> dict:
        path = cache_dir / "GHIDRA_NATIVE_PROJECT_RECEIPT.json"
        if path.is_symlink() or not path.is_file():
            raise EngineError("Ghidra native project receipt is missing")
        receipt = json.loads(path.read_text())
        if not verify_document(receipt, require_signature=True):
            raise EngineError("Ghidra native project receipt signature is invalid")
        body = self._project_receipt_body(binary, project_name)
        for key, value in body.items():
            if receipt.get(key) != value:
                raise EngineError(f"Ghidra native project receipt mismatch: {key}")
        return receipt

    def _restricted_spec(self) -> tuple[str, str]:
        authority = self._restricted_range_authority
        if authority is None:
            raise EngineError("Ghidra restricted range authority is not configured")
        spec = ",".join(f"0x{start:x}:{size}" for start, size in authority["_normalized_ranges"])
        return spec, str(authority["range_authority_sha256"])

    def _restricted_entry_allowed(self, entry: str) -> bool:
        try:
            address = int(str(entry), 16)
        except ValueError:
            return False
        return bool(self._restricted_range_authority and any(
            start <= address < start + size
            or start + self._restricted_address_bias <= address < start + self._restricted_address_bias + size
            for start, size in self._restricted_range_authority["_normalized_ranges"]
        ))

    # ------------------------------------------------------------------ status

    def status(self) -> dict:
        ok, msg = self.config.ghidra_ready()
        return {
            "ready": ok,
            "message": msg,
            "ghidra_install": str(self.config.ghidra_install) if self.config.ghidra_install else None,
            "java_home": self.config.java_home,
            "scripts_dir": str(self.config.scripts_dir),
            "state_dir": str(self.config.state_dir),
        }

    def _require_ready(self) -> None:
        ok, msg = self.config.ghidra_ready()
        if not ok:
            raise EngineError(msg)

    # ---------------------------------------------------------------- internals

    @staticmethod
    def _sanitize_tag(value: str) -> str:
        return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._-") or "tag"

    def _imported_ok_path(self, project_name: str) -> Path:
        return self.config.projects_dir / f"{project_name}.rep" / ".imported_ok"

    def _write_imported_ok(
        self,
        project_name: str,
        binary: Path,
        target_sha: str,
        processor: str | None = None,
        loader: str | None = None,
    ) -> None:
        rep_dir = self.config.projects_dir / f"{project_name}.rep"
        if not rep_dir.is_dir():
            return
        sentinel = self._imported_ok_path(project_name)
        payload = json.dumps(
            {
                "sha256": target_sha.lower(),
                "binary_name": binary.name,
                "processor": processor or "",
                "loader": loader or "",
            },
            sort_keys=True,
        )
        tmp = rep_dir / f".imported_ok.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp"
        try:
            tmp.write_text(payload + "\n", encoding="utf-8")
            os.replace(tmp, sentinel)
        except OSError:
            tmp.unlink(missing_ok=True)

    def _project_is_valid_import(
        self,
        project_name: str,
        binary: Path,
        target_sha: str,
        *,
        processor: str | None = None,
        loader: str | None = None,
    ) -> bool:
        """Return True iff the Ghidra project has a valid, unlocked imported program."""
        gpr = self.config.projects_dir / f"{project_name}.gpr"
        rep = self.config.projects_dir / f"{project_name}.rep"
        lock = self.config.projects_dir / f"{project_name}.lock"
        if not gpr.is_file() or not rep.is_dir():
            return False
        if lock.exists():
            return False
        sentinel = self._imported_ok_path(project_name)
        if sentinel.is_file():
            try:
                meta = json.loads(sentinel.read_text(encoding="utf-8"))
                return (
                    isinstance(meta, dict)
                    and str(meta.get("sha256") or "").lower() == target_sha.lower()
                    and str(meta.get("binary_name") or "") == binary.name
                    and (not processor or str(meta.get("processor") or "") == processor)
                    and (not loader or str(meta.get("loader") or "") == loader)
                )
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                return False
        # Backwards compatibility for valid pre-sentinel projects: a real
        # imported Ghidra project contains at least one .prp file under idata/.
        # A crashed/empty .gpr project has no idata/*.prp files.
        idata = rep / "idata"
        try:
            return gpr.stat().st_size > 0 and idata.is_dir() and any(idata.rglob("*.prp"))
        except OSError:
            return False

    def _cleanup_stale_project(self, project_name: str) -> None:
        """Delete stale/empty/locked .gpr/.rep/.lock artifacts before clean re-import."""
        gpr = self.config.projects_dir / f"{project_name}.gpr"
        rep = self.config.projects_dir / f"{project_name}.rep"
        lock = self.config.projects_dir / f"{project_name}.lock"
        lock_bak = self.config.projects_dir / f"{project_name}.lock~"
        for p in (gpr, lock, lock_bak):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        if rep.exists():
            shutil.rmtree(rep, ignore_errors=True)

    def _run_headless(
        self,
        args: list[str],
        timeout: int | float | None,
        ro_binds: list[Path] | None = None,
    ) -> RunResult:
        assert self.config.analyze_headless is not None
        cmd = [str(self.config.analyze_headless), *args]
        if self.config.sandbox:
            from ..analysis import sandbox
            from ..config import REPO_ROOT
            if not sandbox.available():
                raise EngineError(
                    "sandbox requested (ANGERONA_SANDBOX=1) but 'bwrap' is not installed. "
                    "Install bubblewrap (`sudo apt-get install -y bubblewrap`) or disable sandbox."
                )
            ro: list[Path] = [REPO_ROOT]
            if self.config.ghidra_install:
                ro.append(self.config.ghidra_install)
            if self.config.java_home:
                ro.append(Path(self.config.java_home))
            ro += list(ro_binds or [])
            cmd = sandbox.wrap(cmd, writable_dirs=[self.config.state_dir], readonly_binds=ro)

        env = self.config.subprocess_env()
        # Isolate Ghidra OSGi user/script cache dir per invocation inside
        # state_dir so concurrent or crashed headless runs never corrupt
        # compiled-bundles and trigger ClassNotFoundException: REDump.java.
        run_xdg_dir: Path | None = None
        if env.get("ANGERONA_GHIDRA_SHARED_OSGI", "").strip().lower() not in {"1", "true", "yes"}:
            run_xdg_dir = (
                self.config.state_dir
                / "ghidra_xdg"
                / f"run_{os.getpid()}_{uuid.uuid4().hex[:10]}"
            )
            (run_xdg_dir / "cache").mkdir(parents=True, exist_ok=True)
            env["XDG_CONFIG_HOME"] = str(run_xdg_dir)
            env["XDG_CACHE_HOME"] = str(run_xdg_dir / "cache")
            if os.name == "nt":
                env["GHIDRA_USER_SETTINGS_DIR"] = str(run_xdg_dir)

        start = time.monotonic()
        if not timeout:
            # No wall cap requested: run while Ghidra makes progress (output grows or CPU
            # works) and stop only after a real stall; the whole process tree is killed.
            return self._run_headless_progress(cmd, env, run_xdg_dir, start)
        try:
            proc = observed_run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return RunResult(False, out_s, err_s + f"\n[timeout after {timeout}s]", 124, time.monotonic() - start)
        finally:
            if run_xdg_dir is not None:
                shutil.rmtree(run_xdg_dir, ignore_errors=True)
        return RunResult(proc.returncode == 0, proc.stdout, proc.stderr, proc.returncode, time.monotonic() - start)

    def _run_headless_progress(self, cmd: list[str], env: dict, run_xdg_dir: Path | None,
                               start: float) -> RunResult:
        from ..subprocess_observability import ProgressTimeoutExpired, observed_progress_run

        idle = float(env.get("ANGERONA_GHIDRA_IDLE_SECONDS") or 900)
        logs = self.config.state_dir / "ghidra_logs"
        logs.mkdir(parents=True, exist_ok=True)
        tag = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        out_path, err_path = logs / f"{tag}.out", logs / f"{tag}.err"
        try:
            with out_path.open("wb") as out, err_path.open("wb") as err:
                try:
                    proc = observed_progress_run(
                        cmd, progress_path=out_path, idle_timeout=idle, wall_timeout=7 * 86400.0,
                        poll_interval=1.0, cpu_is_progress=True, stdout=out, stderr=err,
                        stdin=subprocess.DEVNULL, env=env,
                    )
                    rc, stalled = proc.returncode, ""
                except ProgressTimeoutExpired as exc:
                    rc, stalled = 124, f"\n[{exc.reason} after {exc.elapsed_seconds:.0f}s without progress]"
            stdout = out_path.read_text(encoding="utf-8", errors="replace")
            stderr = err_path.read_text(encoding="utf-8", errors="replace") + stalled
        finally:
            out_path.unlink(missing_ok=True)
            err_path.unlink(missing_ok=True)
            if run_xdg_dir is not None:
                shutil.rmtree(run_xdg_dir, ignore_errors=True)
        return RunResult(rc == 0, stdout, stderr, rc, time.monotonic() - start)

    def _cache_dir_for(self, key: str) -> Path:
        d = self.config.cache_dir / key
        d.mkdir(parents=True, exist_ok=True)
        return d

    # ------------------------------------------------------------------- analyze

    def analyze(
        self,
        binary: str | Path,
        *,
        decompile: bool = False,
        max_functions: int = 0,
        force: bool = False,
        timeout: int | None = None,
        native_authority_token: str | None = None,
        processor: str | None = None,
        loader: str | None = None,
        loader_args: list[str] | None = None,
        base_addr: str | int | None = None,
        target_functions: list[str] | None = None,
    ) -> dict:
        """Import + analyze a binary, returning the structured JSON dump.

        Results are cached on disk keyed by content hash (and processor/loader/
        target-function scoping). ``decompile=True`` embeds decompiled C for
        functions (bounded by ``max_functions`` or scoped to ``target_functions``).
        """
        self._require_ready()
        self._require_native_token(native_authority_token)
        if self._restricted_range_authority is not None:
            raise EngineError("generic Ghidra analyze is forbidden under selective native authority")
        binary = Path(binary).expanduser().resolve()
        if not binary.exists():
            raise EngineError(f"binary not found: {binary}")

        effective_processor = processor.strip() if isinstance(processor, str) and processor.strip() else None
        if effective_processor is None and _is_ebpf_binary(binary):
            effective_processor = "eBPF:LE:64:default"
            try:
                from ..solana.adapters import ghidra_solana_language

                effective_processor = ghidra_solana_language(self.config) or effective_processor
            except Exception:
                pass

        effective_loader = loader.strip() if isinstance(loader, str) and loader.strip() else None
        effective_loader_args = [str(a).strip() for a in (loader_args or []) if str(a).strip()]
        if base_addr is not None and str(base_addr).strip() != "":
            addr_str = hex(base_addr) if isinstance(base_addr, int) else str(base_addr).strip()
            if "-loader-baseAddr" not in effective_loader_args:
                effective_loader_args.extend(["-loader-baseAddr", addr_str])
            if effective_loader is None:
                effective_loader = "BinaryLoader"

        clean_targets = [str(t).strip() for t in (target_functions or []) if str(t).strip()]

        # Build deterministic tags so distinct processor/loader/base_addr/targets never collide.
        scope_parts: list[str] = []
        if effective_processor:
            scope_parts.append(self._sanitize_tag(effective_processor.split(":", 1)[0]))
        if effective_loader:
            scope_parts.append(self._sanitize_tag(effective_loader))
        spec_fingerprint_src = "|".join([
            effective_processor or "",
            effective_loader or "",
            *effective_loader_args,
        ])
        spec_tag = ""
        if effective_processor or effective_loader or effective_loader_args:
            spec_hash = hashlib.sha256(spec_fingerprint_src.encode("utf-8")).hexdigest()[:8]
            spec_tag = f"{'_'.join(scope_parts)}_{spec_hash}" if scope_parts else spec_hash

        key = _binary_key(binary)
        target_sha = _sha256_file(binary)
        cache_dir = self._cache_dir_for(key)
        tag = (
            f"full_{max_functions if max_functions > 0 else 'all'}"
            if decompile else "meta"
        )
        if spec_tag:
            tag = f"{tag}_{spec_tag}"
        if clean_targets:
            tf_hash = hashlib.sha256(",".join(clean_targets).encode("utf-8")).hexdigest()[:10]
            tag = f"{tag}_tf_{tf_hash}"
        cache_file = cache_dir / f"analysis_{tag}.json"
        # Selective mode: when every target is an address (go-summary / panic-xref output),
        # skip Ghidra's whole-binary auto-analysis; REDump.java disassembles + creates just
        # those functions. Name targets still need analysis (Go names come from an analyzer).
        selective = bool(decompile and clean_targets and all(
            re.fullmatch(r"(0x)?[0-9a-fA-F]{4,}", t) for t in clean_targets
        ))
        if selective:
            tag = f"{tag}_sel"
            cache_file = cache_dir / f"analysis_{tag}.json"

        if cache_file.exists() and not force:
            # The cache file is written in-place by REDump.java, not atomically:
            # a killed run can leave a truncated document that json.loads either
            # rejects or (worse) accepts as a valid JSON prefix. Re-read
            # defensively and re-verify the dump's completeness markers before
            # serving it as a cached result.
            try:
                data = json.loads(cache_file.read_text())
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                data = {}
            if _dump_is_complete(data, "full" if decompile else "meta", target_sha):
                data["_cache"] = str(cache_file)
                data["_cached"] = True
                return data

        project_key = f"{key}__{spec_tag}" if spec_tag else key
        if selective:
            # Own project so an unanalyzed import never leaks into full-analysis runs.
            project_key = f"{project_key}__sel"
        project_name = _project_name_for(self.config.projects_dir, project_key)
        out_json = cache_dir / f"analysis_{tag}.json"
        if not decompile:
            mode_args = ["meta"]
        elif clean_targets:
            mode_args = ["full", str(max_functions), ",".join(clean_targets)]
        else:
            mode_args = ["full", str(max_functions)]

        project_valid = self._project_is_valid_import(
            project_name,
            binary,
            target_sha,
            processor=effective_processor,
            loader=effective_loader,
        )
        if not project_valid:
            # Remove any stale/empty/locked .gpr/.rep/.lock left behind by a
            # previous crashed or timed-out import so -import succeeds cleanly.
            self._cleanup_stale_project(project_name)

        def _build_args(use_existing_project: bool) -> list[str]:
            a: list[str] = [str(self.config.projects_dir), project_name]
            if use_existing_project:
                a += ["-process", binary.name, "-noanalysis"]
            else:
                a += ["-import", str(binary)]
                if selective:
                    a += ["-noanalysis"]
                if effective_processor:
                    a += ["-processor", effective_processor]
                if effective_loader:
                    a += ["-loader", effective_loader]
                if effective_loader_args:
                    a += list(effective_loader_args)
            max_cpu_raw = self.config.subprocess_env().get("ANGERONA_GHIDRA_MAX_CPU", "").strip()
            if max_cpu_raw:
                try:
                    max_cpu = int(max_cpu_raw)
                except ValueError as exc:
                    raise EngineError("ANGERONA_GHIDRA_MAX_CPU must be an integer >= 1") from exc
                if max_cpu < 1:
                    raise EngineError("ANGERONA_GHIDRA_MAX_CPU must be an integer >= 1")
                a += ["-max-cpu", str(max_cpu)]
            a += [
                "-scriptPath", str(self.config.scripts_dir),
                "-postScript", "REDump.java", str(out_json), *mode_args,
            ]
            if timeout != 0 and not selective:
                effective_analysis_timeout = self.config.analysis_timeout
                if timeout is not None and timeout > 0:
                    # Leave headroom for JVM startup + REDump.java decompilation
                    # so Ghidra auto-analysis yields cleanly instead of getting
                    # killed with 0 functions exported.
                    effective_analysis_timeout = min(
                        effective_analysis_timeout,
                        max(15, int(timeout * 0.60)),
                    )
                a += ["-analysisTimeoutPerFile", str(effective_analysis_timeout)]
            return a

        # A forced rerun must never mistake a stale prior artifact for fresh
        # output after an engine crash or timeout.
        out_json.unlink(missing_ok=True)
        process_timeout = (
            None if timeout == 0
            else timeout if timeout is not None
            else self.config.analysis_timeout + 300
        )
        args = _build_args(project_valid)
        result = self._run_headless(args, process_timeout, ro_binds=[binary])

        # Automatic recovery: if -process failed due to a stale/corrupt/locked
        # project, wipe it and retry once with a clean -import.
        if project_valid and (not result.ok or not out_json.exists()):
            combined_log = (result.stdout + "\n" + result.stderr).lower()
            if any(
                marker in combined_log
                for marker in ("no files to process", "lockexception", "ioexception", "unable to open")
            ):
                self._cleanup_stale_project(project_name)
                out_json.unlink(missing_ok=True)
                project_valid = False
                args = _build_args(False)
                result = self._run_headless(args, process_timeout, ro_binds=[binary])

        if not result.ok or not out_json.exists():
            if not project_valid:
                # Never leave an incomplete/empty .gpr project behind after a failed import.
                self._cleanup_stale_project(project_name)
            raise EngineError(
                f"analysis produced no output (rc={result.returncode}).\n"
                f"stdout tail:\n{result.stdout[-2000:]}\n"
                f"stderr tail:\n{result.stderr[-2000:]}"
            )
        data = json.loads(out_json.read_text())
        if not project_valid:
            self._write_imported_ok(
                project_name,
                binary,
                target_sha,
                processor=effective_processor,
                loader=effective_loader,
            )
        sandbox_note = "SANDBOXED via bwrap (no network, read-only host)" if self.config.sandbox else "not sandboxed"
        (cache_dir / "headless.log").write_text(
            f"# isolation: {sandbox_note}\n$ analyzeHeadless {' '.join(args)}\n\n=== STDOUT ===\n{result.stdout}\n\n=== STDERR ===\n{result.stderr}"
        )
        data["_cache"] = str(cache_file)
        data["_cached"] = False
        data["_seconds"] = round(result.seconds, 1)
        return data

    def _ensure_analyzed(
        self,
        binary: Path,
        *,
        processor: str | None = None,
        loader: str | None = None,
        loader_args: list[str] | None = None,
        base_addr: str | int | None = None,
    ) -> tuple[str, Path]:
        key = _binary_key(binary)
        if self._restricted_range_authority is not None:
            if self._restricted_project is not None:
                project_name, cache_dir = self._restricted_project
                try:
                    self._verify_project_receipt(binary, project_name, cache_dir)
                    return project_name, cache_dir
                except EngineError:
                    self._restricted_project = None
            spec, authority_sha = self._restricted_spec()
            restricted_key = f"{key}__restricted_{authority_sha}"
            project_name = _project_name_for(self.config.projects_dir, restricted_key)
            cache_dir = self._cache_dir_for(restricted_key)
            project_file = self.config.projects_dir / f"{project_name}.gpr"
            if project_file.exists():
                try:
                    self._verify_project_receipt(binary, project_name, cache_dir)
                except EngineError:
                    fresh_key = f"{restricted_key}__fresh_{uuid.uuid4().hex[:12]}"
                    project_name = _project_name_for(self.config.projects_dir, fresh_key)
                    cache_dir = self._cache_dir_for(fresh_key)
                    project_file = self.config.projects_dir / f"{project_name}.gpr"
            if not project_file.exists():
                out_json = cache_dir / "analysis_restricted_meta.json"
                out_json.unlink(missing_ok=True)
                args = [
                    str(self.config.projects_dir), project_name,
                    "-import", str(binary), "-noanalysis",
                    "-scriptPath", str(self.config.scripts_dir),
                    "-postScript", "REDump.java", str(out_json),
                    "restricted_meta", spec, authority_sha,
                ]
                result = self._run_headless(
                    args, self.config.analysis_timeout + 300, ro_binds=[binary],
                )
                if not result.ok or not out_json.is_file():
                    raise EngineError(
                        f"restricted Ghidra import failed (rc={result.returncode}): "
                        f"{result.stderr[-1500:]}"
                    )
                data = json.loads(out_json.read_text())
                if (
                    data.get("mode") != "restricted_meta"
                    or data.get("range_authority_sha256") != authority_sha
                    or str((data.get("metadata") or {}).get("sha256") or "").lower()
                    != _sha256_file(binary)
                ):
                    raise EngineError("restricted Ghidra project receipt mismatch")
                self._write_project_receipt(binary, project_name, cache_dir)
            metadata_path = cache_dir / "analysis_restricted_meta.json"
            if not metadata_path.is_file():
                raise EngineError("restricted Ghidra project lacks its authority-bound metadata")
            restricted_metadata = json.loads(metadata_path.read_text())
            self._verify_project_receipt(binary, project_name, cache_dir)
            self._restricted_address_bias = int(
                str((restricted_metadata.get("metadata") or {}).get("image_base") or "0"), 16,
            )
            self._restricted_project = (project_name, cache_dir)
            return project_name, cache_dir
        effective_processor = processor.strip() if isinstance(processor, str) and processor.strip() else None
        effective_loader = loader.strip() if isinstance(loader, str) and loader.strip() else None
        effective_loader_args = [str(a).strip() for a in (loader_args or []) if str(a).strip()]
        if base_addr is not None and str(base_addr).strip() != "":
            addr_str = hex(base_addr) if isinstance(base_addr, int) else str(base_addr).strip()
            if "-loader-baseAddr" not in effective_loader_args:
                effective_loader_args.extend(["-loader-baseAddr", addr_str])
            if effective_loader is None:
                effective_loader = "BinaryLoader"
        spec_tag = ""
        if effective_processor or effective_loader or effective_loader_args:
            scope_parts: list[str] = []
            if effective_processor:
                scope_parts.append(self._sanitize_tag(effective_processor.split(":", 1)[0]))
            if effective_loader:
                scope_parts.append(self._sanitize_tag(effective_loader))
            spec_fp = "|".join([effective_processor or "", effective_loader or "", *effective_loader_args])
            spec_hash = hashlib.sha256(spec_fp.encode("utf-8")).hexdigest()[:8]
            spec_tag = f"{'_'.join(scope_parts)}_{spec_hash}" if scope_parts else spec_hash
        project_key = f"{key}__{spec_tag}" if spec_tag else key
        project_name = _project_name_for(self.config.projects_dir, project_key)
        if not self._project_is_valid_import(
            project_name,
            binary,
            _sha256_file(binary),
            processor=effective_processor,
            loader=effective_loader,
        ):
            # Clean up any stale/empty/locked .gpr project before re-importing.
            self._cleanup_stale_project(project_name)
            self.analyze(
                binary,
                force=True,
                native_authority_token=self._native_launch_authority_token,
                processor=effective_processor,
                loader=effective_loader,
                loader_args=effective_loader_args or None,
            )
        return project_name, self._cache_dir_for(key)

    def analyze_restricted_meta(self, binary: str | Path, *, native_authority_token: str | None = None) -> dict:
        if self._restricted_range_authority is None:
            raise EngineError("restricted metadata requires configured range authority")
        self._require_native_token(native_authority_token)
        binary_path = Path(binary).expanduser().resolve()
        _project, cache_dir = self._ensure_analyzed(binary_path)
        output = cache_dir / "analysis_restricted_meta.json"
        data = json.loads(output.read_text())
        if data.get("range_authority_sha256") != self._restricted_range_authority.get(
            "range_authority_sha256"
        ):
            raise EngineError("restricted metadata range authority mismatch")
        data["_cache"] = str(output)
        data["_cached"] = True
        return data

    def decompile_function_evidence(
        self, binary: str | Path, name_or_addr: str, *, timeout: int | None = None,
        native_authority_token: str | None = None,
        processor: str | None = None,
        loader: str | None = None,
        loader_args: list[str] | None = None,
        base_addr: str | int | None = None,
    ) -> FunctionEvidence:
        """Return fresh raw function evidence and a launch-bound attempt receipt."""
        self._require_ready()
        self._require_native_token(native_authority_token)
        binary = Path(binary).expanduser().resolve()
        if not binary.exists():
            raise EngineError(f"binary not found: {binary}")
        project_name, cache_dir = self._ensure_analyzed(
            binary,
            processor=processor,
            loader=loader,
            loader_args=loader_args,
            base_addr=base_addr,
        )
        project_receipt = (
            self._verify_project_receipt(binary, project_name, cache_dir)
            if self._restricted_range_authority is not None else None
        )
        restricted_args: list[str] = []
        restricted_authority = None
        if self._restricted_range_authority is not None:
            if not self._restricted_entry_allowed(name_or_addr):
                raise EngineError("requested Ghidra entry is outside signed allowed ranges")
            spec, restricted_authority = self._restricted_spec()
            restricted_args = ["restricted", spec, restricted_authority]

        safe = "".join(c if c.isalnum() else "_" for c in name_or_addr)[:80]
        attempt_id = uuid.uuid4().hex
        attempt_dir = cache_dir / "function-attempts" / safe
        attempt_dir.mkdir(parents=True, exist_ok=True)
        out_json = attempt_dir / f"{attempt_id}.json"
        if out_json.exists():
            raise EngineError(f"fresh attempt output already exists: {out_json}")
        target_sha = _sha256_file(binary)
        exporter_path = self.config.scripts_dir / "REDump.java"
        exporter_sha = _sha256_file(exporter_path)
        analyze_headless = Path(str(self.config.analyze_headless))
        ghidra_identity = {
            "status": self.status(),
            "analyze_headless": str(analyze_headless),
            "analyze_headless_sha256": _sha256_file(analyze_headless),
            "ghidra_install": str(self.config.ghidra_install) if self.config.ghidra_install else None,
            "java_home": self.config.java_home,
        }
        started_ns = time.time_ns()
        args = [
            str(self.config.projects_dir), project_name,
            "-process", binary.name, "-noanalysis",
            "-scriptPath", str(self.config.scripts_dir),
            "-postScript", "REDump.java", str(out_json), "function", name_or_addr,
            *restricted_args,
        ]
        result = self._run_headless(args, timeout, ro_binds=[binary])
        finished_ns = time.time_ns()
        if not result.ok or not out_json.exists():
            raise EngineError(
                f"decompile produced no output (rc={result.returncode}).\n"
                f"stdout tail:\n{result.stdout[-1500:]}\n"
                f"stderr tail:\n{result.stderr[-1500:]}"
            )
        raw_result = json.loads(out_json.read_text())
        if not isinstance(raw_result, dict):
            raise EngineError("function output is not a JSON object")
        if self._restricted_range_authority is not None:
            project_receipt = self._verify_project_receipt(binary, project_name, cache_dir)
        raw = (json.dumps(raw_result, sort_keys=True, separators=(",", ":")) + "\n").encode()
        raw_sha = hashlib.sha256(raw).hexdigest()
        receipt_body = {
            "schema": "angerona/ghidra-function-attempt/v1",
            "attempt_id": attempt_id,
            "target_sha256": target_sha,
            "requested_entry": str(name_or_addr).lower(),
            "returned_entry": str(raw_result.get("entry") or "").lower(),
            "project_name": project_name,
            "project_key": _binary_key(binary),
            "project_receipt_path": (
                str(cache_dir / "GHIDRA_NATIVE_PROJECT_RECEIPT.json")
                if project_receipt is not None else None
            ),
            "project_receipt_sha256": (
                _sha256_file(cache_dir / "GHIDRA_NATIVE_PROJECT_RECEIPT.json")
                if project_receipt is not None else None
            ),
            "project_receipt_payload_sha256": (project_receipt or {}).get("payload_sha256"),
            "native_launch_authority_token": self._native_launch_authority_token,
            "range_authority_sha256": restricted_authority,
            "analysis_scope": (
                "selective_ranges" if restricted_authority else "whole_target"
            ),
            "exporter_schema": _REDUMP_SCHEMA,
            "exporter_path": str(exporter_path),
            "exporter_sha256": exporter_sha,
            "ghidra_identity": ghidra_identity,
            "started_at_unix_ns": started_ns,
            "finished_at_unix_ns": finished_ns,
            "returncode": result.returncode,
            "output_path": str(out_json),
            "raw_result_sha256": raw_sha,
            "raw_result_bytes": len(raw),
        }
        receipt_sha = hashlib.sha256(
            (json.dumps(receipt_body, sort_keys=True, separators=(",", ":")) + "\n").encode()
        ).hexdigest()
        return FunctionEvidence(
            result=raw_result,
            raw_canonical_bytes=raw,
            raw_result_sha256=raw_sha,
            attempt_receipt={**receipt_body, "receipt_sha256": receipt_sha},
        )

    def decompile_function(
        self, binary: str | Path, name_or_addr: str, *, timeout: int | None = None,
        native_authority_token: str | None = None,
        processor: str | None = None,
        loader: str | None = None,
        loader_args: list[str] | None = None,
        base_addr: str | int | None = None,
    ) -> dict:
        """Backward-compatible dict-only wrapper around fresh function evidence."""
        return self.decompile_function_evidence(
            binary, name_or_addr, timeout=timeout,
            native_authority_token=native_authority_token,
            processor=processor,
            loader=loader,
            loader_args=loader_args,
            base_addr=base_addr,
        ).result

    # ------------------------------------------------------- cached query helpers

    def load_meta(self, binary: str | Path, *, native_authority_token: str | None = None) -> dict:
        self._require_native_token(native_authority_token)
        if self._restricted_range_authority is not None:
            return self.analyze_restricted_meta(
                binary, native_authority_token=native_authority_token,
            )
        """Return the cached meta analysis, running it if needed."""
        binary = Path(binary).expanduser().resolve()
        cache_dir = self._cache_dir_for(_binary_key(binary))
        meta = cache_dir / "analysis_meta.json"
        if meta.exists():
            try:
                data = json.loads(meta.read_text())
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                data = {}
            if _dump_is_complete(data, "meta", _sha256_file(binary)):
                return data
        return self.analyze(
            binary, native_authority_token=native_authority_token,
        )
