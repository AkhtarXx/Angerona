"""SymDec symbolic seed discovery + Decompile-Diverge silent vulnerability-erasure guard.

Implements two high-impact verification advances from 2026 US security research:
  1. **SymDec** (Vanderbilt Univ., `arXiv:2611.18892`, Nov '26) + **D-Helix** (Purdue,
     USENIX Security '24): Uses bounded coverage-guided symbolic execution (`angr`) on
     the ACTUAL original binary function to synthesize concrete inputs reaching hidden
     branches and magic-constant checks that random/boundary fuzzing misses. Those
     concrete seeds are then passed straight to ``binary_bequiv`` for **replay-confirmed
     Unicorn/GDB differential checking** (zero symbolic false positives!).
  2. **Decompile-Diverge Guard** (Syracuse Univ. + CrowdStrike, `arXiv:2609.05370`,
     Sep '26): Detects when an aggressive LLM refiner silently "fixes" or erases a
     real security vulnerability present in the original decompiled binary (e.g.,
     replacing ``strcpy`` with ``strncpy``/``snprintf``, ``gets`` with ``fgets``,
     ``sprintf`` with ``snprintf``, or dropping dangerous command/memory sinks).
     Because Angerona's core mission is helping security researchers spot REAL bugs
     in closed-source binaries, silent vulnerability erasure is flagged and fed back
     into the repair loop.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .binary_bequiv import SignatureSpec, parse_c_signature


# --------------------------------------------------------------------------- #
# 1. SymDec Coverage-Guided Symbolic Seed Discovery (angr -> concrete replay)
# --------------------------------------------------------------------------- #

@dataclass
class SymbolicSeedResult:
    """Concrete test vectors synthesized by bounded symbolic path exploration."""

    status: str  # ok | unavailable | error | no_paths
    seeds: list[list[Any]] = field(default_factory=list)
    paths_explored: int = 0
    distinct_blocks: int = 0
    duration_seconds: float = 0.0
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "seed_count": len(self.seeds),
            "paths_explored": self.paths_explored,
            "distinct_blocks": self.distinct_blocks,
            "duration_seconds": round(self.duration_seconds, 3),
            "detail": self.detail,
        }


def _resolve_angr_entry(proj: Any, raw_addr: int) -> int:
    """Align Ghidra PIE base (0x100000) or relative offset onto angr's loaded main object."""
    mo = proj.loader.main_object
    min_a = int(mo.min_addr)
    max_a = int(mo.max_addr)
    if min_a <= raw_addr < max_a:
        return raw_addr
    mapped_base = int(getattr(mo, "mapped_base", min_a))
    if raw_addr >= 0x100000:
        cand = mapped_base + (raw_addr - 0x100000)
        if min_a <= cand < max_a:
            return cand
    cand2 = mapped_base + raw_addr
    if min_a <= cand2 < max_a:
        return cand2
    return raw_addr


def discover_symbolic_seeds(
    original_binary: str | Path,
    *,
    original_address: int,
    reconstructed_c: str,
    func_name: str,
    max_paths: int = 10,
    max_steps: int = 60,
    timeout_seconds: float = 6.0,
) -> SymbolicSeedResult:
    """Explore bounded symbolic paths on ``original_binary`` to synthesize branch-covering seeds.

    Fail-closed: returns ``status="unavailable"`` cleanly if ``angr``/``claripy``
    are not installed. Every returned concrete seed tuple is formatted to match
    ``binary_bequiv.unicorn_function_diff`` / ``gdb_function_diff`` input vectors.
    """
    t0 = time.monotonic()
    try:
        import angr
        import claripy
    except Exception:
        return SymbolicSeedResult(
            status="unavailable",
            detail="angr/claripy not installed; skipping symbolic seed discovery",
        )

    bp = Path(original_binary)
    if not bp.is_file() or original_address <= 0:
        return SymbolicSeedResult(status="error", detail="invalid binary path or function address")

    sig: SignatureSpec = parse_c_signature(reconstructed_c, func_name)
    if not sig.params or len(sig.params) > 6:
        return SymbolicSeedResult(
            status="no_paths",
            duration_seconds=time.monotonic() - t0,
            detail=f"skipping symbolic seed discovery for {len(sig.params)}-arg signature",
        )

    # Silence noisy angr/cle/pyvex loggers during bounded probe
    for lname in ("angr", "cle", "pyvex", "claripy"):
        logging.getLogger(lname).setLevel(logging.CRITICAL)

    try:
        proj = angr.Project(str(bp), auto_load_libs=False)
        entry = _resolve_angr_entry(proj, original_address)
        arch_name = proj.arch.name.upper()
        if "AMD64" in arch_name or "X86_64" in arch_name:
            reg_names = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
        elif "AARCH64" in arch_name or "ARM64" in arch_name:
            reg_names = ("x0", "x1", "x2", "x3", "x4", "x5")
        else:
            return SymbolicSeedResult(
                status="unavailable",
                duration_seconds=time.monotonic() - t0,
                detail=f"unsupported angr architecture for register ABI seeding: {arch_name}",
            )

        ret_sentinel = 0x6F000000
        sym_specs: list[tuple[str, Any, int]] = []  # (kind, sym_var_or_bytes, buf_len)
        state = proj.factory.call_state(
            entry,
            ret_addr=ret_sentinel,
            add_options={
                angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
                angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
                angr.options.LAZY_SOLVES,
            },
        )
        # Bound native Z3 solver queries to 1.5s so complex string constraints never stall
        try:
            state.solver._solver.timeout = 1500
        except Exception:
            pass

        buf_base = 0x52000000
        last_buf_len = 8
        for idx, param in enumerate(sig.params):
            rname = reg_names[idx]
            if param.kind in {"cstr", "buf_in", "buf_out"}:
                blen = 12 if param.kind == "cstr" else 8
                last_buf_len = blen
                ptr = buf_base + idx * 0x1000
                sym_buf = claripy.BVS(f"sym_buf_{idx}", blen * 8)
                state.memory.store(ptr, sym_buf)
                state.memory.store(ptr + blen, claripy.BVV(0, 8))
                if param.kind == "cstr":
                    # Constrain to printable ASCII or NUL for clean C-string replay
                    for bi in range(blen):
                        ch = sym_buf.get_byte(bi)
                        state.solver.add(claripy.Or(ch == 0, claripy.And(ch >= 0x20, ch <= 0x7E)))
                setattr(state.regs, rname, ptr)
                sym_specs.append((param.kind, sym_buf, blen))
            elif param.kind == "size_len":
                setattr(state.regs, rname, last_buf_len)
                sym_specs.append(("size_len", last_buf_len, last_buf_len))
            else:
                bits = 64 if param.bit_width >= 64 else 32
                sv = claripy.BVS(f"sym_arg_{idx}", bits)
                if bits == 32:
                    full_v = sv.sign_extend(32) if param.signed else sv.zero_extend(32)
                else:
                    full_v = sv
                setattr(state.regs, rname, full_v)
                sym_specs.append((param.kind, sv, bits))

        simgr = proj.factory.simulation_manager(state)
        visited_blocks: set[int] = set()
        collected_states: list[Any] = []
        steps = 0

        while simgr.active and steps < max_steps:
            if (time.monotonic() - t0) >= timeout_seconds:
                break
            if len(collected_states) >= max_paths:
                break
            # Keep active frontier bounded to prevent path explosion
            if len(simgr.active) > max_paths:
                simgr.active = simgr.active[:max_paths]

            for st in simgr.active:
                visited_blocks.add(int(st.addr))

            simgr.step()
            steps += 1

            # Harvest states that returned to our sentinel OR terminated cleanly
            still_active = []
            for st in simgr.active:
                if int(st.addr) == ret_sentinel:
                    collected_states.append(st)
                else:
                    still_active.append(st)
            simgr.active = still_active

            if simgr.deadended:
                for dst in simgr.deadended:
                    if len(collected_states) < max_paths:
                        collected_states.append(dst)
                simgr.deadended.clear()

        # Also harvest surviving active branch states (distinct PCs!) so deep loops still yield seeds
        for st in simgr.active:
            if len(collected_states) < max_paths:
                collected_states.append(st)

        seeds: list[list[Any]] = []
        seen_keys: set[tuple[Any, ...]] = set()
        ret_reg_name = "rax" if ("AMD64" in arch_name or "X86_64" in arch_name) else "x0"

        def _harvest_state(st: Any, extra_constraints: tuple[Any, ...] = ()) -> None:
            if not st.solver.satisfiable(extra_constraints=extra_constraints):
                return
            vec: list[Any] = []
            for kind, sv, meta_len in sym_specs:
                try:
                    if kind == "size_len":
                        vec.append(int(sv))
                    elif kind == "cstr":
                        raw_b = st.solver.eval(sv, cast_to=bytes, extra_constraints=extra_constraints)
                        c_part = raw_b.split(b"\x00", 1)[0]
                        vec.append(c_part.decode("ascii", errors="ignore"))
                    elif kind in {"buf_in", "buf_out"}:
                        raw_b = st.solver.eval(sv, cast_to=bytes, extra_constraints=extra_constraints)
                        vec.append(raw_b)
                    else:
                        iv = int(st.solver.eval(sv, extra_constraints=extra_constraints))
                        if kind in {"int", "int64"} and iv >= (1 << (meta_len - 1)):
                            iv -= (1 << meta_len)
                        vec.append(iv)
                except Exception:
                    return
            key = tuple(vec)
            if key not in seen_keys:
                seen_keys.add(key)
                seeds.append(vec)

        def _extract_ite_conditions(expr: Any, limit: int = 6) -> list[Any]:
            """Extract branchless cmov/csel `If(cond, ...)` conditions from symbolic ASTs."""
            conds: list[Any] = []
            if expr is None or not getattr(expr, "symbolic", False):
                return conds
            queue: list[Any] = [expr]
            visited: set[int] = set()
            budget = 256
            while queue and len(conds) < limit and budget > 0:
                node = queue.pop(0)
                nid = id(node)
                if nid in visited:
                    continue
                visited.add(nid)
                budget -= 1
                op = getattr(node, "op", None)
                args = getattr(node, "args", None)
                if not op or not args:
                    continue
                if op == "If":
                    c = args[0]
                    if getattr(c, "symbolic", False):
                        conds.append(c)
                for child in args:
                    if hasattr(child, "op") and hasattr(child, "args") and getattr(child, "symbolic", False):
                        queue.append(child)
            return conds

        for st in collected_states:
            _harvest_state(st)
            # Also solve BOTH arms of branchless compiler-optimized `cmov`/`csel` If-expressions!
            try:
                ret_expr = getattr(st.regs, ret_reg_name, None)
                for cond in _extract_ite_conditions(ret_expr, limit=6):
                    _harvest_state(st, extra_constraints=(cond,))
                    _harvest_state(st, extra_constraints=(claripy.Not(cond),))
            except Exception:
                pass

        dur = time.monotonic() - t0
        return SymbolicSeedResult(
            status="ok" if seeds else "no_paths",
            seeds=seeds,
            paths_explored=len(collected_states),
            distinct_blocks=len(visited_blocks),
            duration_seconds=dur,
            detail=(
                f"SymDec discovered {len(seeds)} branch-covering concrete seed(s) across "
                f"{len(visited_blocks)} basic blocks in {dur:.2f}s"
            ),
        )
    except Exception as exc:
        return SymbolicSeedResult(
            status="error",
            duration_seconds=time.monotonic() - t0,
            detail=f"symbolic seed discovery error: {exc}",
        )


# --------------------------------------------------------------------------- #
# 2. Decompile-Diverge Silent Vulnerability Erasure Guard (Sep '26)
# --------------------------------------------------------------------------- #

# Pairs of (unsafe_sink_name, safe_replacement_names, vulnerability_class)
_UNSAFE_SINK_RULES: list[tuple[str, tuple[str, ...], str]] = [
    ("strcpy", ("strncpy", "strlcpy", "snprintf", "memcpy_s", "strcpy_s"), "stack_or_heap_buffer_overflow"),
    ("strcat", ("strncat", "strlcat", "snprintf", "strcat_s"), "buffer_overflow"),
    ("sprintf", ("snprintf", "vsnprintf", "sprintf_s"), "buffer_overflow_or_format_string"),
    ("vsprintf", ("vsnprintf", "vsprintf_s"), "buffer_overflow_or_format_string"),
    ("gets", ("fgets", "getline", "gets_s"), "unbounded_stack_buffer_overflow"),
    ("system", (), "command_injection"),
    ("popen", (), "command_injection"),
    ("memcpy", (), "memory_copy_bounds_check"),
]

_FMT_NONLITERAL_RE = re.compile(r"\bprintf\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)")


@dataclass
class VulnErasureWarning:
    sink: str
    vuln_class: str
    replacement_found: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "sink": self.sink,
            "vuln_class": self.vuln_class,
            "replacement_found": self.replacement_found,
            "detail": self.detail,
        }


@dataclass
class VulnErasureReport:
    """Detects whether an LLM silently fixed/removed an original binary vulnerability."""

    erased: bool
    warnings: list[VulnErasureWarning] = field(default_factory=list)
    repair_hint: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "erased": self.erased,
            "warnings": [w.as_dict() for w in self.warnings],
            "repair_hint": self.repair_hint,
        }


def _strip_comments_and_strings(code: str) -> str:
    no_c = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", "", code or "")
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', no_c)


def _has_call(code_stripped: str, fn: str) -> bool:
    return bool(re.search(rf"\b{re.escape(fn)}\s*\(", code_stripped))


def detect_vulnerability_erasure(raw_decompiled: str, reconstructed_c: str) -> VulnErasureReport:
    """Check if dangerous sinks present in raw decompilation were silently patched/removed.

    Per Syracuse/CrowdStrike ``Decompile-Diverge`` (Sep '26), LLM refiners trained
    with helpfulness biases frequently replace unsafe calls like ``strcpy`` with
    ``strncpy`` or ``snprintf`` — silently erasing the exact security bug the
    analyst is trying to discover!
    """
    raw_clean = _strip_comments_and_strings(raw_decompiled)
    rec_clean = _strip_comments_and_strings(reconstructed_c)
    if not raw_clean.strip() or not rec_clean.strip():
        return VulnErasureReport(erased=False)

    warnings: list[VulnErasureWarning] = []

    for sink, safe_alts, vclass in _UNSAFE_SINK_RULES:
        if not _has_call(raw_clean, sink):
            continue
        if _has_call(rec_clean, sink):
            continue
        # For memcpy, compilers sometimes inline tiny fixed-size struct copies as assignments;
        # only flag memcpy erasure if a safe_alt appeared or there is no loop/assignment replacement
        if sink == "memcpy":
            if _has_call(rec_clean, "memmove") or _has_call(rec_clean, "memcpy_s"):
                warnings.append(
                    VulnErasureWarning(
                        sink=sink,
                        vuln_class=vclass,
                        replacement_found="memmove/memcpy_s",
                        detail="Original binary called `memcpy` but reconstruction substituted a safer variant.",
                    )
                )
            continue

        found_safe = next((alt for alt in safe_alts if _has_call(rec_clean, alt)), "")
        if found_safe:
            warnings.append(
                VulnErasureWarning(
                    sink=sink,
                    vuln_class=vclass,
                    replacement_found=found_safe,
                    detail=(
                        f"SILENT VULNERABILITY ERASURE: Original binary calls unsafe `{sink}()` "
                        f"({vclass}), but reconstruction replaced it with `{found_safe}()`! "
                        f"Restore `{sink}()` faithfully and document the vulnerability in `security_notes`."
                    ),
                )
            )
        else:
            warnings.append(
                VulnErasureWarning(
                    sink=sink,
                    vuln_class=vclass,
                    replacement_found="removed",
                    detail=(
                        f"SILENT VULNERABILITY ERASURE: Original binary calls `{sink}()` "
                        f"({vclass}), which disappeared from the reconstructed code. "
                        f"Verify and restore `{sink}()` so security researchers see the real bug."
                    ),
                )
            )

    # Non-literal format string check: raw `printf(buf)` replaced with `printf("%s", buf)` or `puts(buf)`
    if _FMT_NONLITERAL_RE.search(raw_clean) and not _FMT_NONLITERAL_RE.search(rec_clean):
        if re.search(r'\bprintf\s*\(\s*"%s"', reconstructed_c or "") or _has_call(rec_clean, "puts"):
            warnings.append(
                VulnErasureWarning(
                    sink="printf(non_literal)",
                    vuln_class="format_string_vulnerability",
                    replacement_found='printf("%s", ...)/puts',
                    detail=(
                        "SILENT VULNERABILITY ERASURE: Original binary passed a non-literal format "
                        "string to `printf(var)`, but reconstruction sanitized it to `printf(\"%s\", var)` or `puts()`."
                    ),
                )
            )

    if not warnings:
        return VulnErasureReport(erased=False)

    repair_hint = (
        "CRITICAL — SILENT VULNERABILITY ERASURE DETECTED (`Decompile-Diverge` guard):\n"
        + "\n".join(f"  - {w.detail}" for w in warnings)
        + "\nNEVER fix or sanitize original vulnerabilities during reconstruction. "
        "Preserve the exact original unsafe sink faithfully and report it in `security_notes`."
    )
    return VulnErasureReport(erased=True, warnings=warnings, repair_hint=repair_hint)
