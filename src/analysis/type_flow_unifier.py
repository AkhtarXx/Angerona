"""Interprocedural Type Flow Graph, Stack-Driven Struct Unification & BinStruct Module Clustering.

Synthesizes verified structural-recovery techniques from global RE labs:
  - **TypeForge** (IIE-CAS, IEEE S&P '25): Lightweight per-function Type Flow Graph
    (TFG) stitched interprocedurally across callsite argument/return edges.
  - **RecStruct** (Sichuan Univ., USENIX Security '26): **Stack-Driven Unification**
    (offset-stack-augmented union-find) merging nested/recursive composite struct
    layouts cleanly across function boundaries without OOM or SMT blowup.
  - **ReSym** (Purdue, ACM CCS '24) & **rev.ng DLA2** (Politecnico di Milano):
    Cross-function offset/type-width consistency reconciliation before LLM prompting.
  - **BinStruct** (NTU Singapore, ASE '25): Static + semantic affinity clustering
    recovering coherent `.c`/`.h` source modules (e.g., `crypto.c`, `auth.c`,
    `protocol.c`, `main.c`) instead of flat single-file dumps.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any


# --------------------------------------------------------------------------- #
# Type Width Normalization Table (Ghidra + IDA + standard C99 types)
# --------------------------------------------------------------------------- #

_TYPE_TO_C99: dict[str, tuple[str, int]] = {
    "bool": ("bool", 1),
    "_bool": ("bool", 1),
    "char": ("char", 1),
    "signed char": ("int8_t", 1),
    "unsigned char": ("uint8_t", 1),
    "byte": ("uint8_t", 1),
    "uchar": ("uint8_t", 1),
    "undefined": ("uint8_t", 1),
    "undefined1": ("uint8_t", 1),
    "int8_t": ("int8_t", 1),
    "uint8_t": ("uint8_t", 1),
    "__int8": ("int8_t", 1),
    "_byte": ("uint8_t", 1),
    "short": ("int16_t", 2),
    "unsigned short": ("uint16_t", 2),
    "ushort": ("uint16_t", 2),
    "undefined2": ("uint16_t", 2),
    "int16_t": ("int16_t", 2),
    "uint16_t": ("uint16_t", 2),
    "__int16": ("int16_t", 2),
    "_word": ("uint16_t", 2),
    "int": ("int32_t", 4),
    "unsigned int": ("uint32_t", 4),
    "uint": ("uint32_t", 4),
    "undefined4": ("uint32_t", 4),
    "int32_t": ("int32_t", 4),
    "uint32_t": ("uint32_t", 4),
    "__int32": ("int32_t", 4),
    "_dword": ("uint32_t", 4),
    "float": ("float", 4),
    "long": ("int64_t", 8),
    "unsigned long": ("uint64_t", 8),
    "ulong": ("uint64_t", 8),
    "long long": ("int64_t", 8),
    "longlong": ("int64_t", 8),
    "unsigned long long": ("uint64_t", 8),
    "ulonglong": ("uint64_t", 8),
    "undefined8": ("uint64_t", 8),
    "int64_t": ("int64_t", 8),
    "uint64_t": ("uint64_t", 8),
    "__int64": ("int64_t", 8),
    "_qword": ("uint64_t", 8),
    "size_t": ("size_t", 8),
    "double": ("double", 8),
    "void *": ("void *", 8),
    "char *": ("char *", 8),
}

# Patterns capturing Ghidra & IDA pointer+offset memory accesses:
# 1) *(type *)(base + 0x10)  or  *(type *)((char *)base + 0x10)
_PTR_DEREF_OFFSET_RE = re.compile(
    r"\*\s*\(\s*([A-Za-z_][A-Za-z0-9_\s]*?(?:\*\s*)?)\*\s*\)\s*"
    r"\(\s*(?:\(\s*[A-Za-z_][A-Za-z0-9_\s\*]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)\s*\)"
)
# 2) *(type *)(base)  (offset 0 dereference)
_PTR_DEREF_ZERO_RE = re.compile(
    r"\*\s*\(\s*([A-Za-z_][A-Za-z0-9_\s]*?(?:\*\s*)?)\*\s*\)\s*([A-Za-z_][A-Za-z0-9_]*)\b"
)
# 3) Nested pointer dereference: *(*(type **)(base + 0x10) + 0x8) or *(type *)(*(long *)(base + 0x10) + 0x8)
_NESTED_DEREF_RE = re.compile(
    r"\*\s*\(\s*([A-Za-z_][A-Za-z0-9_\s]*?)\*\s*\)\s*\(\s*"
    r"\*\s*\(\s*[A-Za-z_][A-Za-z0-9_\s\*]+\*\s*\)\s*"
    r"\(\s*(?:\(\s*[A-Za-z_][A-Za-z0-9_\s\*]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)\s*\)"
    r"\s*\+\s*(0x[0-9A-Fa-f]+|\d+)\s*\)"
)
# 4) Existing decompiler struct field access: base->field_0x10 or base->field_16
_ARROW_FIELD_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*->\s*([A-Za-z_][A-Za-z0-9_]*)"
)
# 5) Function signature parameter extractor
_FUNC_SIG_RE = re.compile(
    r"^\s*(?:[A-Za-z_][A-Za-z0-9_\s\*]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{",
    re.M | re.S,
)
# 6) Direct callsite extractor: callee(arg0, arg1, ...)
_CALLSITE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]{0,240})\)")

_SKIP_BASE_NAMES = frozenset({
    "in_FS_OFFSET", "in_GS_OFFSET", "NULL", "stdin", "stdout", "stderr",
    "if", "while", "for", "switch", "return", "sizeof",
})


def _normalize_c_type(
    raw_type: str,
    *,
    pointer_size: int = 8,
    binary_format: str = "elf",
) -> tuple[str, int]:
    cleaned = re.sub(r"\b(const|volatile|restrict|struct|enum)\b", "", raw_type or "").strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if cleaned.endswith("*"):
        base = cleaned[:-1].strip().lower()
        if base == "char":
            return ("char *", pointer_size)
        return ("void *", pointer_size)
    key = cleaned.lower()
    # LLP64 (Windows) keeps `long` at 32 bits even when pointers are 64-bit.
    if key in {"long", "unsigned long", "signed long", "ulong"}:
        width = 4 if binary_format == "pe" else pointer_size
        if key in {"unsigned long", "ulong"}:
            return ("uint32_t" if width == 4 else "uint64_t", width)
        return ("int32_t" if width == 4 else "int64_t", width)
    if key in {"long long", "unsigned long long", "longlong", "ulonglong"}:
        return ("uint64_t" if "unsigned" in key or key.startswith("u") else "int64_t", 8)
    if key == "size_t":
        return ("size_t", pointer_size)
    if key in _TYPE_TO_C99:
        c_type, width = _TYPE_TO_C99[key]
        if c_type.endswith("*") or c_type == "size_t":
            return (c_type, pointer_size)
        return (c_type, width)
    if "64" in key or "qword" in key:
        return ("uint64_t", 8)
    if "16" in key or "short" in key or "word" in key:
        return ("uint16_t", 2)
    if "8" in key or "char" in key or "byte" in key:
        return ("uint8_t", 1)
    return ("uint32_t", 4)


def _parse_int_offset(raw: str) -> int | None:
    try:
        v = int(raw, 0)
        if 0 <= v <= 0x10000:
            return v
    except ValueError:
        pass
    return None


@dataclass
class FieldAccess:
    offset_stack: tuple[int, ...]
    c_type: str
    width: int
    func_name: str
    field_hint: str = ""


@dataclass
class RecoveredField:
    offset: int
    c_type: str
    width: int
    name: str
    access_count: int = 1
    nested_struct: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "offset": hex(self.offset),
            "c_type": self.c_type,
            "width": self.width,
            "name": self.name,
            "access_count": self.access_count,
            "nested_struct": self.nested_struct,
        }


@dataclass
class RecoveredStruct:
    """Interprocedurally unified C composite struct candidate."""

    name: str
    total_size: int
    fields: list[RecoveredField] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    members: list[tuple[str, str]] = field(default_factory=list)  # (func_name, var_name)
    c_declaration: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "total_size": self.total_size,
            "fields": [f.as_dict() for f in self.fields],
            "functions": list(self.functions),
            "c_declaration": self.c_declaration,
        }


@dataclass
class TypeFlowRecoveryResult:
    """Output of project-wide TypeFlow Graph + Stack-Driven Struct Unification."""

    structs: list[RecoveredStruct] = field(default_factory=list)
    combined_header_block: str = ""
    function_hints: dict[str, list[str]] = field(default_factory=dict)
    interprocedural_edges: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "struct_count": len(self.structs),
            "interprocedural_edges": self.interprocedural_edges,
            "structs": [s.as_dict() for s in self.structs],
            "function_hints": dict(self.function_hints),
        }


class _UnionFind:
    """Disjoint-set structure for Stack-Driven Unification (`RecStruct`)."""

    def __init__(self) -> None:
        self.parent: dict[tuple[str, str], tuple[str, str]] = {}

    def find(self, x: tuple[str, str]) -> tuple[str, str]:
        if x not in self.parent:
            self.parent[x] = x
            return x
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: tuple[str, str], b: tuple[str, str]) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            # Deterministic lexical tie-break
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _extract_param_names(decomp: str) -> list[str]:
    m = _FUNC_SIG_RE.search(decomp or "")
    if not m:
        return []
    raw_params = m.group(2).strip()
    if not raw_params or raw_params == "void":
        return []
    names: list[str] = []
    for part in raw_params.split(","):
        toks = part.replace("*", " * ").split()
        if toks and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", toks[-1]):
            names.append(toks[-1])
        else:
            names.append(f"param_{len(names) + 1}")
    return names


def _render_struct_c(
    struct_name: str,
    fields: list[RecoveredField],
    *,
    pointer_size: int = 8,
) -> tuple[str, int]:
    """Emit clean, padded, valid C99 ``typedef struct`` preserving exact byte offsets."""
    lines = [f"typedef struct {struct_name} {{"]
    cursor = 0
    for f in sorted(fields, key=lambda x: x.offset):
        if f.offset > cursor:
            pad_len = f.offset - cursor
            lines.append(f"    uint8_t _pad_0x{cursor:x}[{pad_len}];")
            cursor = f.offset
        elif f.offset < cursor:
            # Overlapping access — document offset in comment and skip duplicate layout slot
            lines.append(f"    /* overlapping alias @ +0x{f.offset:x}: {f.c_type} {f.name} */")
            continue
        if f.nested_struct:
            lines.append(f"    struct {f.nested_struct} *{f.name}; /* @ +0x{f.offset:x} */")
            cursor = f.offset + pointer_size
        elif f.c_type.endswith("*"):
            lines.append(f"    {f.c_type}{f.name}; /* @ +0x{f.offset:x} */")
            cursor = f.offset + f.width
        else:
            lines.append(f"    {f.c_type} {f.name}; /* @ +0x{f.offset:x} */")
            cursor = f.offset + f.width
    lines.append(f"}} {struct_name};")
    return "\n".join(lines), cursor


def recover_project_structs(
    functions: list[dict[str, Any]],
    *,
    pointer_size: int = 8,
    binary_format: str = "elf",
) -> TypeFlowRecoveryResult:
    """Run interprocedural Type Flow Graph + Stack-Driven Unification across all functions.

    Extracts pointer+offset accesses from raw Ghidra/IDA decompilation, unifies
    pointer variables across callsite argument->parameter edges, reconciles nested
    offset stacks (`(outer_off, inner_off)`), and emits valid C99 ``typedef struct``
    declarations plus per-function LLM hints.
    """
    def _norm(raw_type: str) -> tuple[str, int]:
        return _normalize_c_type(
            raw_type, pointer_size=pointer_size, binary_format=binary_format
        )

    uf = _UnionFind()
    accesses_by_node: dict[tuple[str, str], list[FieldAccess]] = defaultdict(list)
    params_by_func: dict[str, list[str]] = {}
    func_names: set[str] = set()

    for f in functions:
        fname = str(f.get("name") or "").strip()
        if not fname:
            continue
        func_names.add(fname)
        decomp = str(f.get("decompiled") or f.get("decompilation") or "")
        params_by_func[fname] = _extract_param_names(decomp)

    # Pass 1: Extract intra-procedural pointer-offset & nested accesses
    inter_edges = 0
    for f in functions:
        fname = str(f.get("name") or "").strip()
        if not fname:
            continue
        decomp = str(f.get("decompiled") or f.get("decompilation") or "")
        if not decomp:
            continue

        # Nested pointer dereferences: *(*(T**)(base + o1) + o2)
        for m in _NESTED_DEREF_RE.finditer(decomp):
            c_type, width = _norm(m.group(1))
            base = m.group(2)
            o1 = _parse_int_offset(m.group(3))
            o2 = _parse_int_offset(m.group(4))
            if base in _SKIP_BASE_NAMES or o1 is None or o2 is None:
                continue
            node = (fname, base)
            uf.find(node)
            accesses_by_node[node].append(FieldAccess((o1, o2), c_type, width, fname))

        # Direct base + offset dereferences: *(T*)(base + off)
        for m in _PTR_DEREF_OFFSET_RE.finditer(decomp):
            c_type, width = _norm(m.group(1))
            base = m.group(2)
            off = _parse_int_offset(m.group(3))
            if base in _SKIP_BASE_NAMES or off is None:
                continue
            node = (fname, base)
            uf.find(node)
            accesses_by_node[node].append(FieldAccess((off,), c_type, width, fname))

        # Offset-0 dereferences: *(T*)base
        for m in _PTR_DEREF_ZERO_RE.finditer(decomp):
            c_type, width = _norm(m.group(1))
            base = m.group(2)
            if base in _SKIP_BASE_NAMES:
                continue
            node = (fname, base)
            uf.find(node)
            accesses_by_node[node].append(FieldAccess((0,), c_type, width, fname))

        # Existing decompiler struct arrows: base->field_0x10
        for m in _ARROW_FIELD_RE.finditer(decomp):
            base, fld = m.group(1), m.group(2)
            if base in _SKIP_BASE_NAMES:
                continue
            m_off = re.search(r"0x([0-9A-Fa-f]+)$|_([0-9A-Fa-f]+)$", fld)
            if m_off:
                hx = m_off.group(1) or m_off.group(2)
                off = _parse_int_offset("0x" + hx)
                if off is not None:
                    node = (fname, base)
                    uf.find(node)
                    accesses_by_node[node].append(FieldAccess((off,), "void *", pointer_size, fname, field_hint=fld))

        # Pass 2: Interprocedural callsite argument -> callee parameter stitching
        for m in _CALLSITE_RE.finditer(decomp):
            callee = m.group(1)
            if callee not in func_names or callee == fname:
                continue
            callee_params = params_by_func.get(callee) or []
            if not callee_params:
                continue
            raw_args = [a.strip() for a in m.group(2).split(",") if a.strip()]
            for arg_idx, raw_arg in enumerate(raw_args):
                if arg_idx >= len(callee_params):
                    break
                # Match simple identifier or &identifier or (cast)identifier
                m_id = re.match(r"^(?:\([^)]*\)\s*)?&?\s*([A-Za-z_][A-Za-z0-9_]*)$", raw_arg)
                if not m_id:
                    continue
                arg_var = m_id.group(1)
                if arg_var in _SKIP_BASE_NAMES:
                    continue
                caller_node = (fname, arg_var)
                callee_node = (callee, callee_params[arg_idx])
                if caller_node in accesses_by_node or callee_node in accesses_by_node:
                    uf.union(caller_node, callee_node)
                    inter_edges += 1

    # Pass 3: Aggregate unified equivalence classes & Stack-Driven nested unification
    groups: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for node in accesses_by_node:
        groups[uf.find(node)].append(node)

    recovered_structs: list[RecoveredStruct] = []
    nested_structs: list[RecoveredStruct] = []
    fn_hints: dict[str, list[str]] = defaultdict(list)
    struct_idx = 0

    for root in sorted(groups.keys()):
        members = sorted(groups[root])
        all_acc: list[FieldAccess] = []
        for node in members:
            all_acc.extend(accesses_by_node[node])

        top_offsets: dict[int, list[FieldAccess]] = defaultdict(list)
        nested_by_outer: dict[int, list[FieldAccess]] = defaultdict(list)
        for acc in all_acc:
            if len(acc.offset_stack) == 1:
                top_offsets[acc.offset_stack[0]].append(acc)
            elif len(acc.offset_stack) >= 2:
                outer_off = acc.offset_stack[0]
                nested_by_outer[outer_off].append(acc)
                top_offsets[outer_off].append(FieldAccess((outer_off,), "void *", pointer_size, acc.func_name))

        distinct_offs = set(top_offsets.keys())
        # High-precision filter: require >=2 distinct offsets OR a non-zero offset >= 4
        # (prevents turning simple `char *s` or `*out_val` scalar pointers into fake structs!)
        if len(distinct_offs) < 2 and not any(o >= 4 for o in distinct_offs):
            continue

        struct_idx += 1
        sname = f"RecoveredStruct_{struct_idx}"
        fields: list[RecoveredField] = []

        for off in sorted(distinct_offs):
            accs = top_offsets[off]
            nested_name: str | None = None
            if off in nested_by_outer:
                nested_name = f"{sname}_Sub_0x{off:x}"
                sub_fields: list[RecoveredField] = []
                sub_by_off: dict[int, list[FieldAccess]] = defaultdict(list)
                for nacc in nested_by_outer[off]:
                    sub_by_off[nacc.offset_stack[1]].append(nacc)
                for soff in sorted(sub_by_off.keys()):
                    saccs = sub_by_off[soff]
                    best_type, best_w = Counter((a.c_type, a.width) for a in saccs).most_common(1)[0][0]
                    sub_fields.append(
                        RecoveredField(
                            offset=soff,
                            c_type=best_type,
                            width=best_w,
                            name=f"field_0x{soff:x}",
                            access_count=len(saccs),
                        )
                    )
                sub_decl, sub_sz = _render_struct_c(
                    nested_name, sub_fields, pointer_size=pointer_size
                )
                nested_structs.append(
                    RecoveredStruct(
                        name=nested_name,
                        total_size=sub_sz,
                        fields=sub_fields,
                        functions=sorted({a.func_name for a in nested_by_outer[off]}),
                        c_declaration=sub_decl,
                    )
                )

            best_type, best_w = Counter((a.c_type, a.width) for a in accs).most_common(1)[0][0]
            hinted = next((a.field_hint for a in accs if a.field_hint), "")
            fname_fld = hinted if (hinted and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", hinted)) else f"field_0x{off:x}"
            fields.append(
                RecoveredField(
                    offset=off,
                    c_type="void *" if nested_name else best_type,
                    width=pointer_size if nested_name else best_w,
                    name=fname_fld,
                    access_count=len(accs),
                    nested_struct=nested_name,
                )
            )

        c_decl, total_sz = _render_struct_c(
            sname, fields, pointer_size=pointer_size
        )
        involved_funcs = sorted({fn for fn, _ in members})
        rec_s = RecoveredStruct(
            name=sname,
            total_size=total_sz,
            fields=fields,
            functions=involved_funcs,
            members=members,
            c_declaration=c_decl,
        )
        recovered_structs.append(rec_s)

        field_summary = ", ".join(f"+0x{fl.offset:x}:{fl.c_type}" for fl in fields[:8])
        for fn, var in members:
            fn_hints[fn].append(f"`{var}` appears to point to `{sname}` ({field_summary})")

    # Emit nested child structs first so parent structs reference defined types cleanly
    ordered_structs = nested_structs + recovered_structs
    combined_header = "\n\n".join(s.c_declaration for s in ordered_structs if s.c_declaration)

    return TypeFlowRecoveryResult(
        structs=ordered_structs,
        combined_header_block=combined_header,
        function_hints=dict(fn_hints),
        interprocedural_edges=inter_edges,
    )


# --------------------------------------------------------------------------- #
# BinStruct-Style Semantic Module Clustering (NTU Singapore, ASE '25)
# --------------------------------------------------------------------------- #

_DOMAIN_BUCKETS: list[tuple[str, tuple[str, ...]]] = [
    ("crypto", ("crypt", "cipher", "aes", "rc4", "chacha", "xor", "hash", "fnv", "crc", "hmac", "sha", "md5", "digest", "key", "mac", "sign", "encrypt", "decrypt")),
    ("auth", ("auth", "login", "pass", "pwd", "token", "session", "user", "admin", "cred", "perm", "role", "verify_user", "check_pass")),
    ("protocol", ("proto", "packet", "pkt", "frame", "parse", "vm", "opcode", "insn", "cmd", "command", "dispatch", "handler", "msg", "header", "decode", "encode", "serial")),
    ("net", ("sock", "http", "tcp", "udp", "net", "client", "server", "recv", "send", "url", "dns", "tls", "ssl")),
    ("io", ("file", "read_", "write_", "load_", "save_", "config", "log_", "dump", "print_")),
]


def _score_domain(fn_info: dict[str, Any]) -> tuple[str | None, int]:
    text = " ".join([
        str(fn_info.get("clean_name") or ""),
        str(fn_info.get("summary") or ""),
        " ".join(str(s) for s in (fn_info.get("strings") or [])[:10]),
    ]).lower()
    best_domain: str | None = None
    best_hits = 0
    for domain, keywords in _DOMAIN_BUCKETS:
        hits = sum(1 for kw in keywords if kw in text)
        if hits > best_hits:
            best_hits = hits
            best_domain = domain
    return (best_domain, best_hits) if best_hits > 0 else (None, 0)


def cluster_functions_into_modules(
    functions: list[Any],
    *,
    typeflow: TypeFlowRecoveryResult | None = None,
) -> list[tuple[str, list[Any]]]:
    """Group reconstructed functions into coherent C source modules (`BinStruct`, ASE '25).

    Uses call-graph locality, shared recovered structs, and semantic domain
    signals (`crypto.c`, `auth.c`, `protocol.c`, `net.c`, `io.c`, `helpers.c`,
    `core.c`, `main.c`) while preserving clean small-project ergonomics.
    """
    if not functions:
        return []

    main_funcs = [f for f in functions if getattr(f, "is_main", False)]
    non_main = [f for f in functions if not getattr(f, "is_main", False)]

    if not non_main:
        return [("main.c", main_funcs)]

    # For very tiny binaries (<= 2 non-main functions), keep simple clean layout
    if len(non_main) <= 2:
        groups: list[tuple[str, list[Any]]] = [("helpers.c", non_main)]
        if main_funcs:
            groups.append(("main.c", main_funcs))
        return groups

    # Build struct-sharing map: orig_name -> set[struct_name]
    structs_by_orig: dict[str, set[str]] = defaultdict(set)
    if typeflow is not None:
        for st in typeflow.structs:
            for fn_name in st.functions:
                structs_by_orig[fn_name].add(st.name)

    orig_to_fn = {getattr(f, "original_name", ""): f for f in non_main}
    non_main_origs = set(orig_to_fn.keys())

    # Initial domain assignment from semantic name/summary/strings
    label_of: dict[str, str | None] = {}
    for f in non_main:
        orig = getattr(f, "original_name", "")
        dom, _hits = _score_domain({
            "clean_name": getattr(f, "clean_name", ""),
            "summary": getattr(f, "summary", ""),
            "strings": getattr(f, "strings", []),
        })
        label_of[orig] = dom

    # Propagate labels 1 hop across strong call-graph / shared-struct affinity for unlabeled helpers
    adj: dict[str, Counter[str]] = defaultdict(Counter)
    for f in non_main:
        u = getattr(f, "original_name", "")
        for c in (getattr(f, "callees", None) or []):
            if c in non_main_origs and c != u:
                adj[u][c] += 3
                adj[c][u] += 2
        for other in non_main:
            v = getattr(other, "original_name", "")
            if v <= u:
                continue
            shared = structs_by_orig.get(u, set()) & structs_by_orig.get(v, set())
            if shared:
                adj[u][v] += 2 * len(shared)
                adj[v][u] += 2 * len(shared)

    for u in sorted(non_main_origs):
        if label_of[u] is not None:
            continue
        votes: Counter[str] = Counter()
        for nb, w in adj[u].items():
            if label_of.get(nb):
                votes[label_of[nb]] += w  # type: ignore[index]
        if votes:
            label_of[u] = votes.most_common(1)[0][0]

    # Collect domain buckets; unlabeled functions split cleanly into helpers.c vs core.c
    buckets: dict[str, list[Any]] = defaultdict(list)
    for f in non_main:
        orig = getattr(f, "original_name", "")
        dom = label_of.get(orig)
        if dom:
            buckets[f"{dom}.c"].append(f)
        else:
            has_internal_callee = bool(set(getattr(f, "callees", None) or []) & non_main_origs)
            buckets["core.c" if has_internal_callee else "helpers.c"].append(f)

    # Order modules predictably: domain modules (sorted) -> helpers.c -> core.c -> main.c
    ordered_groups: list[tuple[str, list[Any]]] = []
    for k in sorted(buckets.keys()):
        if k not in {"helpers.c", "core.c"}:
            ordered_groups.append((k, buckets[k]))
    if "helpers.c" in buckets:
        ordered_groups.append(("helpers.c", buckets["helpers.c"]))
    if "core.c" in buckets:
        ordered_groups.append(("core.c", buckets["core.c"]))
    if main_funcs:
        ordered_groups.append(("main.c", main_funcs))
    return ordered_groups
