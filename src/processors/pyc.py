"""CPython .pyc bytecode processor, non-executing marshal_lite reader, and Python lifter.

Supports CPython 3.7 through 3.13 without ever calling ``marshal.loads()`` or
executing a single byte of untrusted target bytecode:

1. ``read_marshal`` / ``read_pyc_code_object``: clean-room, bounded, non-executing
   parser for CPython marshal streams (v0–v4) including ``FLAG_REF`` / ``TYPE_REF``
   back-references and version-specific ``TYPE_CODE`` layouts (3.7, 3.8–3.10,
   3.11–3.13).
2. Cross-version CPython 3.7–3.13 bytecode disassembler with real opcode tables,
   ``EXTENDED_ARG`` accumulation, per-version jump target decoding, and 3.11–3.13
   inline ``CACHE`` handling.
3. Structured clean-Python pseudocode emitter (``disassemble_pyc_to_clean_python``)
   lifting expressions, imports, loops, conditionals, comprehensions, calls, and
   nested function/class definitions into readable Python logic.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.processors.base import Instruction, ProcessorModule


# --------------------------------------------------------------------------- #
# 1. CPython .pyc Magic Numbers & Version Classification
# --------------------------------------------------------------------------- #

@dataclass
class PycVersion:
    magic: bytes
    tag: str


# Real CPython .pyc 4-byte magics (importlib._bootstrap_external.MAGIC_NUMBER).
# Layout: uint16 little-endian magic number + b"\r\n".
PYC_MAGICS: dict[bytes, str] = {
    b"\x42\x0d\x0d\x0a": "pyc-37",    # CPython 3.7 (3394)
    b"\x55\x0d\x0d\x0a": "pyc-38",    # CPython 3.8 (3413)
    b"\x61\x0d\x0d\x0a": "pyc-39",    # CPython 3.9 (3425)
    b"\x6f\x0d\x0d\x0a": "pyc-310",   # CPython 3.10 (3439)
    b"\xa7\x0d\x0d\x0a": "pyc-311",   # CPython 3.11 (3495)
    b"\xcb\x0d\x0d\x0a": "pyc-312",   # CPython 3.12 (3531)
    b"\xf3\x0d\x0d\x0a": "pyc-313",   # CPython 3.13 (3571)
    b"\x2b\x0e\x0d\x0a": "pyc-314",   # CPython 3.14 (3607)
}


def magic_to_version_info(magic_bytes: bytes) -> tuple[tuple[int, int], str, int]:
    """Map a 4-byte .pyc magic header to ``((major, minor), tag, magic_int)``."""
    if len(magic_bytes) < 2:
        return (3, 11), "pyc-311", 0
    magic_int = struct.unpack_from("<H", magic_bytes, 0)[0]
    if magic_int < 3400:
        return (3, 7), "pyc-37", magic_int
    if magic_int < 3420:
        return (3, 8), "pyc-38", magic_int
    if magic_int < 3430:
        return (3, 9), "pyc-39", magic_int
    if magic_int < 3450:
        return (3, 10), "pyc-310", magic_int
    if magic_int < 3500:
        return (3, 11), "pyc-311", magic_int
    if magic_int < 3550:
        return (3, 12), "pyc-312", magic_int
    if magic_int < 3600:
        return (3, 13), "pyc-313", magic_int
    return (3, 14), "pyc-314", magic_int


def _version_tuple_from_tag(version: str | tuple[int, int] | None) -> tuple[int, int]:
    if isinstance(version, tuple) and len(version) == 2:
        return int(version[0]), int(version[1])
    if isinstance(version, str) and version:
        v = version.lower().replace("pyc-", "").strip()
        if "." in v:
            parts = v.split(".", 1)
            try:
                return int(parts[0]), int(parts[1])
            except ValueError:
                pass
        if v.startswith("3") and v[1:].isdigit():
            return 3, int(v[1:])
    return (3, 11)


# --------------------------------------------------------------------------- #
# 2. Clean-Room Non-Executing Marshal-Lite Reader (CPython 3.7–3.13)
# --------------------------------------------------------------------------- #

class MarshalError(ValueError):
    """Raised when a marshal stream is malformed, truncated, or exceeds safety caps."""


_MARSHAL_NULL = object()
_MAX_MARSHAL_DEPTH = 64
_MAX_MARSHAL_OBJECTS = 250_000
_MAX_MARSHAL_COLLECTION = 100_000
_MAX_MARSHAL_BYTES = 16 * 1024 * 1024

CO_VARARGS = 0x04
CO_VARKEYWORDS = 0x08
CO_FAST_LOCAL = 0x20
CO_FAST_CELL = 0x40
CO_FAST_FREE = 0x80


@dataclass
class MarshalCodeObject:
    """Safe pure-Python representation of a marshaled CPython ``code`` object."""

    argcount: int = 0
    posonlyargcount: int = 0
    kwonlyargcount: int = 0
    nlocals: int = 0
    stacksize: int = 0
    flags: int = 0
    code: bytes = b""
    consts: tuple[Any, ...] = ()
    names: tuple[str, ...] = ()
    varnames: tuple[str, ...] = ()
    freevars: tuple[str, ...] = ()
    cellvars: tuple[str, ...] = ()
    localsplusnames: tuple[str, ...] = ()
    localspluskinds: bytes = b""
    filename: str = ""
    name: str = ""
    qualname: str = ""
    firstlineno: int = 0
    lnotab: bytes = b""
    exceptiontable: bytes = b""
    python_version: tuple[int, int] = (3, 11)

    @property
    def fast_names(self) -> tuple[str, ...]:
        """Unified local/cell/free slot table used by LOAD_FAST/LOAD_DEREF."""
        if self.localsplusnames:
            return self.localsplusnames
        return self.varnames + self.cellvars + self.freevars

    def signature_args(self) -> list[str]:
        """Reconstruct a readable parameter list from code metadata."""
        names = self.varnames or self.localsplusnames
        args: list[str] = []
        idx = 0
        for _ in range(self.posonlyargcount):
            args.append(names[idx] if idx < len(names) else f"arg{idx}")
            idx += 1
        if self.posonlyargcount > 0:
            args.append("/")
        for _ in range(max(0, self.argcount - self.posonlyargcount)):
            args.append(names[idx] if idx < len(names) else f"arg{idx}")
            idx += 1
        has_varargs = bool(self.flags & CO_VARARGS)
        has_varkw = bool(self.flags & CO_VARKEYWORDS)
        vararg_idx = self.argcount + self.kwonlyargcount
        if has_varargs:
            vname = names[vararg_idx] if vararg_idx < len(names) else "args"
            args.append(f"*{vname}")
        elif self.kwonlyargcount > 0:
            args.append("*")
        for _ in range(self.kwonlyargcount):
            args.append(names[idx] if idx < len(names) else f"kw{idx}")
            idx += 1
        if has_varkw:
            kw_idx = vararg_idx + (1 if has_varargs else 0)
            kname = names[kw_idx] if kw_idx < len(names) else "kwargs"
            args.append(f"**{kname}")
        return args


class _MarshalReader:
    """Bounded, non-executing recursive parser for CPython marshal v0–v4."""

    def __init__(self, data: bytes, python_version: tuple[int, int] = (3, 11)) -> None:
        self.data = data
        self.pos = 0
        self.length = len(data)
        self.python_version = python_version
        self.refs: list[Any] = []
        self.object_count = 0

    def _read_bytes(self, n: int) -> bytes:
        if n < 0 or n > _MAX_MARSHAL_BYTES or self.pos + n > self.length:
            raise MarshalError(f"truncated or oversized read of {n} bytes at {self.pos}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def _read_byte(self) -> int:
        if self.pos >= self.length:
            raise MarshalError(f"unexpected EOF at {self.pos}")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def _read_int32(self) -> int:
        return struct.unpack("<i", self._read_bytes(4))[0]

    def _read_uint32(self) -> int:
        return struct.unpack("<I", self._read_bytes(4))[0]

    def _read_int64(self) -> int:
        return struct.unpack("<q", self._read_bytes(8))[0]

    def read_object(self, depth: int = 0) -> Any:
        if depth > _MAX_MARSHAL_DEPTH:
            raise MarshalError("marshal nesting depth exceeded")
        self.object_count += 1
        if self.object_count > _MAX_MARSHAL_OBJECTS:
            raise MarshalError("marshal object count budget exceeded")

        code = self._read_byte()
        flag = bool(code & 0x80)
        tag = chr(code & 0x7F)

        if tag == "0":
            return _MARSHAL_NULL
        if tag == "N":
            return None
        if tag == "F":
            return False
        if tag == "T":
            return True
        if tag == "S":
            return StopIteration
        if tag == ".":
            return ...

        # Types that reserve their ref slot AFTER reading their atomic value
        if tag == "i":
            val = self._read_int32()
            if flag:
                self.refs.append(val)
            return val
        if tag == "I":
            val = self._read_int64()
            if flag:
                self.refs.append(val)
            return val
        if tag == "l":
            n = self._read_int32()
            size = abs(n)
            if size > 10_000:
                raise MarshalError(f"oversized long digit count: {size}")
            total = 0
            for i in range(size):
                digit = struct.unpack("<H", self._read_bytes(2))[0]
                total |= digit << (15 * i)
            val = -total if n < 0 else total
            if flag:
                self.refs.append(val)
            return val
        if tag == "f":
            ln = self._read_byte()
            raw = self._read_bytes(ln).decode("ascii", errors="replace")
            val = float(raw)
            if flag:
                self.refs.append(val)
            return val
        if tag == "g":
            val = struct.unpack("<d", self._read_bytes(8))[0]
            if flag:
                self.refs.append(val)
            return val
        if tag == "x":
            rlen = self._read_byte()
            r = float(self._read_bytes(rlen).decode("ascii", errors="replace"))
            ilen = self._read_byte()
            im = float(self._read_bytes(ilen).decode("ascii", errors="replace"))
            val = complex(r, im)
            if flag:
                self.refs.append(val)
            return val
        if tag == "y":
            r, im = struct.unpack("<dd", self._read_bytes(16))
            val = complex(r, im)
            if flag:
                self.refs.append(val)
            return val
        if tag == "s":
            ln = self._read_uint32()
            val = self._read_bytes(ln)
            if flag:
                self.refs.append(val)
            return val
        if tag in ("t", "u", "a", "A"):
            ln = self._read_uint32()
            raw = self._read_bytes(ln)
            val = raw.decode("utf-8", errors="surrogatepass")
            if flag:
                self.refs.append(val)
            return val
        if tag in ("z", "Z"):
            ln = self._read_byte()
            raw = self._read_bytes(ln)
            val = raw.decode("ascii", errors="replace")
            if flag:
                self.refs.append(val)
            return val
        if tag == "r":
            ref_idx = self._read_uint32()
            if ref_idx >= len(self.refs):
                raise MarshalError(f"invalid TYPE_REF index {ref_idx} (refs={len(self.refs)})")
            return self.refs[ref_idx]

        # Container & code types reserve their reference slot BEFORE parsing children!
        ref_slot: int | None = None
        if flag:
            ref_slot = len(self.refs)
            self.refs.append(None)

        if tag in ("(", ")"):
            n = self._read_byte() if tag == ")" else self._read_uint32()
            if n > _MAX_MARSHAL_COLLECTION:
                raise MarshalError(f"oversized tuple: {n}")
            items = tuple(self.read_object(depth + 1) for _ in range(n))
            if ref_slot is not None:
                self.refs[ref_slot] = items
            return items

        if tag == "[":
            n = self._read_uint32()
            if n > _MAX_MARSHAL_COLLECTION:
                raise MarshalError(f"oversized list: {n}")
            items = [self.read_object(depth + 1) for _ in range(n)]
            if ref_slot is not None:
                self.refs[ref_slot] = items
            return items

        if tag == "{":
            mapping: dict[Any, Any] = {}
            if ref_slot is not None:
                self.refs[ref_slot] = mapping
            count = 0
            while count < _MAX_MARSHAL_COLLECTION:
                k = self.read_object(depth + 1)
                if k is _MARSHAL_NULL:
                    break
                v = self.read_object(depth + 1)
                try:
                    mapping[k] = v
                except TypeError:
                    mapping[repr(k)] = v
                count += 1
            return mapping

        if tag in ("<", ">"):
            n = self._read_uint32()
            if n > _MAX_MARSHAL_COLLECTION:
                raise MarshalError(f"oversized set: {n}")
            elems = [self.read_object(depth + 1) for _ in range(n)]
            try:
                val = frozenset(elems)
            except TypeError:
                val = tuple(elems)
            if ref_slot is not None:
                self.refs[ref_slot] = val
            return val

        if tag == "c":
            co = self._read_code_object(depth + 1, ref_slot)
            return co

        raise MarshalError(f"unsupported marshal type tag 0x{code:02x} ({tag!r}) at {self.pos - 1}")

    def _read_code_object(self, depth: int, ref_slot: int | None) -> MarshalCodeObject:
        ver = self.python_version
        co = MarshalCodeObject(python_version=ver)
        if ref_slot is not None:
            self.refs[ref_slot] = co

        if ver >= (3, 11):
            co.argcount = self._read_int32()
            co.posonlyargcount = self._read_int32()
            co.kwonlyargcount = self._read_int32()
            co.stacksize = self._read_int32()
            co.flags = self._read_int32()
            code_obj = self.read_object(depth)
            co.code = code_obj if isinstance(code_obj, bytes) else b""
            consts = self.read_object(depth)
            co.consts = tuple(consts) if isinstance(consts, (tuple, list)) else ()
            names = self.read_object(depth)
            co.names = tuple(str(x) for x in names) if isinstance(names, (tuple, list)) else ()
            lpn = self.read_object(depth)
            co.localsplusnames = tuple(str(x) for x in lpn) if isinstance(lpn, (tuple, list)) else ()
            lpk = self.read_object(depth)
            co.localspluskinds = lpk if isinstance(lpk, bytes) else b""
            # Derive varnames / cellvars / freevars from localspluskinds
            varnames: list[str] = []
            cellvars: list[str] = []
            freevars: list[str] = []
            for idx, lname in enumerate(co.localsplusnames):
                kind = co.localspluskinds[idx] if idx < len(co.localspluskinds) else CO_FAST_LOCAL
                if kind & CO_FAST_LOCAL:
                    varnames.append(lname)
                if kind & CO_FAST_CELL:
                    cellvars.append(lname)
                elif kind & CO_FAST_FREE:
                    freevars.append(lname)
            co.varnames = tuple(varnames)
            co.cellvars = tuple(cellvars)
            co.freevars = tuple(freevars)
            co.nlocals = len(varnames)
            fn = self.read_object(depth)
            co.filename = str(fn) if fn is not None else ""
            nm = self.read_object(depth)
            co.name = str(nm) if nm is not None else ""
            qn = self.read_object(depth)
            co.qualname = str(qn) if qn is not None else co.name
            co.firstlineno = self._read_int32()
            lt = self.read_object(depth)
            co.lnotab = lt if isinstance(lt, bytes) else b""
            et = self.read_object(depth)
            co.exceptiontable = et if isinstance(et, bytes) else b""
            return co

        # CPython 3.8–3.10 has posonlyargcount; CPython 3.7 does not
        co.argcount = self._read_int32()
        if ver >= (3, 8):
            co.posonlyargcount = self._read_int32()
        co.kwonlyargcount = self._read_int32()
        co.nlocals = self._read_int32()
        co.stacksize = self._read_int32()
        co.flags = self._read_int32()
        code_obj = self.read_object(depth)
        co.code = code_obj if isinstance(code_obj, bytes) else b""
        consts = self.read_object(depth)
        co.consts = tuple(consts) if isinstance(consts, (tuple, list)) else ()
        names = self.read_object(depth)
        co.names = tuple(str(x) for x in names) if isinstance(names, (tuple, list)) else ()
        varnames_raw = self.read_object(depth)
        co.varnames = tuple(str(x) for x in varnames_raw) if isinstance(varnames_raw, (tuple, list)) else ()
        freevars_raw = self.read_object(depth)
        co.freevars = tuple(str(x) for x in freevars_raw) if isinstance(freevars_raw, (tuple, list)) else ()
        cellvars_raw = self.read_object(depth)
        co.cellvars = tuple(str(x) for x in cellvars_raw) if isinstance(cellvars_raw, (tuple, list)) else ()
        fn = self.read_object(depth)
        co.filename = str(fn) if fn is not None else ""
        nm = self.read_object(depth)
        co.name = str(nm) if nm is not None else ""
        co.qualname = co.name
        co.firstlineno = self._read_int32()
        lt = self.read_object(depth)
        co.lnotab = lt if isinstance(lt, bytes) else b""
        return co


def read_marshal(data: bytes, *, python_version: tuple[int, int] | str = (3, 11)) -> Any:
    """Safely deserialize a CPython marshal byte stream without calling ``marshal.loads``."""
    ver = _version_tuple_from_tag(python_version)
    reader = _MarshalReader(data, python_version=ver)
    return reader.read_object()


def read_pyc_code_object(data: bytes) -> tuple[MarshalCodeObject, dict[str, Any]]:
    """Parse a full ``.pyc`` file (header + marshaled root code object) safely.

    Returns ``(code_obj, header_meta)``. Never calls CPython's ``marshal.loads``.
    """
    if len(data) < 17:
        raise MarshalError("file too short to be a valid .pyc")
    magic = data[:4]
    ver, tag, magic_int = magic_to_version_info(magic)
    # CPython 3.7+ uses a 16-byte header (magic[4], bitfield[4], mtime/hash[4], size/hash[4]).
    # CPython 3.3–3.6 used a 12-byte header.
    header_size = 16 if magic_int >= 3390 else 12
    flags = struct.unpack_from("<I", data, 4)[0] if header_size == 16 else 0
    obj = read_marshal(data[header_size:], python_version=ver)
    if not isinstance(obj, MarshalCodeObject):
        raise MarshalError(f"expected root code object in .pyc, got {type(obj).__name__}")
    meta = {
        "python_version": f"{ver[0]}.{ver[1]}",
        "version_tuple": ver,
        "version_tag": tag,
        "magic_hex": magic.hex(),
        "magic_number": magic_int,
        "header_size": header_size,
        "bitfield": flags,
    }
    return obj, meta


# --------------------------------------------------------------------------- #
# 3. Real Cross-Version CPython Opcode Tables (3.7 – 3.13)
# --------------------------------------------------------------------------- #

_OP_37: dict[int, str] = {
    1: "POP_TOP", 2: "ROT_TWO", 3: "ROT_THREE", 4: "DUP_TOP", 5: "DUP_TOP_TWO",
    9: "NOP", 10: "UNARY_POSITIVE", 11: "UNARY_NEGATIVE", 12: "UNARY_NOT",
    15: "UNARY_INVERT", 16: "BINARY_MATRIX_MULTIPLY", 17: "INPLACE_MATRIX_MULTIPLY",
    19: "BINARY_POWER", 20: "BINARY_MULTIPLY", 22: "BINARY_MODULO",
    23: "BINARY_ADD", 24: "BINARY_SUBTRACT", 25: "BINARY_SUBSCR",
    26: "BINARY_FLOOR_DIVIDE", 27: "BINARY_TRUE_DIVIDE", 28: "INPLACE_FLOOR_DIVIDE",
    29: "INPLACE_TRUE_DIVIDE", 50: "GET_AITER", 51: "GET_ANEXT", 52: "BEFORE_ASYNC_WITH",
    55: "INPLACE_ADD", 56: "INPLACE_SUBTRACT", 57: "INPLACE_MULTIPLY",
    59: "INPLACE_MODULO", 60: "STORE_SUBSCR", 61: "DELETE_SUBSCR",
    62: "BINARY_LSHIFT", 63: "BINARY_RSHIFT", 64: "BINARY_AND", 65: "BINARY_XOR",
    66: "BINARY_OR", 67: "INPLACE_POWER", 68: "GET_ITER", 69: "GET_YIELD_FROM_ITER",
    70: "PRINT_EXPR", 71: "LOAD_BUILD_CLASS", 72: "YIELD_FROM", 73: "GET_AWAITABLE",
    75: "INPLACE_LSHIFT", 76: "INPLACE_RSHIFT", 77: "INPLACE_AND", 78: "INPLACE_XOR",
    79: "INPLACE_OR", 80: "BREAK_LOOP", 81: "WITH_CLEANUP_START", 82: "WITH_CLEANUP_FINISH",
    83: "RETURN_VALUE", 84: "IMPORT_STAR", 85: "SETUP_ANNOTATIONS", 86: "YIELD_VALUE",
    87: "POP_BLOCK", 88: "END_FINALLY", 89: "POP_EXCEPT",
    90: "STORE_NAME", 91: "DELETE_NAME", 92: "UNPACK_SEQUENCE", 93: "FOR_ITER",
    94: "UNPACK_EX", 95: "STORE_ATTR", 96: "DELETE_ATTR", 97: "STORE_GLOBAL",
    98: "DELETE_GLOBAL", 100: "LOAD_CONST", 101: "LOAD_NAME", 102: "BUILD_TUPLE",
    103: "BUILD_LIST", 104: "BUILD_SET", 105: "BUILD_MAP", 106: "LOAD_ATTR",
    107: "COMPARE_OP", 108: "IMPORT_NAME", 109: "IMPORT_FROM", 110: "JUMP_FORWARD",
    111: "JUMP_IF_FALSE_OR_POP", 112: "JUMP_IF_TRUE_OR_POP", 113: "JUMP_ABSOLUTE",
    114: "POP_JUMP_IF_FALSE", 115: "POP_JUMP_IF_TRUE", 116: "LOAD_GLOBAL",
    119: "CONTINUE_LOOP", 120: "SETUP_LOOP", 121: "SETUP_EXCEPT", 122: "SETUP_FINALLY",
    124: "LOAD_FAST", 125: "STORE_FAST", 126: "DELETE_FAST", 130: "RAISE_VARARGS",
    131: "CALL_FUNCTION", 132: "MAKE_FUNCTION", 133: "BUILD_SLICE", 135: "LOAD_CLOSURE",
    136: "LOAD_DEREF", 137: "STORE_DEREF", 138: "DELETE_DEREF", 141: "CALL_FUNCTION_KW",
    142: "CALL_FUNCTION_EX", 143: "SETUP_WITH", 144: "EXTENDED_ARG", 145: "LIST_APPEND",
    146: "SET_ADD", 147: "MAP_ADD", 148: "LOAD_CLASSDEREF", 149: "BUILD_LIST_UNPACK",
    150: "BUILD_MAP_UNPACK", 151: "BUILD_MAP_UNPACK_WITH_CALL", 152: "BUILD_TUPLE_UNPACK",
    153: "BUILD_SET_UNPACK", 154: "SETUP_ASYNC_WITH", 155: "FORMAT_VALUE",
    156: "BUILD_CONST_KEY_MAP", 157: "BUILD_STRING", 158: "BUILD_TUPLE_UNPACK_WITH_CALL",
    160: "LOAD_METHOD", 161: "CALL_METHOD",
}

_OP_38: dict[int, str] = {
    **_OP_37,
    6: "ROT_FOUR", 53: "BEGIN_FINALLY", 54: "END_ASYNC_FOR",
    162: "CALL_FINALLY", 163: "POP_FINALLY",
}
for _removed in (80, 119, 120, 121):
    _OP_38.pop(_removed, None)

_OP_39: dict[int, str] = {
    **_OP_38,
    48: "RERAISE", 49: "WITH_EXCEPT_START", 74: "LOAD_ASSERTION_ERROR",
    82: "LIST_TO_TUPLE", 117: "IS_OP", 118: "CONTAINS_OP",
    121: "JUMP_IF_NOT_EXC_MATCH", 162: "LIST_EXTEND", 163: "SET_UPDATE",
    164: "DICT_MERGE", 165: "DICT_UPDATE",
}
for _removed in (53, 81, 88, 149, 150, 151, 152, 153, 158):
    _OP_39.pop(_removed, None)

_OP_310: dict[int, str] = {
    **_OP_39,
    30: "GET_LEN", 31: "MATCH_MAPPING", 32: "MATCH_SEQUENCE", 33: "MATCH_KEYS",
    34: "COPY_DICT_WITHOUT_KEYS", 99: "ROT_N", 119: "RERAISE", 129: "GEN_START",
    152: "MATCH_CLASS",
}
_OP_310.pop(48, None)

# Exact CPython 3.11 opmap (verified directly against CPython 3.11.9)
_OP_311: dict[int, str] = {
    0: "CACHE", 1: "POP_TOP", 2: "PUSH_NULL", 9: "NOP",
    10: "UNARY_POSITIVE", 11: "UNARY_NEGATIVE", 12: "UNARY_NOT", 15: "UNARY_INVERT",
    25: "BINARY_SUBSCR", 30: "GET_LEN", 31: "MATCH_MAPPING", 32: "MATCH_SEQUENCE",
    33: "MATCH_KEYS", 35: "PUSH_EXC_INFO", 36: "CHECK_EXC_MATCH", 37: "CHECK_EG_MATCH",
    49: "WITH_EXCEPT_START", 50: "GET_AITER", 51: "GET_ANEXT", 52: "BEFORE_ASYNC_WITH",
    53: "BEFORE_WITH", 54: "END_ASYNC_FOR", 60: "STORE_SUBSCR", 61: "DELETE_SUBSCR",
    68: "GET_ITER", 69: "GET_YIELD_FROM_ITER", 70: "PRINT_EXPR", 71: "LOAD_BUILD_CLASS",
    74: "LOAD_ASSERTION_ERROR", 75: "RETURN_GENERATOR", 82: "LIST_TO_TUPLE",
    83: "RETURN_VALUE", 84: "IMPORT_STAR", 85: "SETUP_ANNOTATIONS", 86: "YIELD_VALUE",
    87: "ASYNC_GEN_WRAP", 88: "PREP_RERAISE_STAR", 89: "POP_EXCEPT",
    90: "STORE_NAME", 91: "DELETE_NAME", 92: "UNPACK_SEQUENCE", 93: "FOR_ITER",
    94: "UNPACK_EX", 95: "STORE_ATTR", 96: "DELETE_ATTR", 97: "STORE_GLOBAL",
    98: "DELETE_GLOBAL", 99: "SWAP", 100: "LOAD_CONST", 101: "LOAD_NAME",
    102: "BUILD_TUPLE", 103: "BUILD_LIST", 104: "BUILD_SET", 105: "BUILD_MAP",
    106: "LOAD_ATTR", 107: "COMPARE_OP", 108: "IMPORT_NAME", 109: "IMPORT_FROM",
    110: "JUMP_FORWARD", 111: "JUMP_IF_FALSE_OR_POP", 112: "JUMP_IF_TRUE_OR_POP",
    114: "POP_JUMP_FORWARD_IF_FALSE", 115: "POP_JUMP_FORWARD_IF_TRUE",
    116: "LOAD_GLOBAL", 117: "IS_OP", 118: "CONTAINS_OP", 119: "RERAISE",
    120: "COPY", 122: "BINARY_OP", 123: "SEND", 124: "LOAD_FAST", 125: "STORE_FAST",
    126: "DELETE_FAST", 128: "POP_JUMP_FORWARD_IF_NOT_NONE",
    129: "POP_JUMP_FORWARD_IF_NONE", 130: "RAISE_VARARGS", 131: "GET_AWAITABLE",
    132: "MAKE_FUNCTION", 133: "BUILD_SLICE", 134: "JUMP_BACKWARD_NO_INTERRUPT",
    135: "MAKE_CELL", 136: "LOAD_CLOSURE", 137: "LOAD_DEREF", 138: "STORE_DEREF",
    139: "DELETE_DEREF", 140: "JUMP_BACKWARD", 142: "CALL_FUNCTION_EX",
    144: "EXTENDED_ARG", 145: "LIST_APPEND", 146: "SET_ADD", 147: "MAP_ADD",
    148: "LOAD_CLASSDEREF", 149: "COPY_FREE_VARS", 151: "RESUME",
    152: "MATCH_CLASS", 155: "FORMAT_VALUE", 156: "BUILD_CONST_KEY_MAP",
    157: "BUILD_STRING", 160: "LOAD_METHOD", 162: "LIST_EXTEND", 163: "SET_UPDATE",
    164: "DICT_MERGE", 165: "DICT_UPDATE", 166: "PRECALL", 171: "CALL",
    172: "KW_NAMES", 173: "POP_JUMP_BACKWARD_IF_NOT_NONE",
    174: "POP_JUMP_BACKWARD_IF_NONE", 175: "POP_JUMP_BACKWARD_IF_FALSE",
    176: "POP_JUMP_BACKWARD_IF_TRUE",
}

_OP_312: dict[int, str] = {
    **_OP_311,
    17: "RESERVED", 26: "BINARY_SLICE", 27: "STORE_SLICE", 34: "CLEANUP_THROW",
    55: "END_SEND", 114: "POP_JUMP_IF_FALSE", 115: "POP_JUMP_IF_TRUE",
    121: "RETURN_CONST", 127: "LOAD_FAST_CHECK", 128: "POP_JUMP_IF_NOT_NONE",
    129: "POP_JUMP_IF_NONE", 141: "LOAD_SUPER_ATTR", 143: "LOAD_FAST_AND_CLEAR",
    150: "YIELD_VALUE", 173: "CALL_INTRINSIC_1", 174: "CALL_INTRINSIC_2",
    175: "LOAD_FROM_DICT_OR_GLOBALS", 176: "LOAD_FROM_DICT_OR_DEREF",
}
for _removed in (160, 166):
    _OP_312.pop(_removed, None)

_OP_313: dict[int, str] = {
    0: "CACHE", 1: "BEFORE_ASYNC_WITH", 2: "BEFORE_WITH", 4: "BINARY_SLICE",
    5: "BINARY_SUBSCR", 6: "CHECK_EG_MATCH", 7: "CHECK_EXC_MATCH",
    8: "CLEANUP_THROW", 9: "DELETE_SUBSCR", 10: "END_ASYNC_FOR", 11: "END_FOR",
    12: "END_SEND", 13: "EXIT_INIT_CHECK", 14: "FORMAT_SIMPLE", 15: "FORMAT_WITH_SPEC",
    16: "GET_AITER", 17: "RESERVED", 18: "GET_ANEXT", 19: "GET_ITER",
    20: "GET_LEN", 21: "GET_YIELD_FROM_ITER", 22: "INTERPRETER_EXIT",
    23: "LOAD_ASSERTION_ERROR", 24: "LOAD_BUILD_CLASS", 25: "LOAD_LOCALS",
    26: "MAKE_FUNCTION", 27: "MATCH_KEYS", 28: "MATCH_MAPPING", 29: "MATCH_SEQUENCE",
    30: "NOP", 31: "POP_EXCEPT", 32: "POP_TOP", 33: "PUSH_EXC_INFO", 34: "PUSH_NULL",
    35: "RETURN_GENERATOR", 36: "RETURN_VALUE", 37: "SETUP_ANNOTATIONS",
    38: "STORE_SLICE", 39: "STORE_SUBSCR", 40: "TO_BOOL", 41: "UNARY_INVERT",
    42: "UNARY_NEGATIVE", 43: "UNARY_NOT", 44: "WITH_EXCEPT_START",
    45: "BINARY_OP", 46: "BUILD_CONST_KEY_MAP", 47: "BUILD_LIST", 48: "BUILD_MAP",
    49: "BUILD_SET", 50: "BUILD_SLICE", 51: "BUILD_STRING", 52: "BUILD_TUPLE",
    53: "CALL", 54: "CALL_FUNCTION_EX", 55: "CALL_INTRINSIC_1", 56: "CALL_INTRINSIC_2",
    57: "CALL_KW", 58: "COMPARE_OP", 59: "CONTAINS_OP", 60: "CONVERT_VALUE",
    61: "COPY", 62: "COPY_FREE_VARS", 63: "DELETE_ATTR", 64: "DELETE_DEREF",
    65: "DELETE_FAST", 66: "DELETE_GLOBAL", 67: "DELETE_NAME", 68: "DICT_MERGE",
    69: "DICT_UPDATE", 71: "EXTENDED_ARG", 72: "FOR_ITER", 73: "GET_AWAITABLE",
    74: "IMPORT_FROM", 75: "IMPORT_NAME", 76: "IS_OP", 77: "JUMP_BACKWARD",
    78: "JUMP_BACKWARD_NO_INTERRUPT", 79: "JUMP_FORWARD", 80: "LIST_APPEND",
    81: "LIST_EXTEND", 82: "LOAD_ATTR", 83: "LOAD_CONST", 84: "LOAD_DEREF",
    85: "LOAD_FAST", 86: "LOAD_FAST_AND_CLEAR", 87: "LOAD_FAST_CHECK",
    88: "LOAD_FAST_LOAD_FAST", 89: "LOAD_FROM_DICT_OR_DEREF",
    90: "LOAD_FROM_DICT_OR_GLOBALS", 91: "LOAD_GLOBAL", 92: "LOAD_NAME",
    93: "LOAD_SUPER_ATTR", 94: "MAKE_CELL", 95: "MAP_ADD", 96: "MATCH_CLASS",
    97: "POP_JUMP_IF_FALSE", 98: "POP_JUMP_IF_NONE", 99: "POP_JUMP_IF_NOT_NONE",
    100: "POP_JUMP_IF_TRUE", 101: "RAISE_VARARGS", 102: "RERAISE",
    103: "RETURN_CONST", 104: "SEND", 105: "SET_ADD", 106: "SET_FUNCTION_ATTRIBUTE",
    107: "SET_UPDATE", 108: "STORE_ATTR", 109: "STORE_DEREF", 110: "STORE_FAST",
    111: "STORE_FAST_LOAD_FAST", 112: "STORE_FAST_STORE_FAST", 113: "STORE_GLOBAL",
    114: "STORE_NAME", 115: "SWAP", 116: "UNPACK_EX", 117: "UNPACK_SEQUENCE",
    118: "YIELD_VALUE", 149: "RESUME",
}

_VERSION_OPMAPS: dict[tuple[int, int], dict[int, str]] = {
    (3, 7): _OP_37,
    (3, 8): _OP_38,
    (3, 9): _OP_39,
    (3, 10): _OP_310,
    (3, 11): _OP_311,
    (3, 12): _OP_312,
    (3, 13): _OP_313,
}

# Inline cache entry counts (in 2-byte code units) for 3.11+ opcodes
_INLINE_CACHES_311: dict[str, int] = {
    "BINARY_SUBSCR": 4, "STORE_SUBSCR": 1, "UNPACK_SEQUENCE": 1,
    "STORE_ATTR": 4, "LOAD_ATTR": 4, "COMPARE_OP": 2, "LOAD_GLOBAL": 5,
    "BINARY_OP": 1, "LOAD_METHOD": 10, "PRECALL": 1, "CALL": 4,
}
_INLINE_CACHES_312: dict[str, int] = {
    "BINARY_SUBSCR": 1, "STORE_SUBSCR": 1, "UNPACK_SEQUENCE": 1,
    "FOR_ITER": 1, "STORE_ATTR": 4, "LOAD_ATTR": 9, "COMPARE_OP": 1,
    "LOAD_GLOBAL": 4, "BINARY_OP": 1, "SEND": 1, "LOAD_SUPER_ATTR": 1,
    "CALL": 3,
}
_INLINE_CACHES_313: dict[str, int] = {
    "BINARY_SUBSCR": 1, "STORE_SUBSCR": 1, "TO_BOOL": 3, "BINARY_OP": 1,
    "CALL": 3, "COMPARE_OP": 1, "CONTAINS_OP": 1, "FOR_ITER": 1,
    "LOAD_ATTR": 9, "LOAD_GLOBAL": 4, "LOAD_SUPER_ATTR": 1, "SEND": 1,
    "STORE_ATTR": 4, "UNPACK_SEQUENCE": 1,
}

_BINARY_OP_SYMBOLS: tuple[str, ...] = (
    "+", "&", "//", "<<", "@", "*", "%", "|", "**", ">>", "-", "/", "^",
    "+=", "&=", "//=", "<<=", "@=", "*=", "%=", "|=", "**=", ">>=", "-=", "/=", "^=",
)

_CMP_OPS: tuple[str, ...] = (
    "<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exception match", "BAD",
)

_LEGACY_BINOPS: dict[str, str] = {
    "BINARY_POWER": "**", "BINARY_MULTIPLY": "*", "BINARY_MATRIX_MULTIPLY": "@",
    "BINARY_FLOOR_DIVIDE": "//", "BINARY_TRUE_DIVIDE": "/", "BINARY_MODULO": "%",
    "BINARY_ADD": "+", "BINARY_SUBTRACT": "-", "BINARY_LSHIFT": "<<",
    "BINARY_RSHIFT": ">>", "BINARY_AND": "&", "BINARY_XOR": "^", "BINARY_OR": "|",
    "INPLACE_POWER": "**=", "INPLACE_MULTIPLY": "*=", "INPLACE_MATRIX_MULTIPLY": "@=",
    "INPLACE_FLOOR_DIVIDE": "//=", "INPLACE_TRUE_DIVIDE": "/=", "INPLACE_MODULO": "%=",
    "INPLACE_ADD": "+=", "INPLACE_SUBTRACT": "-=", "INPLACE_LSHIFT": "<<=",
    "INPLACE_RSHIFT": ">>=", "INPLACE_AND": "&=", "INPLACE_XOR": "^=", "INPLACE_OR": "|=",
}

_JUMP_REL_FORWARD = {
    "JUMP_FORWARD", "FOR_ITER", "SETUP_LOOP", "SETUP_EXCEPT", "SETUP_FINALLY",
    "SETUP_WITH", "SETUP_ASYNC_WITH", "CALL_FINALLY", "SEND",
    "POP_JUMP_FORWARD_IF_FALSE", "POP_JUMP_FORWARD_IF_TRUE",
    "POP_JUMP_FORWARD_IF_NONE", "POP_JUMP_FORWARD_IF_NOT_NONE",
}
_JUMP_REL_BACKWARD = {
    "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT",
    "POP_JUMP_BACKWARD_IF_FALSE", "POP_JUMP_BACKWARD_IF_TRUE",
    "POP_JUMP_BACKWARD_IF_NONE", "POP_JUMP_BACKWARD_IF_NOT_NONE",
}
_JUMP_ABS = {
    "JUMP_ABSOLUTE", "CONTINUE_LOOP", "JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP",
    "JUMP_IF_NOT_EXC_MATCH",
}
_CALL_OPS = {
    "CALL", "CALL_KW", "CALL_FUNCTION", "CALL_FUNCTION_KW", "CALL_FUNCTION_EX",
    "CALL_METHOD", "CALL_INTRINSIC_1", "CALL_INTRINSIC_2",
}


def _opmap_for(ver: tuple[int, int]) -> dict[int, str]:
    if ver in _VERSION_OPMAPS:
        return _VERSION_OPMAPS[ver]
    if ver < (3, 7):
        return _OP_37
    return _OP_313


def _cache_count_for(ver: tuple[int, int], opname: str) -> int:
    if ver == (3, 11):
        return _INLINE_CACHES_311.get(opname, 0)
    if ver == (3, 12):
        return _INLINE_CACHES_312.get(opname, 0)
    if ver >= (3, 13):
        return _INLINE_CACHES_313.get(opname, 0)
    return 0


# --------------------------------------------------------------------------- #
# 4. Cross-Version Disassembler & Structured Clean-Python Lifter
# --------------------------------------------------------------------------- #

@dataclass
class PycDecodedInsn:
    offset: int
    opcode: int
    opname: str
    arg: int
    argval: Any = None
    argrepr: str = ""
    jump_target: int | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "offset": self.offset,
            "opcode": self.opcode,
            "opname": self.opname,
            "arg": self.arg,
            "argrepr": self.argrepr,
        }
        if self.jump_target is not None:
            out["jump_target"] = self.jump_target
        return out


def _safe_const_repr(val: Any) -> str:
    if isinstance(val, MarshalCodeObject):
        return f"<code object {val.name or '?'} at line {val.firstlineno}>"
    r = repr(val)
    return r if len(r) <= 120 else r[:117] + "..."


def _resolve_arg(
    opname: str,
    arg: int,
    next_offset: int,
    co: MarshalCodeObject,
    ver: tuple[int, int],
) -> tuple[Any, str, int | None]:
    """Resolve opcode operand value, printable repr, and resolved jump target."""
    if opname in ("LOAD_CONST", "RETURN_CONST"):
        if 0 <= arg < len(co.consts):
            v = co.consts[arg]
            return v, _safe_const_repr(v), None
        return arg, str(arg), None

    if opname == "LOAD_GLOBAL":
        idx = (arg >> 1) if ver >= (3, 11) else arg
        if 0 <= idx < len(co.names):
            name = co.names[idx]
            prefix = "NULL + " if (ver >= (3, 11) and (arg & 1)) else ""
            return name, f"{prefix}{name}", None
        return idx, str(idx), None

    if opname in ("LOAD_ATTR", "LOAD_SUPER_ATTR"):
        idx = (arg >> 1) if (ver >= (3, 12) and opname == "LOAD_ATTR") else (
            (arg >> 2) if opname == "LOAD_SUPER_ATTR" else arg
        )
        if 0 <= idx < len(co.names):
            return co.names[idx], co.names[idx], None
        return idx, str(idx), None

    if opname in (
        "LOAD_NAME", "STORE_NAME", "DELETE_NAME", "STORE_ATTR", "DELETE_ATTR",
        "STORE_GLOBAL", "DELETE_GLOBAL", "IMPORT_NAME", "IMPORT_FROM", "LOAD_METHOD",
    ):
        if 0 <= arg < len(co.names):
            return co.names[arg], co.names[arg], None
        return arg, str(arg), None

    if opname in ("LOAD_FAST", "STORE_FAST", "DELETE_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_AND_CLEAR"):
        pool = co.fast_names
        if 0 <= arg < len(pool):
            return pool[arg], pool[arg], None
        return arg, f"local_{arg}", None

    if opname in ("LOAD_FAST_LOAD_FAST", "STORE_FAST_LOAD_FAST", "STORE_FAST_STORE_FAST"):
        pool = co.fast_names
        a, b = arg >> 4, arg & 0xF
        na = pool[a] if a < len(pool) else f"local_{a}"
        nb = pool[b] if b < len(pool) else f"local_{b}"
        return (na, nb), f"{na}, {nb}", None

    if opname in ("LOAD_DEREF", "STORE_DEREF", "DELETE_DEREF", "LOAD_CLOSURE", "LOAD_CLASSDEREF", "MAKE_CELL"):
        if ver >= (3, 11):
            pool = co.fast_names
            if 0 <= arg < len(pool):
                return pool[arg], pool[arg], None
        else:
            free_pool = co.cellvars + co.freevars
            if 0 <= arg < len(free_pool):
                return free_pool[arg], free_pool[arg], None
        return arg, f"cell_{arg}", None

    if opname == "COMPARE_OP":
        cmp_idx = (arg >> 5) if ver >= (3, 13) else ((arg >> 4) if ver == (3, 12) else arg)
        sym = _CMP_OPS[cmp_idx] if 0 <= cmp_idx < len(_CMP_OPS) else f"cmp({cmp_idx})"
        return sym, sym, None

    if opname == "IS_OP":
        sym = "is not" if arg else "is"
        return sym, sym, None

    if opname == "CONTAINS_OP":
        sym = "not in" if arg else "in"
        return sym, sym, None

    if opname == "BINARY_OP":
        sym = _BINARY_OP_SYMBOLS[arg] if 0 <= arg < len(_BINARY_OP_SYMBOLS) else f"binop({arg})"
        return sym, sym, None

    # Jumps
    scale = 2 if ver >= (3, 10) else 1
    if opname in _JUMP_REL_FORWARD:
        target = next_offset + arg * scale
        return target, f"to {target}", target
    if opname in _JUMP_REL_BACKWARD:
        target = next_offset - arg * scale
        return target, f"to {target}", target
    if opname in ("POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE", "POP_JUMP_IF_NONE", "POP_JUMP_IF_NOT_NONE"):
        if ver >= (3, 12):
            target = next_offset + arg * 2
        else:
            target = arg * scale
        return target, f"to {target}", target
    if opname in _JUMP_ABS:
        if ver >= (3, 11) and opname in ("JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"):
            target = next_offset + arg * 2
        else:
            target = arg * scale
        return target, f"to {target}", target

    return arg, (str(arg) if arg else ""), None


def disassemble_code_object(
    co: MarshalCodeObject,
    *,
    python_version: tuple[int, int] | None = None,
) -> list[PycDecodedInsn]:
    """Disassemble a ``MarshalCodeObject`` with exact CPython 3.7–3.13 semantics."""
    ver = python_version or co.python_version
    opmap = _opmap_for(ver)
    bytecode = co.code
    out: list[PycDecodedInsn] = []
    pos = 0
    extended = 0
    end = len(bytecode)

    while pos + 1 < end:
        op = bytecode[pos]
        raw_arg = bytecode[pos + 1]
        opname = opmap.get(op, f"OP_{op:02x}")
        if opname == "EXTENDED_ARG":
            extended = (extended | raw_arg) << 8
            pos += 2
            continue
        if opname == "CACHE":
            extended = 0
            pos += 2
            continue
        arg = extended | raw_arg
        extended = 0
        caches = _cache_count_for(ver, opname)
        insn_end = pos + 2 + caches * 2
        argval, argrepr, target = _resolve_arg(opname, arg, insn_end, co, ver)
        out.append(
            PycDecodedInsn(
                offset=pos,
                opcode=op,
                opname=opname,
                arg=arg,
                argval=argval,
                argrepr=argrepr,
                jump_target=target,
            )
        )
        pos = insn_end
    return out


def _format_disasm_lines(co: MarshalCodeObject, insns: list[PycDecodedInsn]) -> str:
    jump_targets = {i.jump_target for i in insns if i.jump_target is not None}
    header = f"# Disassembly of {co.qualname or co.name or '<module>'} ({co.filename}:{co.firstlineno})"
    lines = [header]
    for insn in insns:
        marker = ">>" if insn.offset in jump_targets else "  "
        arg_col = f"{insn.arg:<5d} ({insn.argrepr})" if insn.argrepr else (
            f"{insn.arg}" if insn.arg else ""
        )
        lines.append(f"{marker} {insn.offset:4d} {insn.opname:<30s} {arg_col}".rstrip())
    return "\n".join(lines)


def _lift_single_code_object(
    co: MarshalCodeObject,
    insns: list[PycDecodedInsn],
    *,
    indent: int = 0,
) -> list[str]:
    """Lift one code object's bytecode to clean, readable structured Python pseudocode."""
    pad = "    " * indent
    lines: list[str] = []
    is_module = (co.name in ("<module>", ""))
    if is_module:
        ver = co.python_version
        lines.append(f"{pad}# Module: {co.filename or '<unknown>'} (CPython {ver[0]}.{ver[1]})")
    else:
        sig = ", ".join(co.signature_args())
        lines.append(f"{pad}def {co.name}({sig}):")
        indent += 1
        pad = "    " * indent

    stack: list[Any] = []
    kw_names_pending: tuple[str, ...] = ()
    emitted_nested: set[int] = set()
    # Active indentation scopes: list of (end_offset, kind)
    scopes: list[tuple[int, str]] = []
    # Collect jump targets for clean label annotations when control flow isn't structured
    jump_targets = {i.jump_target for i in insns if i.jump_target is not None}
    emitted_any = False

    def _cur_pad() -> str:
        return "    " * (indent + len(scopes))

    def _emit(stmt: str) -> None:
        nonlocal emitted_any
        lines.append(f"{_cur_pad()}{stmt}")
        emitted_any = True

    def _pop(default: str = "?") -> Any:
        return stack.pop() if stack else default

    def _expr_str(v: Any) -> str:
        if isinstance(v, MarshalCodeObject):
            return v.name or "<code_obj>"
        if isinstance(v, tuple) and len(v) == 2 and v[0] == "__DEF__":
            return str(v[1])
        return str(v)

    def _emit_nested_code(child: MarshalCodeObject, bind_name: str | None = None) -> None:
        cid = id(child)
        if cid in emitted_nested:
            return
        emitted_nested.add(cid)
        child_insns = disassemble_code_object(child, python_version=co.python_version)
        child_lines = _lift_single_code_object(
            child, child_insns, indent=indent + len(scopes)
        )
        lines.extend(child_lines)
        nonlocal emitted_any
        emitted_any = True

    idx = 0
    n_insns = len(insns)
    while idx < n_insns:
        ins = insns[idx]
        op = ins.opname

        # Close any indentation blocks whose target offset we just reached
        while scopes and ins.offset >= scopes[-1][0]:
            scopes.pop()

        # Emit loop/branch label comment if jumped to backwards or non-trivially
        if ins.offset in jump_targets and any(
            j.jump_target == ins.offset and j.offset > ins.offset for j in insns
        ):
            _emit(f"# loop_header @ {ins.offset}:")

        if op in ("RESUME", "NOP", "CACHE", "PRECALL", "MAKE_CELL", "COPY_FREE_VARS", "POP_BLOCK", "POP_EXCEPT", "SETUP_ANNOTATIONS"):
            idx += 1
            continue

        if op == "PUSH_NULL":
            stack.append("__NULL__")
            idx += 1
            continue

        if op == "LOAD_CONST":
            val = ins.argval
            if isinstance(val, MarshalCodeObject):
                stack.append(val)
            else:
                stack.append(_safe_const_repr(val))
            idx += 1
            continue

        if op == "RETURN_CONST":
            _emit(f"return {_safe_const_repr(ins.argval)}")
            idx += 1
            continue

        if op in ("LOAD_NAME", "LOAD_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_AND_CLEAR", "LOAD_DEREF", "LOAD_CLASSDEREF", "LOAD_CLOSURE"):
            stack.append(str(ins.argval))
            idx += 1
            continue

        if op == "LOAD_GLOBAL":
            if co.python_version >= (3, 11) and (ins.arg & 1):
                stack.append("__NULL__")
            stack.append(str(ins.argval))
            idx += 1
            continue

        if op == "LOAD_FAST_LOAD_FAST":
            a, b = ins.argval
            stack.append(a)
            stack.append(b)
            idx += 1
            continue

        if op == "LOAD_BUILD_CLASS":
            stack.append("__build_class__")
            idx += 1
            continue

        if op == "LOAD_ASSERTION_ERROR":
            stack.append("AssertionError")
            idx += 1
            continue

        if op in ("LOAD_ATTR", "LOAD_METHOD", "LOAD_SUPER_ATTR"):
            obj = _expr_str(_pop())
            if op == "LOAD_METHOD" and co.python_version >= (3, 11):
                stack.append("__NULL__")
            elif op == "LOAD_ATTR" and co.python_version >= (3, 12) and (ins.arg & 1):
                stack.append("__NULL__")
            stack.append(f"{obj}.{ins.argval}")
            idx += 1
            continue

        if op in ("STORE_NAME", "STORE_FAST", "STORE_GLOBAL", "STORE_DEREF"):
            val = _pop()
            target_name = str(ins.argval)
            if isinstance(val, MarshalCodeObject):
                _emit_nested_code(val, bind_name=target_name)
            elif isinstance(val, tuple) and len(val) == 2 and val[0] == "__DEF__":
                # Already emitted by MAKE_FUNCTION / class definition
                pass
            else:
                _emit(f"{target_name} = {_expr_str(val)}")
            idx += 1
            continue

        if op == "STORE_FAST_LOAD_FAST":
            a, b = ins.argval
            _emit(f"{a} = {_expr_str(_pop())}")
            stack.append(b)
            idx += 1
            continue

        if op == "STORE_FAST_STORE_FAST":
            a, b = ins.argval
            va, vb = _pop(), _pop()
            _emit(f"{a} = {_expr_str(va)}")
            _emit(f"{b} = {_expr_str(vb)}")
            idx += 1
            continue

        if op == "STORE_ATTR":
            obj = _expr_str(_pop())
            val = _expr_str(_pop())
            _emit(f"{obj}.{ins.argval} = {val}")
            idx += 1
            continue

        if op == "STORE_SUBSCR":
            key = _expr_str(_pop())
            obj = _expr_str(_pop())
            val = _expr_str(_pop())
            _emit(f"{obj}[{key}] = {val}")
            idx += 1
            continue

        if op in ("DELETE_NAME", "DELETE_FAST", "DELETE_GLOBAL", "DELETE_DEREF"):
            _emit(f"del {ins.argval}")
            idx += 1
            continue

        if op == "DELETE_ATTR":
            obj = _expr_str(_pop())
            _emit(f"del {obj}.{ins.argval}")
            idx += 1
            continue

        if op == "DELETE_SUBSCR":
            key = _expr_str(_pop())
            obj = _expr_str(_pop())
            _emit(f"del {obj}[{key}]")
            idx += 1
            continue

        if op == "BINARY_SUBSCR":
            key = _expr_str(_pop())
            obj = _expr_str(_pop())
            stack.append(f"{obj}[{key}]")
            idx += 1
            continue

        if op == "BINARY_SLICE":
            end_v = _expr_str(_pop())
            start_v = _expr_str(_pop())
            obj = _expr_str(_pop())
            s_part = "" if start_v == "None" else start_v
            e_part = "" if end_v == "None" else end_v
            stack.append(f"{obj}[{s_part}:{e_part}]")
            idx += 1
            continue

        if op == "BUILD_SLICE":
            if ins.arg == 3:
                step, stop, start = _expr_str(_pop()), _expr_str(_pop()), _expr_str(_pop())
                s0 = "" if start == "None" else start
                s1 = "" if stop == "None" else stop
                s2 = "" if step == "None" else step
                stack.append(f"{s0}:{s1}:{s2}")
            else:
                stop, start = _expr_str(_pop()), _expr_str(_pop())
                s0 = "" if start == "None" else start
                s1 = "" if stop == "None" else stop
                stack.append(f"{s0}:{s1}")
            idx += 1
            continue

        if op in ("UNARY_POSITIVE", "UNARY_NEGATIVE", "UNARY_NOT", "UNARY_INVERT"):
            u = {"UNARY_POSITIVE": "+", "UNARY_NEGATIVE": "-", "UNARY_NOT": "not ", "UNARY_INVERT": "~"}[op]
            stack.append(f"({u}{_expr_str(_pop())})")
            idx += 1
            continue

        if op == "BINARY_OP":
            rhs = _expr_str(_pop())
            lhs = _expr_str(_pop())
            sym = str(ins.argval)
            stack.append(f"({lhs} {sym} {rhs})")
            idx += 1
            continue

        if op in _LEGACY_BINOPS:
            rhs = _expr_str(_pop())
            lhs = _expr_str(_pop())
            sym = _LEGACY_BINOPS[op]
            stack.append(f"({lhs} {sym} {rhs})")
            idx += 1
            continue

        if op in ("COMPARE_OP", "IS_OP", "CONTAINS_OP"):
            rhs = _expr_str(_pop())
            lhs = _expr_str(_pop())
            stack.append(f"({lhs} {ins.argval} {rhs})")
            idx += 1
            continue

        if op == "BUILD_TUPLE":
            elems = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            if len(elems) == 1:
                stack.append(f"({elems[0]},)")
            else:
                stack.append("(" + ", ".join(elems) + ")")
            idx += 1
            continue

        if op == "BUILD_LIST":
            elems = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            stack.append("[" + ", ".join(elems) + "]")
            idx += 1
            continue

        if op == "BUILD_SET":
            elems = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            stack.append("{" + ", ".join(elems) + "}")
            idx += 1
            continue

        if op == "BUILD_MAP":
            pairs = []
            for _ in range(ins.arg):
                v = _expr_str(_pop())
                k = _expr_str(_pop())
                pairs.append(f"{k}: {v}")
            pairs.reverse()
            stack.append("{" + ", ".join(pairs) + "}")
            idx += 1
            continue

        if op == "BUILD_CONST_KEY_MAP":
            keys_raw = _expr_str(_pop())
            vals = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            stack.append(f"dict(zip({keys_raw}, [{', '.join(vals)}]))")
            idx += 1
            continue

        if op == "BUILD_STRING":
            parts = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            stack.append(" + ".join(f"str({p})" for p in parts) if parts else "''")
            idx += 1
            continue

        if op == "FORMAT_VALUE":
            if (ins.arg & 0x04) == 0x04:
                _pop()  # format spec
            val = _expr_str(_pop())
            stack.append(f"format({val})")
            idx += 1
            continue

        if op == "LIST_EXTEND":
            rhs = _expr_str(_pop())
            lhs = _expr_str(_pop())
            stack.append(f"({lhs} + list({rhs}))")
            idx += 1
            continue

        if op == "LIST_APPEND":
            val = _expr_str(_pop())
            _emit(f"_list_comp.append({val})")
            idx += 1
            continue

        if op == "UNPACK_SEQUENCE":
            seq = _expr_str(_pop())
            # Look ahead to combine consecutive STORE_* into a clean tuple unpack
            targets: list[str] = []
            look = idx + 1
            while len(targets) < ins.arg and look < n_insns and insns[look].opname in (
                "STORE_NAME", "STORE_FAST", "STORE_GLOBAL", "STORE_DEREF"
            ):
                targets.append(str(insns[look].argval))
                look += 1
            if len(targets) == ins.arg:
                _emit(f"{', '.join(targets)} = {seq}")
                idx = look
            else:
                for k in range(ins.arg - 1, -1, -1):
                    stack.append(f"{seq}[{k}]")
                idx += 1
            continue

        if op == "IMPORT_NAME":
            fromlist = _expr_str(_pop())
            level = _expr_str(_pop())
            mod_name = str(ins.argval)
            # Check for `from mod import ...` vs `import mod`
            if idx + 1 < n_insns and insns[idx + 1].opname == "IMPORT_FROM":
                stack.append(mod_name)
                idx += 1
                continue
            if idx + 1 < n_insns and insns[idx + 1].opname in ("STORE_NAME", "STORE_FAST", "STORE_GLOBAL"):
                alias = str(insns[idx + 1].argval)
                if alias == mod_name.split(".")[0]:
                    _emit(f"import {mod_name}")
                else:
                    _emit(f"import {mod_name} as {alias}")
                idx += 2
                continue
            stack.append(f"__import__({mod_name!r})")
            idx += 1
            continue

        if op == "IMPORT_FROM":
            mod_name = _expr_str(stack[-1]) if stack else "?"
            sym = str(ins.argval)
            if idx + 1 < n_insns and insns[idx + 1].opname in ("STORE_NAME", "STORE_FAST", "STORE_GLOBAL"):
                alias = str(insns[idx + 1].argval)
                if alias == sym:
                    _emit(f"from {mod_name} import {sym}")
                else:
                    _emit(f"from {mod_name} import {sym} as {alias}")
                idx += 2
                continue
            stack.append(f"{mod_name}.{sym}")
            idx += 1
            continue

        if op == "KW_NAMES":
            if isinstance(ins.argval, tuple):
                kw_names_pending = tuple(str(x) for x in ins.argval)
            elif 0 <= ins.arg < len(co.consts) and isinstance(co.consts[ins.arg], tuple):
                kw_names_pending = tuple(str(x) for x in co.consts[ins.arg])
            idx += 1
            continue

        if op in ("CALL_FUNCTION", "CALL_METHOD"):
            args = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            fn = _expr_str(_pop())
            if fn == "__build_class__" and len(args) >= 2:
                cls_name = args[1].strip("'\"")
                bases = ", ".join(args[2:])
                _emit(f"# class {cls_name}({bases})" if bases else f"# class {cls_name}")
                stack.append(("__DEF__", cls_name))
            else:
                stack.append(f"{fn}({', '.join(args)})")
            idx += 1
            continue

        if op == "CALL_FUNCTION_KW":
            knames_raw = _expr_str(_pop())
            args = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            fn = _expr_str(_pop())
            stack.append(f"{fn}({', '.join(args)} /* kw={knames_raw} */)")
            idx += 1
            continue

        if op == "CALL_FUNCTION_EX":
            kwargs = _expr_str(_pop()) if (ins.arg & 1) else None
            posargs = _expr_str(_pop())
            fn = _expr_str(_pop())
            if stack and stack[-1] == "__NULL__":
                stack.pop()
            if kwargs:
                stack.append(f"{fn}(*{posargs}, **{kwargs})")
            else:
                stack.append(f"{fn}(*{posargs})")
            idx += 1
            continue

        if op in ("CALL", "CALL_KW"):
            if op == "CALL_KW":
                kn_raw = _pop()
                if isinstance(kn_raw, str) and kn_raw.startswith("("):
                    kw_names_pending = ()
            args = [_expr_str(_pop()) for _ in range(ins.arg)][::-1]
            if kw_names_pending and len(kw_names_pending) <= len(args):
                n_kw = len(kw_names_pending)
                pos_part = args[:-n_kw]
                kw_part = [f"{k}={v}" for k, v in zip(kw_names_pending, args[-n_kw:])]
                args = pos_part + kw_part
            kw_names_pending = ()
            callee = _pop()
            if stack and stack[-1] == "__NULL__":
                stack.pop()
                fn_str = _expr_str(callee)
            elif isinstance(callee, str) and callee == "__NULL__":
                fn_str = _expr_str(_pop())
            else:
                # Bound method call in 3.11+ may have [callable, self] on stack
                if stack and stack[-1] != "__NULL__" and isinstance(callee, str) and "." not in callee and callee not in ("__build_class__",) and co.python_version >= (3, 11):
                    # Heuristic: keep simple call
                    fn_str = _expr_str(callee)
                else:
                    fn_str = _expr_str(callee)
            stack.append(f"{fn_str}({', '.join(args)})")
            idx += 1
            continue

        if op == "MAKE_FUNCTION":
            # CPython 3.7–3.10 pushes (code, qualname); 3.11+ pushes (code,)
            if co.python_version < (3, 11):
                _qname = _pop()
            code_val = _pop()
            if ins.arg & 0x08:
                _pop()  # closure
            if ins.arg & 0x04:
                _pop()  # annotations
            if ins.arg & 0x02:
                _pop()  # kwdefaults
            if ins.arg & 0x01:
                _pop()  # defaults
            if isinstance(code_val, MarshalCodeObject):
                _emit_nested_code(code_val)
                stack.append(("__DEF__", code_val.name))
            else:
                stack.append(f"<function {_expr_str(code_val)}>")
            idx += 1
            continue

        if op == "GET_ITER":
            val = _expr_str(_pop())
            stack.append(f"iter({val})")
            idx += 1
            continue

        if op == "FOR_ITER":
            it = _expr_str(stack[-1]) if stack else "?"
            if it.startswith("iter(") and it.endswith(")"):
                it = it[5:-1]
            # Look ahead to bind loop target cleanly
            loop_var = "_item"
            advance = 1
            if idx + 1 < n_insns and insns[idx + 1].opname in ("STORE_NAME", "STORE_FAST", "STORE_GLOBAL"):
                loop_var = str(insns[idx + 1].argval)
                advance = 2
            _emit(f"for {loop_var} in {it}:")
            if ins.jump_target is not None and ins.jump_target > ins.offset:
                scopes.append((ins.jump_target, "for"))
            idx += advance
            continue

        if op in ("POP_JUMP_IF_FALSE", "POP_JUMP_FORWARD_IF_FALSE", "POP_JUMP_BACKWARD_IF_FALSE"):
            cond = _expr_str(_pop())
            if ins.jump_target is not None and ins.jump_target > ins.offset:
                _emit(f"if {cond}:")
                scopes.append((ins.jump_target, "if"))
            else:
                _emit(f"if not {cond}:  # goto {ins.jump_target}")
            idx += 1
            continue

        if op in ("POP_JUMP_IF_TRUE", "POP_JUMP_FORWARD_IF_TRUE", "POP_JUMP_BACKWARD_IF_TRUE"):
            cond = _expr_str(_pop())
            if ins.jump_target is not None and ins.jump_target > ins.offset:
                _emit(f"if not ({cond}):")
                scopes.append((ins.jump_target, "if"))
            else:
                _emit(f"if {cond}:  # goto {ins.jump_target}")
            idx += 1
            continue

        if op in ("POP_JUMP_IF_NONE", "POP_JUMP_FORWARD_IF_NONE"):
            cond = _expr_str(_pop())
            _emit(f"if ({cond}) is not None:")
            if ins.jump_target is not None and ins.jump_target > ins.offset:
                scopes.append((ins.jump_target, "if"))
            idx += 1
            continue

        if op in ("POP_JUMP_IF_NOT_NONE", "POP_JUMP_FORWARD_IF_NOT_NONE"):
            cond = _expr_str(_pop())
            _emit(f"if ({cond}) is None:")
            if ins.jump_target is not None and ins.jump_target > ins.offset:
                scopes.append((ins.jump_target, "if"))
            idx += 1
            continue

        if op == "JUMP_FORWARD":
            # Often separates if-body from else-body
            if scopes and scopes[-1][1] == "if" and ins.jump_target and ins.jump_target > scopes[-1][0]:
                end_if = scopes.pop()[0]
                if idx + 1 < n_insns and insns[idx + 1].offset == end_if:
                    _emit("else:")
                    scopes.append((ins.jump_target, "else"))
            idx += 1
            continue

        if op in ("JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT", "JUMP_ABSOLUTE"):
            if ins.jump_target is not None and ins.jump_target < ins.offset:
                # Normal loop back-edge inside a `for` scope needs no goto noise
                if not any(kind == "for" for _, kind in scopes):
                    _emit(f"# continue -> {ins.jump_target}")
            idx += 1
            continue

        if op == "RETURN_VALUE":
            val = _expr_str(_pop("None"))
            if not (is_module and val == "None"):
                _emit(f"return {val}")
            idx += 1
            continue

        if op == "YIELD_VALUE":
            val = _expr_str(_pop("None"))
            _emit(f"yield {val}")
            stack.append("None")
            idx += 1
            continue

        if op == "RAISE_VARARGS":
            if ins.arg == 0:
                _emit("raise")
            elif ins.arg == 1:
                _emit(f"raise {_expr_str(_pop())}")
            else:
                cause = _expr_str(_pop())
                exc = _expr_str(_pop())
                _emit(f"raise {exc} from {cause}")
            idx += 1
            continue

        if op == "POP_TOP":
            val = _pop("")
            if not (isinstance(val, tuple) and len(val) == 2 and val[0] == "__DEF__"):
                s = _expr_str(val)
                if s and "(" in s:
                    _emit(s)
            idx += 1
            continue

        if op == "DUP_TOP" and stack:
            stack.append(stack[-1])
            idx += 1
            continue

        if op == "ROT_TWO" and len(stack) >= 2:
            stack[-1], stack[-2] = stack[-2], stack[-1]
            idx += 1
            continue

        if op == "ROT_THREE" and len(stack) >= 3:
            stack[-1], stack[-2], stack[-3] = stack[-2], stack[-3], stack[-1]
            idx += 1
            continue

        if op == "COPY" and ins.arg >= 1 and len(stack) >= ins.arg:
            stack.append(stack[-ins.arg])
            idx += 1
            continue

        if op == "SWAP" and ins.arg >= 2 and len(stack) >= ins.arg:
            stack[-1], stack[-ins.arg] = stack[-ins.arg], stack[-1]
            idx += 1
            continue

        idx += 1

    # Emit any nested code objects found in co_consts that were not already bound via MAKE_FUNCTION
    for c in co.consts:
        if isinstance(c, MarshalCodeObject) and id(c) not in emitted_nested:
            _emit_nested_code(c)

    if not emitted_any and not is_module:
        lines.append(f"{pad}pass")
    return lines


def _collect_recursive_code_objects(co: MarshalCodeObject, out: list[MarshalCodeObject], depth: int = 0) -> None:
    if depth > 32 or len(out) >= 500:
        return
    out.append(co)
    for c in co.consts:
        if isinstance(c, MarshalCodeObject):
            _collect_recursive_code_objects(c, out, depth + 1)


def disassemble_pyc_to_clean_python(
    path_or_bytes: str | Path | bytes | bytearray,
) -> dict[str, Any]:
    """Safely disassemble and lift a CPython 3.7–3.13 ``.pyc`` file into readable Python.

    Never executes target bytecode and never calls CPython's ``marshal.loads()``.
    """
    source_name = ""
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        data = bytes(path_or_bytes)
    else:
        p = Path(path_or_bytes)
        source_name = p.name
        if not p.is_file():
            return {"ok": False, "error": f"file not found: {p}"}
        data = p.read_bytes()

    try:
        root_co, meta = read_pyc_code_object(data)
    except MarshalError as exc:
        return {"ok": False, "source": source_name, "error": f"marshal_lite error: {exc}"}

    all_cos: list[MarshalCodeObject] = []
    _collect_recursive_code_objects(root_co, all_cos)

    functions_out: list[dict[str, Any]] = []
    disasm_blocks: list[str] = []
    strings_seen: list[str] = []
    strings_set: set[str] = set()
    names_set: set[str] = set()
    imports_set: set[str] = set()

    for co in all_cos:
        insns = disassemble_code_object(co, python_version=meta["version_tuple"])
        dis_text = _format_disasm_lines(co, insns)
        disasm_blocks.append(dis_text)

        for n in co.names:
            if n:
                names_set.add(n)
        for c in co.consts:
            if isinstance(c, str) and c and c not in strings_set:
                strings_set.add(c)
                strings_seen.append(c)
            elif isinstance(c, bytes) and c:
                rep = repr(c)
                if rep not in strings_set:
                    strings_set.add(rep)
                    strings_seen.append(rep)
        for ins in insns:
            if ins.opname == "IMPORT_NAME" and isinstance(ins.argval, str):
                imports_set.add(ins.argval)

        functions_out.append({
            "name": co.name or "<module>",
            "qualname": co.qualname or co.name or "<module>",
            "filename": co.filename,
            "firstlineno": co.firstlineno,
            "args": co.signature_args(),
            "varnames": list(co.varnames),
            "names": list(co.names),
            "instruction_count": len(insns),
            "disassembly": [i.as_dict() for i in insns[:1000]],
        })

    root_insns = disassemble_code_object(root_co, python_version=meta["version_tuple"])
    lifted_lines = _lift_single_code_object(root_co, root_insns, indent=0)
    pseudocode = "\n".join(lifted_lines) + "\n"

    return {
        "ok": True,
        "source": source_name,
        "python_version": meta["python_version"],
        "version_tag": meta["version_tag"],
        "magic_hex": meta["magic_hex"],
        "magic_number": meta["magic_number"],
        "filename": root_co.filename,
        "module_name": root_co.name or "<module>",
        "imports": sorted(imports_set),
        "names": sorted(names_set)[:500],
        "strings": strings_seen[:500],
        "code_object_count": len(all_cos),
        "functions": functions_out,
        "disassembly_text": "\n\n".join(disasm_blocks) + "\n",
        "pseudocode": pseudocode,
    }


# --------------------------------------------------------------------------- #
# 5. ProcessorModule Subclasses (ProcessorRegistry Integration)
# --------------------------------------------------------------------------- #

class PycProcessor(ProcessorModule):
    name = "pyc"
    arch = "cpython-bytecode"
    bits = 64
    pointer_size = 8
    max_instr_size = 6
    _default_version: tuple[int, int] = (3, 11)

    _VERSION_TAGS = PYC_MAGICS

    def decode(
        self,
        data: bytes,
        addr: int,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> Instruction | None:
        if len(data) < 2:
            return None
        ver = self._default_version
        if metadata and metadata.get("python_version"):
            ver = _version_tuple_from_tag(metadata["python_version"])
        opmap = _opmap_for(ver)
        op = data[0]
        arg = data[1]
        name = opmap.get(op, f"OP_{op:02x}")
        caches = _cache_count_for(ver, name)
        size = min(len(data), 2 + caches * 2)
        operands = f"arg={arg}"
        effects: list[dict[str, Any]] = []
        if name in _CALL_OPS:
            effects.append({"kind": "call"})
        scale = 2 if ver >= (3, 10) else 1
        if name in _JUMP_REL_FORWARD:
            effects.append({"kind": "jump", "target_offset": addr + size + arg * scale})
        elif name in _JUMP_REL_BACKWARD:
            effects.append({"kind": "jump", "target_offset": max(0, addr + size - arg * scale)})
        elif name in _JUMP_ABS or name in (
            "POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE", "POP_JUMP_IF_NONE", "POP_JUMP_IF_NOT_NONE"
        ):
            target = (addr + size + arg * 2) if ver >= (3, 12) else (arg * scale)
            effects.append({"kind": "jump", "target_offset": target})
        return Instruction(
            address=addr,
            mnemonic=name,
            operands=operands,
            size=size,
            bytes=data[:size],
            effects=effects,
        )

    def emulate(self, insn: Instruction) -> list[dict[str, Any]]:
        return list(insn.effects)


class Pyc38Processor(PycProcessor):
    name = "pyc-38"
    _default_version = (3, 8)


class Pyc311Processor(PycProcessor):
    name = "pyc-311"
    _default_version = (3, 11)
