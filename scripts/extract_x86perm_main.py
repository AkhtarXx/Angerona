import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, "/mnt/c/Users/hp/Desktop/angerona")

from src.config import load_config
from src.engines import make_engine

binary = Path("/mnt/c/Users/hp/Desktop/angerona/benchmarks/ctf_corpus/google_x86perm.bin")
out = binary.parent / "x86perm_main_analysis.json"

cfg = load_config("ghidra")
engine = make_engine(cfg)
evidence = engine.decompile_function_evidence(str(binary), "main", timeout=600)
fn = dict(evidence.result)
sha = hashlib.sha256(binary.read_bytes()).hexdigest()
analysis = {
    "metadata": {
        "name": binary.name,
        "sha256": sha,
        "executable_format": "Executable and Linkable Format (ELF)",
        "language_id": "x86:LE:64:default",
        "processor": "x86",
        "pointer_size": 8,
        "image_base": "0x0",
        "function_count": 1,
        "internal_function_count": 1,
        "emitted_function_count": 1,
    },
    "functions": [fn],
    "imports": fn.get("imports") or [],
    "exports": fn.get("exports") or [],
    "symbols": [],
    "strings": fn.get("strings") or [],
}
out.write_text(json.dumps(analysis, indent=2), encoding="utf-8")
print("wrote", out, "decompiled", len(fn.get("decompiled") or ""), "disassembly", len(fn.get("disassembly") or []))
