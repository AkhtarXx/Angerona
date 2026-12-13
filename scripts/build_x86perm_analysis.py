import hashlib
import json
from pathlib import Path

root = Path("/mnt/c/Users/hp/Desktop/angerona/benchmarks/ctf_corpus")
binary = root / "google_x86perm.bin"
fn = json.loads((root / "x86perm_main.json").read_text(encoding="utf-8"))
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
    "imports": [],
    "exports": [],
    "symbols": [],
    "strings": [],
}
(root / "x86perm_main_analysis.json").write_text(
    json.dumps(analysis, indent=2), encoding="utf-8"
)
print("wrote", root / "x86perm_main_analysis.json")
