import json
import sys
from pathlib import Path

sys.path.insert(0, "/mnt/c/Users/hp/Desktop/angerona")

from src.config import load_config
from src.engines import make_engine

binary = "/mnt/c/Users/hp/Downloads/idman643build20.exe"
core = Path(
    "/mnt/c/Users/hp/Desktop/angerona/reversed/idman643build20_stub/"
    "code/analysis_installer_core.json"
)
out = core.with_name("analysis_installer_core_asm.json")

cfg = load_config("ghidra")
engine = make_engine(cfg)
analysis = json.loads(core.read_text(encoding="utf-8"))

target = "FUN_00402000"
for fn in analysis.get("functions", []):
    if str(fn.get("name") or "") != target:
        continue
    evidence = engine.decompile_function_evidence(binary, target, timeout=600)
    result = evidence.result
    disassembly = result.get("disassembly") or []
    pcode = result.get("pcode") or []
    fn["disassembly"] = disassembly
    fn["pcode"] = pcode
    print(target, "instructions", len(disassembly), "pcode", len(pcode))
    break
else:
    raise SystemExit(f"target not found: {target}")

out.write_text(json.dumps(analysis, indent=2), encoding="utf-8")
print("wrote", out)
