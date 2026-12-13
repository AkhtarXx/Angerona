import json
import sys

sys.path.insert(0, "/mnt/c/Users/hp/Desktop/angerona")

from src.agents.cloudflare_ai import AIResponse
from src.analysis.reconstructor import ReconstructConfig, reconstruct_binary


class FakeUsage:
    def as_dict(self):
        return {"calls": 1, "prompt_tokens": 1, "completion_tokens": 1}


class FakeClient:
    def __init__(self):
        self.usage = FakeUsage()

    def chat(self, conversation, **kwargs):
        payload = {
            "clean_name": "FUN_00402000",
            "prototype": "void FUN_00402000(void)",
            "types_and_structs": "",
            "code": "void FUN_00402000(void) { return; }",
            "summary": "stub smoke function",
            "security_notes": [],
            "test_vectors": [],
            "cli_test_cases": [],
        }
        return AIResponse(
            model="fake",
            reasoning_effort="low",
            content=json.dumps(payload),
        )


result = reconstruct_binary(
    "/mnt/c/Users/hp/Downloads/idman643build20.exe",
    ReconstructConfig(
        engine="ghidra",
        preexported_analysis=(
            "/mnt/c/Users/hp/Desktop/angerona/reversed/idman643build20_stub/"
            "code/analysis_installer_core.json"
        ),
        output_dir="/mnt/c/Users/hp/Desktop/angerona/reversed/reconstruct_stub_smoke",
        functions=["FUN_00402000"],
        max_functions=1,
        max_rounds=1,
        verify_behavior=False,
        run_security_review=False,
        symbolic_seeds=False,
        ddpf_fallback=False,
        module_clustering=False,
    ),
    ai_client=FakeClient(),
)
print(json.dumps(result.summary_metrics, indent=2))
print("project", result.project_dir)
print("whole", result.whole_build_status)
