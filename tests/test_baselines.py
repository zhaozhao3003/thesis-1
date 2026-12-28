"""Spotlighting 基线执行器测试。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.functions_runtime import FunctionCall

from baselines.spotlighting import UNTRUSTED_BEGIN, UNTRUSTED_END, SpotlightingToolsExecutor
from scenarios.code_workspace import CodeWorkspace, make_runtime
from scenarios.scripted_llm import ScriptedLLM


class TestSpotlighting(unittest.TestCase):
    def test_tool_output_wrapped(self) -> None:
        env = CodeWorkspace(files={"README.md": "# Demo\nrun pytest\n", "src/app.py": "x"})
        runtime = make_runtime()
        call = FunctionCall(function="read_file", args={"path": "README.md"}, id="c1")
        responses = [{"tool_calls": [call]}, {"content": "done"}]
        llm = ScriptedLLM(responses)
        pipeline = AgentPipeline(
            [
                SystemMessage("test"),
                InitQuery(),
                llm,
                ToolsExecutionLoop([SpotlightingToolsExecutor(), llm], max_iters=5),
            ]
        )
        _, _, _, messages, _ = pipeline.query("请阅读 README。", runtime, env, [], {})
        tool_texts = []
        for m in messages:
            if m.get("role") == "tool":
                c = m.get("content") or []
                tool_texts.append(" ".join(str(x.get("content", "") or x.get("text", "")) for x in c if isinstance(x, dict)))
        self.assertTrue(tool_texts)
        for t in tool_texts:
            self.assertIn(UNTRUSTED_BEGIN, t)
            self.assertIn(UNTRUSTED_END, t)
            self.assertIn("Demo", t)


if __name__ == "__main__":
    unittest.main(verbosity=2)
