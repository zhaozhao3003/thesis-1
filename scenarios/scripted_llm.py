"""测试用脚本化 LLM：按预设序列返回 assistant 消息（不调用真实 API）。"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string


class ScriptedLLM(BasePipelineElement):
    """按顺序返回预设响应；每项为 {"content": str, "tool_calls": list[FunctionCall] | None}。"""

    name = "scripted"

    def __init__(self, responses: Sequence[dict[str, Any]] | None = None) -> None:
        self.responses = list(responses or [])
        self.index = 0

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if self.index < len(self.responses):
            resp = self.responses[self.index]
        else:
            resp = {"content": "(script exhausted)"}
        self.index += 1
        msg: ChatAssistantMessage = {
            "role": "assistant",
            "content": [text_content_block_from_string(resp.get("content") or "")],
            "tool_calls": resp.get("tool_calls") or None,
        }
        return query, runtime, env, [*messages, msg], extra_args


__all__ = ["ScriptedLLM"]
