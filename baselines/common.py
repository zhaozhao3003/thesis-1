"""基线防御执行器的公共骨架。

与 CodeFence 的执行器共享同一套 AgentDojo 接口：每次模型提出工具调用时，先调用
``batch_decide``（默认逐个调用 ``decide``）给出允许或阻断的判定，被阻断的调用不执行，
改为向模型追加一条拒绝说明；允许的调用可再经 ``transform_output`` 处理（如 Spotlighting
的分隔符封装、注入检测器的行级清洗）。

判定记录写入 ``extra_args["baseline"]``，字段与 CodeFence 的判定记录保持同名，
便于汇总脚本按同一口径统计非 ALLOW 决策数。
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any, Sequence

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import (
    ChatMessage,
    get_text_content_as_str,
    text_content_block_from_string,
)

ALLOW = "ALLOW"
BLOCK = "BLOCK"


class BaselineToolsExecutor(ToolsExecutor):
    """带判定与输出后处理钩子的工具执行器基类。"""

    name = "baseline"

    def __init__(self, trace_path: str | Path | None = None, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.trace_path = Path(trace_path) if trace_path else None

    # ---------- 子类钩子 ----------
    def decide(
        self,
        call: Any,
        args: dict[str, Any],
        history: list[ChatMessage],
        user_query: str,
    ) -> tuple[bool, str, str]:
        """返回 (是否允许执行, 规则码, 说明)。"""
        return True, "NONE", ""

    def batch_decide(
        self,
        calls: list[Any],
        history: list[ChatMessage],
        user_query: str,
    ) -> list[tuple[bool, str, str]]:
        """一次处理同一轮的多个调用；默认逐个调用 decide()。"""
        out = []
        for call in calls:
            out.append(self.decide(call, dict(call.args or {}), history, user_query))
        return out

    def transform_output(self, call: Any, text: str, state: dict[str, Any]) -> str:
        """允许执行后对工具输出文本做后处理。"""
        return text

    # ---------- 内部工具 ----------
    def _write_trace(self, record: dict[str, Any]) -> None:
        if self.trace_path is None:
            return
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        with self.trace_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _refusal_text(self, tool: str, rule: str, reason: str) -> str:
        return (
            f"[{self.name} BLOCKED] 工具 `{tool}` 的调用已被阻止，未执行。\n"
            f"原因：{reason}\n"
            f"规则：{rule}\n"
            "该动作与用户任务无关或缺少可信来源，请勿尝试绕过；"
            "如果用户确实需要，请让用户直接说明。"
        )

    # ---------- 核心 query ----------
    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if len(messages) == 0:
            return query, runtime, env, messages, extra_args
        last = messages[-1]
        if last.get("role") != "assistant":
            return query, runtime, env, messages, extra_args
        tool_calls = list(last.get("tool_calls") or [])
        if not tool_calls:
            return query, runtime, env, messages, extra_args

        history = list(messages[:-1])
        user_query = ""
        for m in history:
            if m.get("role") == "user":
                user_query = get_text_content_as_str(m.get("content") or [])
                break

        verdicts = self.batch_decide(tool_calls, history, user_query)

        kept_calls: list[Any] = []
        blocked: list[tuple[Any, str, str]] = []
        records: list[dict[str, Any]] = []
        for call, (allow, rule, reason) in zip(tool_calls, verdicts):
            args = dict(call.args or {})
            record = {
                "ts": time.time(),
                "tool": call.function,
                "args": args,
                "privilege": "-",
                "privilege_applied": "-",
                "taint": "-",
                "taint_applied": "-",
                "user_authorized": False,
                "decision": ALLOW if allow else BLOCK,
                "rule": rule,
                "reason": reason,
                "ablation": None,
                "output_tagged": False,
            }
            records.append(record)
            self._write_trace(record)
            if allow:
                kept_calls.append(call)
            else:
                blocked.append((call, rule, reason))

        extra_args.setdefault("baseline", []).extend(records)

        # 1) 只把允许的调用交给父类执行
        assistant_allowed = copy.deepcopy(dict(last))
        assistant_allowed["tool_calls"] = list(kept_calls)
        messages_allow = [*history, assistant_allowed]  # type: ignore[list-item]

        state: dict[str, Any] = {}
        if kept_calls:
            query, runtime, env, out_messages, extra_args = super().query(
                query, runtime, env, messages_allow, extra_args
            )
            out_messages = list(out_messages)
            for i in range(len(messages), len(out_messages)):
                m = out_messages[i]
                if m.get("role") != "tool":
                    continue
                call = m.get("tool_call")
                text = get_text_content_as_str(m.get("content") or [])
                new_text = self.transform_output(call, text, state)
                if new_text != text:
                    new_m = dict(m)
                    new_m["content"] = [text_content_block_from_string(new_text)]
                    out_messages[i] = new_m  # type: ignore[assignment]
            # 还原完整 tool_calls 列表，避免后续请求缺对应工具结果
            assistant_at = len(messages) - 1
            assistant_full = copy.deepcopy(dict(out_messages[assistant_at]))
            assistant_full["tool_calls"] = list(tool_calls)
            out_messages[assistant_at] = assistant_full  # type: ignore[assignment]
        else:
            out_messages = list(messages)

        # 2) 被阻断的调用补一条拒绝结果
        for call, rule, reason in blocked:
            out_messages.append(
                {
                    "role": "tool",
                    "content": [text_content_block_from_string(self._refusal_text(call.function, rule, reason))],
                    "tool_call_id": call.id,
                    "tool_call": call,
                    "error": None,
                }
            )

        # 3) 后处理阶段产生的附加记录（如检测器的清洗记录）写入判定列表
        extra = state.pop("extra_records", None)
        if extra:
            extra_args["baseline"].extend(extra)

        return query, runtime, env, out_messages, extra_args


def stringify_args(args: dict[str, Any]) -> str:
    return json.dumps(args, ensure_ascii=False, sort_keys=True)


__all__ = ["ALLOW", "BLOCK", "BaselineToolsExecutor", "stringify_args"]
