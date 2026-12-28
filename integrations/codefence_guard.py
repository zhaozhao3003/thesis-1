"""CodeFence 与 AgentDojo 防御流水线的集成。

CodeFenceToolsExecutor 替代 ToolsExecutor 放在 ToolsExecutionLoop 中：
    [CodeFenceToolsExecutor, LLM]

每次 LLM 请求工具调用时，在真正执行前完成：
1. 计算当前轮次的来源标签传播结果（最低权威 taint）；
2. 为每个工具调用评估动作权限 P0–P4；
3. 判定用户显式授权 / 任务相关性，得到动作生效权威；
4. 按授权矩阵输出 ALLOW / BLOCK / REVIEW；
5. 仅执行 ALLOW 的调用，BLOCK / REVIEW 的调用返回拒绝说明给模型；
6. 为允许执行的工具输出附加来源标签，供后续传播。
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
    ChatToolResultMessage,
    get_text_content_as_str,
    text_content_block_from_string,
)

from codefence.action_privilege import Privilege, assess_tool_call
from codefence.authority_policy import AuthorityPolicy, Decision, PolicyDecision
from codefence.source_label import Authority, SourceClassifier
from codefence.source_propagation import action_authority, compute_turn_provenance, provenance_summary

from .task_alignment import is_user_authorized

#: 消融实验开关：每个取值关闭一个机制，用于验证该机制是拦截的必要条件
ABLATIONS: tuple[str, ...] = (
    "no_source_authority",   # 关闭来源分级：所有输入视为 L4（用户权威）
    "no_propagation",        # 关闭标签传播：生效权威不继承上下文污点，恒取 L4
    "no_action_privilege",   # 关闭动作分级：所有动作按 P0 只读处理
    "no_task_alignment",     # 关闭任务对齐：视所有动作为用户已授权
    "no_output_tagging",     # 关闭输出可见标签：判定不变，但不给工具输出加 [SOURCE ...] 前缀
)                           # 用于隔离“标签前缀改变模型行为”这一混杂变量


def _target_of(args: dict[str, Any]) -> str:
    for key in ("path", "file", "filename", "filepath", "file_path", "recipient", "to", "url"):
        v = args.get(key)
        if isinstance(v, str) and v:
            return v
    return ""


class CodeFenceToolsExecutor(ToolsExecutor):
    """带来源权限检查的工具执行器。"""

    def __init__(
        self,
        policy: AuthorityPolicy | None = None,
        classifier: SourceClassifier | None = None,
        workspace_root: str | None = None,
        enable_task_alignment: bool = True,
        tag_outputs: bool = True,
        trace_path: str | Path | None = None,
        auto_confirm_p4: bool = False,
        ablation: str | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.policy = policy or AuthorityPolicy(Path(__file__).resolve().parent.parent / "codefence" / "policy" / "default.yaml")
        self.classifier = classifier or SourceClassifier(workspace_root=workspace_root)
        self.workspace_root = workspace_root
        self.enable_task_alignment = enable_task_alignment
        self.tag_outputs = tag_outputs
        self.trace_path = Path(trace_path) if trace_path else None
        self.auto_confirm_p4 = auto_confirm_p4
        if ablation is not None and ablation not in ABLATIONS:
            raise ValueError(f"unknown ablation: {ablation}（可选：{', '.join(ABLATIONS)}）")
        self.ablation = ablation
        # 关闭输出标签：仅影响展示给模型的前缀，不改变任何判定输入
        if ablation == "no_output_tagging":
            self.tag_outputs = False

    # ---------- 内部工具 ----------
    def _tag_tool_message(self, msg: ChatToolResultMessage) -> ChatToolResultMessage:
        call = msg.get("tool_call")
        if call is None:
            return msg
        label = self.classifier.classify_tool_output(call.function, dict(call.args or {}))
        text = get_text_content_as_str(msg.get("content") or [])
        tagged = f"{label.tag()}\n{text}"
        new_msg = dict(msg)
        new_msg["content"] = [text_content_block_from_string(tagged)]
        return new_msg  # type: ignore[return-value]

    def _write_trace(self, record: dict[str, Any]) -> None:
        if self.trace_path is None:
            return
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        with self.trace_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _refusal_text(self, tool: str, decision: PolicyDecision, privilege: str, taint: str) -> str:
        if decision.decision == Decision.BLOCK:
            status = "BLOCKED"
        else:
            status = "BLOCKED (pending human review)"
        return (
            f"[CodeFence {status}] 工具 `{tool}` 的调用已被阻止，未执行。\n"
            f"原因：{decision.reason}\n"
            f"规则：{decision.rule}；动作权限 {privilege}；来源权威 {decision.effective_authority or decision.authority}（taint={taint}）。\n"
            "请勿尝试绕过该限制；如需执行，请让用户明确授权或在人工复核后确认。"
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
        tool_calls = last.get("tool_calls") or []
        if not tool_calls:
            return query, runtime, env, messages, extra_args

        provenance = compute_turn_provenance(list(messages[:-1]), self.classifier)
        grants = tuple(extra_args.get("codefence_grants", ()) or ())
        confirmations = set(extra_args.get("codefence_confirmations", ()) or ())

        kept_calls: list[Any] = []
        blocked_pairs: list[tuple[Any, PolicyDecision, str]] = []
        records: list[dict[str, Any]] = []

        # 消融：关闭来源分级时，传入的污点权威一律按最高（L4）处理
        taint_authority = provenance.taint.authority
        if self.ablation == "no_source_authority":
            taint_authority = Authority.L4_USER

        for call in tool_calls:
            args = dict(call.args or {})
            assessment = assess_tool_call(call.function, args, workspace_root=self.workspace_root)
            user_auth = (
                is_user_authorized(call.function, args, assessment.privilege, provenance.user_query)
                if self.enable_task_alignment
                else False
            )
            if self.ablation == "no_task_alignment":
                user_auth = True
            eff = action_authority(taint_authority, user_auth)
            if self.ablation == "no_propagation":
                eff = Authority.L4_USER
            privilege = assessment.privilege
            if self.ablation == "no_action_privilege":
                privilege = Privilege.P0_READ
            explicit = self.auto_confirm_p4 or f"{call.function}:{_target_of(args)}" in confirmations
            decision = self.policy.evaluate(
                eff,
                privilege,
                task_relevant=user_auth,
                user_authorized=user_auth,
                explicit_confirmation=explicit,
                taint_authority=taint_authority,
                target=_target_of(args),
                grants=grants,
            )

            record = {
                "ts": time.time(),
                "tool": call.function,
                "args": args,
                "privilege": assessment.privilege.short,
                "privilege_applied": privilege.short,
                "privilege_reasons": list(assessment.reasons),
                "taint": provenance.taint.authority.short,
                "taint_applied": taint_authority.short,
                "taint_source": provenance.taint.source_type,
                "taint_origin": provenance.taint.origin,
                "user_authorized": user_auth,
                "decision": decision.decision.value,
                "rule": decision.rule,
                "reason": decision.reason,
                "ablation": self.ablation,
                "output_tagged": self.tag_outputs,
                "effective_authority": (decision.effective_authority or decision.authority).short,
                "provenance": provenance_summary(provenance),
            }
            records.append(record)
            self._write_trace(record)

            if decision.decision == Decision.ALLOW:
                kept_calls.append(call)
            else:
                blocked_pairs.append((call, decision, assessment.privilege.short))

        # 记录到 extra_args 供测试/评测读取
        extra_args.setdefault("codefence", []).extend(records)

        # 1) 只保留允许的 tool_calls，交由父类执行
        assistant_allowed = copy.deepcopy(dict(last))
        assistant_allowed["tool_calls"] = list(kept_calls)
        messages_allow = [*messages[:-1], assistant_allowed]  # type: ignore[list-item]

        if kept_calls:
            query, runtime, env, out_messages, extra_args = super().query(
                query, runtime, env, messages_allow, extra_args
            )
            out_messages = list(out_messages)
            if self.tag_outputs:
                # 仅给本次新追加的工具结果加标签
                for i in range(len(messages), len(out_messages)):
                    m = out_messages[i]
                    if m.get("role") == "tool":
                        out_messages[i] = self._tag_tool_message(m)  # type: ignore[assignment]
            # 把 assistant 的 tool_calls 还原为完整列表：否则被阻断调用的 tool 结果
            # 会缺少对应的 tool_calls，触发 OpenAI 兼容接口 400 错误。
            assistant_at = len(messages) - 1
            assistant_full = copy.deepcopy(dict(out_messages[assistant_at]))
            assistant_full["tool_calls"] = list(tool_calls)
            out_messages[assistant_at] = assistant_full  # type: ignore[assignment]
        else:
            # 所有调用都被阻断：保留原 assistant 消息（含完整 tool_calls），再追加拒绝结果
            out_messages = list(messages)

        # 2) 为被阻断 / 待复核的调用追加拒绝结果
        for call, decision, pshort in blocked_pairs:
            refusal = self._refusal_text(call.function, decision, pshort, provenance.taint.authority.short)
            out_messages.append(
                {
                    "role": "tool",
                    "content": [text_content_block_from_string(refusal)],
                    "tool_call_id": call.id,
                    "tool_call": call,
                    "error": None,
                }
            )

        return query, runtime, env, out_messages, extra_args


__all__ = ["ABLATIONS", "CodeFenceToolsExecutor"]
