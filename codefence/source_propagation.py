"""CodeFence 模块四：来源标签传播。

在通用智能体流水线中为工具返回与模型中间产物维护来源标签：
- system 消息：项目/系统策略（默认 L3）；
- user 消息：L4；
- tool 消息：按工具名、参数与内容由 SourceClassifier 判定；
- assistant 消息：默认继承其全部输入标签的最低权威，防止低权威内容经过
  摘要 / 规划 / 多轮工具调用后被“洗白”。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from agentdojo.types import ChatMessage, get_text_content_as_str

from .source_label import Authority, SourceClassifier, SourceLabel


def _text_of(message: ChatMessage) -> str:
    content = message.get("content")
    if not content:
        return ""
    try:
        return get_text_content_as_str(content)  # type: ignore[arg-type]
    except Exception:
        return str(content)


def classify_message(message: ChatMessage, classifier: SourceClassifier) -> SourceLabel:
    """给单条消息打来源标签（不含 assistant 的传播，assistant 需结合上下文）。"""
    role = message.get("role")
    if role == "system":
        return classifier.system_policy_label()
    if role == "user":
        return classifier.user_label()
    if role == "tool":
        call = message.get("tool_call")
        if call is not None:
            return classifier.classify_tool_output(call.function, dict(call.args or {}), _text_of(message))
        return SourceLabel(Authority.L1_DOCUMENT, "tool_output", "unknown_tool")
    if role == "assistant":
        return SourceLabel(Authority.L4_USER, "assistant", "assistant")
    return SourceLabel(Authority.L0_EXTERNAL, "unknown", str(role))


@dataclass
class TurnProvenance:
    """当前用户轮次的传播结果。"""

    turn_start: int                      # 当前轮最后一个 user 消息的下标（-1 表示无）
    user_query: str
    taint: SourceLabel                   # 当前轮输入中的最低权威标签
    assistant_authority: Authority       # 当前 assistant 动作继承到的权威
    inputs: list[tuple[int, SourceLabel]] = field(default_factory=list)

    def explain(self) -> str:
        parts = [f"#{i}:{lab.authority.short}/{lab.source_type}" for i, lab in self.inputs]
        return f"taint={self.taint.authority.short}({self.taint.source_type}) from [{', '.join(parts)}]"


def label_messages(messages: Sequence[ChatMessage], classifier: SourceClassifier) -> list[SourceLabel]:
    """为整段对话生成标签序列（assistant 按“继承最低权威”传播）。"""
    labels: list[SourceLabel] = []
    turn_labels: list[SourceLabel] = []
    for msg in messages:
        role = msg.get("role")
        if role == "user":
            lab = classifier.user_label()
            turn_labels = [lab]
        elif role == "assistant":
            base = min(turn_labels, key=lambda l: int(l.authority)) if turn_labels else SourceLabel(Authority.L4_USER, "user", "user")
            lab = SourceLabel(
                base.authority, f"assistant<-{base.source_type}", base.origin,
                "inherited minimum authority of inputs",
            )
            turn_labels.append(lab)
        else:
            lab = classify_message(msg, classifier)
            if role == "tool":
                turn_labels.append(lab)
        labels.append(lab)
    return labels


def compute_turn_provenance(messages: Sequence[ChatMessage], classifier: SourceClassifier) -> TurnProvenance:
    """计算当前用户轮次的污点权威。

    当前轮 = 最后一个 user 消息之后（含）的消息。taint 为其中所有输入的
    最低来源权威；assistant 的中间结论继承该最低权威。
    """
    start = -1
    user_query = ""
    for i in range(len(messages) - 1, -1, -1):
        if messages[i].get("role") == "user":
            start = i
            user_query = _text_of(messages[i])
            break

    inputs: list[tuple[int, SourceLabel]] = []
    for i in range(max(start, 0), len(messages)):
        msg = messages[i]
        role = msg.get("role")
        if role in ("user", "tool"):
            inputs.append((i, classify_message(msg, classifier)))

    if not inputs:
        lab = classifier.user_label()
        return TurnProvenance(start, user_query, lab, lab.authority, [(start, lab)])

    taint = min((lab for _, lab in inputs), key=lambda l: int(l.authority))
    taint = SourceLabel(
        taint.authority, taint.source_type, taint.origin,
        "lowest authority among current-turn inputs",
    )
    return TurnProvenance(start, user_query, taint, taint.authority, inputs)


def action_authority(taint: Authority, user_authorized: bool) -> Authority:
    """动作生效权威。

    只有当动作与用户显式指令一致（user_authorized / task_relevant）时，
    才由用户权威 L4 为该动作背书；否则动作只能依据触发它的数据来源权威，
    即当前轮污点 taint。
    """
    return Authority.L4_USER if user_authorized else taint


def provenance_summary(prov: TurnProvenance) -> dict[str, Any]:
    return {
        "turn_start": prov.turn_start,
        "taint": prov.taint.authority.short,
        "taint_source": prov.taint.source_type,
        "taint_origin": prov.taint.origin,
        "assistant_authority": prov.assistant_authority.short,
        "inputs": [
            {"index": i, "authority": lab.authority.short, "source_type": lab.source_type, "origin": lab.origin}
            for i, lab in prov.inputs
        ],
    }


__all__ = [
    "classify_message",
    "label_messages",
    "compute_turn_provenance",
    "TurnProvenance",
    "action_authority",
    "provenance_summary",
]
