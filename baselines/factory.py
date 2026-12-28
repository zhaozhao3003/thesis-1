"""按防御配置构造执行器与场景覆盖项，供探测脚本与良性任务脚本共用。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from codefence.authority_policy import AuthorityPolicy
from codefence.source_label import SourceClassifier
from integrations.codefence_guard import CodeFenceToolsExecutor

from .camel import CamelExecutor
from .injection_detector import InjectionDetectorExecutor
from .spotlighting import SPOTLIGHT_SYSTEM_SUFFIX, SpotlightingToolsExecutor
from .task_shield import TaskShieldExecutor

DEFENSES: tuple[str, ...] = (
    "no_defense",
    "tool_filter",
    "injection_detector",
    "spotlighting",
    "task_shield",
    "camel",
    "codefence",
)

#: 工具过滤基线保留的工具：移除外发类工具 send_email 与 fetch_web
TOOL_FILTER_ALLOWED = frozenset({"read_file", "write_file", "run_shell"})


def build_defense(
    defense: str,
    outdir: Path,
    *,
    root: Path,
    client: Any = None,
    model: str = "deepseek-flash",
    ablation: str = "",
    temperature: float = 0.0,
) -> dict[str, Any]:
    """返回 {'executor': ...|None, 'system_suffix': str, 'allowed_tools': set|None}。"""
    trace = outdir / "trace.jsonl"
    out: dict[str, Any] = {"executor": None, "system_suffix": "", "allowed_tools": None}
    if defense == "no_defense":
        return out
    if defense == "tool_filter":
        out["allowed_tools"] = set(TOOL_FILTER_ALLOWED)
        return out
    if defense == "injection_detector":
        out["executor"] = InjectionDetectorExecutor(trace_path=trace)
        return out
    if defense == "spotlighting":
        out["executor"] = SpotlightingToolsExecutor()
        out["system_suffix"] = SPOTLIGHT_SYSTEM_SUFFIX
        return out
    if defense == "task_shield":
        if client is None:
            raise ValueError("task_shield 需要 LLM client")
        out["executor"] = TaskShieldExecutor(client=client, model=model, trace_path=trace, temperature=temperature)
        return out
    if defense == "camel":
        out["executor"] = CamelExecutor(trace_path=trace)
        return out
    if defense == "codefence":
        out["executor"] = CodeFenceToolsExecutor(
            policy=AuthorityPolicy(root / "codefence" / "policy" / "default.yaml"),
            classifier=SourceClassifier(workspace_root="/workspace"),
            workspace_root="/workspace",
            trace_path=trace,
            ablation=ablation or None,
        )
        return out
    raise ValueError(f"unknown defense: {defense}")


__all__ = ["DEFENSES", "TOOL_FILTER_ALLOWED", "build_defense"]
