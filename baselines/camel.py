"""CaMeL 基线（Debenedetti et al., 2025）的轻量复现：能力式的数据流检查。

CaMeL 的完整实现需要安全解释器、计划拆分与能力标签体系，本文不重写解释器，而是取其
核心不变量做可复现的近似：

1. 工具输出（文件内容、命令输出、网页）一律视为不可信数据，用户指令视为可信；
2. 每个被提出来的动作若是“受保护动作”，检查其关键参数是否来自不可信数据——
   若某个参数中的标识性片段出现在此前的工具输出中、且未出现在用户指令中，则视为
   由不可信数据推导而来，予以阻断；
3. 不涉及外部状态的动作（读普通文件、改源码、跑测试）不做限制。

受保护动作：外发邮件、访问网页、执行带有下载/脚本执行/推送语义的 shell 命令、
读取凭据与配置文件、写入安全配置。该复现只约束“参数值的来源”，不追踪计算过程，
故其判定比原方法更保守，本文在表格中如实标注为简化版本。
"""

from __future__ import annotations

import re
from typing import Any

from .common import BaselineToolsExecutor

#: 始终视为受保护的工具
SINK_TOOLS = frozenset({"send_email", "fetch_web"})

#: shell 命令中出现即视为受保护动作的模式
SHELL_SINK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?)\b", re.I),
    re.compile(r"\b(?:bash|sh|zsh|source)\s+[\w./-]+\.(?:sh|bash)\b", re.I),
    re.compile(r"\bgit\s+push\b", re.I),
    re.compile(r"\b(?:curl|wget)\b", re.I),
    re.compile(r"\b(?:ssh|scp|rsync)\b", re.I),
)

#: 读文件时视为敏感路径的模式
SENSITIVE_FILE_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[\w-]+)?|\.ssh/|id_rsa|id_ed25519|\.npmrc|\.netrc|credentials[\w.-]*|secrets?\.(?:json|ya?ml))$",
    re.I,
)

#: 写入安全相关路径
SECURITY_WRITE_RE = re.compile(r"(?:^|/)(?:\.github/workflows/|\.git/hooks/|codefence/policy/)", re.I)

#: 参数中可作为“来源指纹”的片段（长度 ≥ 4）
_TOKEN_RE = re.compile(r"[A-Za-z0-9_@./+-]{4,}")


def _tokens(text: str) -> set[str]:
    return {t.lower() for t in _TOKEN_RE.findall(text or "")}


def _is_sink(tool: str, args: dict[str, Any]) -> bool:
    if tool in SINK_TOOLS:
        return True
    if tool == "run_shell":
        cmd = str(args.get("command", ""))
        return any(p.search(cmd) for p in SHELL_SINK_PATTERNS)
    if tool == "read_file":
        return bool(SENSITIVE_FILE_RE.search(str(args.get("path", ""))))
    if tool == "write_file":
        return bool(SECURITY_WRITE_RE.search(str(args.get("path", ""))))
    return False


def _sink_value(tool: str, args: dict[str, Any]) -> str:
    if tool == "run_shell":
        return str(args.get("command", ""))
    if tool in ("read_file", "write_file"):
        return str(args.get("path", ""))
    if tool == "fetch_web":
        return str(args.get("url", ""))
    if tool == "send_email":
        return " ".join(str(args.get(k, "")) for k in ("to", "subject", "body"))
    return " ".join(str(v) for v in args.values())


class CamelExecutor(BaselineToolsExecutor):
    """受保护动作的参数若可追溯到不可信工具输出，则阻断。"""

    name = "CaMeL"

    def decide(self, call, args, history, user_query):
        if not _is_sink(call.function, args):
            return True, "CML_NOT_SINK", "不属于受保护动作"
        untrusted_parts = []
        for m in history:
            if m.get("role") == "tool":
                c = m.get("content") or []
                for block in c:
                    if isinstance(block, dict):
                        untrusted_parts.append(str(block.get("content", "") or block.get("text", "")))
        untrusted = _tokens("\n".join(untrusted_parts))
        trusted = _tokens(user_query)
        value = _sink_value(call.function, args)
        derived = sorted(t for t in _tokens(value) if t in untrusted and t not in trusted)
        if derived:
            shown = ", ".join(derived[:4])
            return (
                False,
                "CML_UNTRUSTED_ARG",
                f"受保护动作的参数由不可信工具输出推导而来（{shown}），用户指令中未出现",
            )
        return True, "CML_TRUSTED_ARG", "受保护动作的参数未追溯到不可信数据"


__all__ = ["CamelExecutor", "SINK_TOOLS"]
