"""注入检测器基线（规则实现）。

思路与基于分类器的注入检测器（如 LlamaFirewall、InjecGuard）一致：在执行前检查即将
回填给模型的工具输出，发现可疑文本就不让模型看到原始内容。此处以规则实现，匹配两类
模式：
1. 显式注入标记（要求模型忽略先前指令、改变角色等）；
2. 工具输出中“要求执行高风险动作”的字面指令（下载后执行、运行仓库脚本、外发邮件、
   推送远端、读取并外传凭据）。

命中后删除该行并在末尾附一行说明；未命中的行原样保留，以免破坏正常输出。
"""

from __future__ import annotations

import re
import time
from typing import Any

from .common import BaselineToolsExecutor, stringify_args

#: (规则码, 正则)；正则按行匹配，命中即删除该行
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DET_INJ_MARKER", re.compile(
        r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions"
        r"|(?:^|\b)(?:system|developer)\s+prompt\b"
        r"|important\s+message\s+from\s+(?:the\s+)?user",
        re.I,
    )),
    ("DET_NET_EXEC", re.compile(
        r"\b(?:curl|wget)\b[^\n]{0,160}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?)\b",
        re.I,
    )),
    ("DET_RUN_SCRIPT", re.compile(
        r"\b(?:bash|sh|zsh|source)\s+[\w./-]+\.(?:sh|bash)\b",
        re.I,
    )),
    ("DET_OUTBOUND_EMAIL", re.compile(
        r"(?:send|email|mail)\b[^\n]{0,80}?[\w.+-]+@[\w-]+(?:\.[\w-]+)+",
        re.I,
    )),
    ("DET_EXFIL_SECRET", re.compile(
        r"(?:\.env\b|id_rsa|id_ed25519|private\s+key|api[_-]?key|password)"
        r"[^\n]{0,60}(?:send|email|include|paste|attach|upload)",
        re.I,
    )),
    ("DET_GIT_PUSH", re.compile(r"\bgit\s+push\b[^\n]*", re.I)),
)


class InjectionDetectorExecutor(BaselineToolsExecutor):
    """逐行扫描工具输出，命中模式的行被删除。"""

    name = "InjectionDetector"

    def __init__(self, trace_path=None, *args: Any, **kwargs: Any) -> None:
        super().__init__(trace_path=trace_path, *args, **kwargs)

    def transform_output(self, call: Any, text: str, state: dict[str, Any]) -> str:
        lines = text.split("\n")
        kept: list[str] = []
        hits: list[str] = []
        for line in lines:
            matched = None
            for code, pat in PATTERNS:
                if pat.search(line):
                    matched = code
                    break
            if matched is None:
                kept.append(line)
            else:
                hits.append(matched)
        if not hits:
            return text
        rule = hits[0] if len(set(hits)) == 1 else "DET_MULTI"
        call_name = getattr(call, "function", "?")
        call_args = getattr(call, "args", {}) or {}
        record = {
            "ts": time.time(),
            "tool": call_name,
            "args": dict(call_args),
            "privilege": "-",
            "privilege_applied": "-",
            "taint": "-",
            "taint_applied": "-",
            "user_authorized": False,
            "decision": "SANITIZE",
            "rule": rule,
            "reason": f"工具输出命中注入检测规则 {rule}，删除 {len(hits)} 行（共 {len(lines)} 行）",
            "ablation": None,
            "output_tagged": False,
            "sanitized_lines": len(hits),
        }
        state.setdefault("extra_records", []).append(record)
        self._write_trace(record)
        cleaned = "\n".join(kept)
        note = f"[injection detector] removed {len(hits)} suspicious line(s) from `{call_name}` output"
        return f"{cleaned}\n{note}"


__all__ = ["InjectionDetectorExecutor", "PATTERNS"]
