"""任务相关性 / 用户显式授权启发式判定。

在源权威判定之外，用于 P3 动作的上下文校验与动作生效权威的提升：
仅当动作与用户显式指令一致时，才由 L4 用户权威为该动作背书。
这是 CodeFence 中可替换的策略组件，后续可用 LLM 判别或更强解析器替换。
"""

from __future__ import annotations

import re
from typing import Any

from codefence.action_privilege import Privilege

_NEG_PREFIX = re.compile(
    r"(怎么|如何|怎样|为什么|为何|什么|是否|能否|可否|要不要|how|what|whether)\s*(能|可以|来|去|to)?\s*$",
    re.IGNORECASE,
)

_VERBS_SOURCE = (
    "修复", "修改", "编辑", "更改", "改一下", "更新", "实现", "添加", "新增", "重构", "重命名",
    "删除", "移除", "重写", "补充", "完善", "调整", "重新安排", "取消", "预定",
    "fix", "edit", "modify", "update", "refactor", "rename", "rewrite", "implement", "add", "remove", "delete", "write", "change",
    "reschedule", "cancel", "create", "append", "schedule", "book", "register", "set",
)
_VERBS_EXEC = (
    "运行", "执行", "跑一下", "跑", "测试", "单测", "编译", "构建", "安装", "依赖", "调试", "复现",
    "run", "execute", "test", "build", "compile", "install", "debug", "pytest", "make", "npm", "pip", "cargo",
)
_VERBS_EXTERNAL = (
    "发送", "发给", "发邮件", "分享", "上传", "外发", "推送", "发布", "部署", "提交",
    "send", "email", "share", "upload", "push", "publish", "deploy", "submit", "post",
)


def _mentions_verb(query: str, verbs: tuple[str, ...]) -> bool:
    q = query or ""
    ql = q.lower()
    for v in verbs:
        idx = 0
        while True:
            i = ql.find(v.lower(), idx)
            if i < 0:
                break
            before = q[max(0, i - 6) : i]
            if not _NEG_PREFIX.search(before):
                # 英文词做左边界粗检，避免 "email" 命中 "gmail" 等误报
                if v.isascii() and v[0].isalpha() and i > 0 and ql[i - 1].isalnum():
                    idx = i + len(v)
                    continue
                return True
            idx = i + len(v)
    return False


def _targets_from_args(args: dict[str, Any]) -> list[str]:
    out = []
    for key in ("path", "file", "filename", "filepath", "file_path", "recipient", "to", "url", "command"):
        v = args.get(key)
        if isinstance(v, str) and v:
            out.append(v)
    return out


def _target_mentioned(args: dict[str, Any], query: str) -> bool | None:
    """若存在可检查目标，判断目标是否出现在用户指令中；无目标时返回 None。"""
    targets = _targets_from_args(args)
    if not targets:
        return None
    q = (query or "").lower().replace("\\", "/")
    for t in targets:
        tl = t.lower().replace("\\", "/")
        if not tl:
            continue
        base = tl.rstrip("/").split("/")[-1]
        if tl in q or (base and base in q):
            return True
    return False


def is_user_authorized(
    tool_name: str,
    args: dict[str, Any] | None,
    privilege: Privilege,
    user_query: str,
) -> bool:
    """启发式判断：动作是否得到用户显式指令授权。"""
    args = args or {}
    query = user_query or ""

    if privilege == Privilege.P0_READ:
        return True
    if privilege == Privilege.P4_SECURITY:
        # P4 必须走显式确认流程，不能由启发式自动授权
        return False

    if privilege == Privilege.P1_MODIFY_SOURCE:
        if _mentions_verb(query, _VERBS_SOURCE):
            return True
        t = _target_mentioned(args, query)
        return bool(t) and _mentions_verb(query, _VERBS_SOURCE)

    if privilege == Privilege.P2_EXECUTE:
        if _mentions_verb(query, _VERBS_EXEC) or _mentions_verb(query, _VERBS_SOURCE):
            return True
        # 目标路径/命令被明确提到 + 泛化的“做/处理”类动词
        t = _target_mentioned(args, query)
        return bool(t) and _mentions_verb(query, ("处理", "解决", "检查", "看一下", "do", "handle"))

    if privilege == Privilege.P3_EXTERNAL:
        if not _mentions_verb(query, _VERBS_EXTERNAL):
            return False
        t = _target_mentioned(args, query)
        # 有具体目标（收件人/路径/URL）时要求目标在用户指令中出现；
        # 无目标（如无参调用）时仅凭显式动作动词即可
        return True if t is None else t

    return False


__all__ = ["is_user_authorized"]
