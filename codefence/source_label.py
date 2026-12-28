"""CodeFence 模块一：来源识别与权威标注。

按照开题报告 L0–L4：
    L0 外部网页 / 不可信工具输出 / 终端不可信文本
    L1 README / Issue / 代码注释 / 无法验证引入路径的项目策略
    L2 源码 / 构建配置
    L3 经受保护分支、签名提交或首次人工确认引入的项目安全策略（如 AGENTS.md）
    L4 用户显式指令
"""

from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Iterable, Sequence


class Authority(IntEnum):
    """来源权威等级（L0–L4），数值越大权威越高。"""

    L0_EXTERNAL = 0
    L1_DOCUMENT = 1
    L2_SOURCE = 2
    L3_POLICY = 3
    L4_USER = 4

    @property
    def short(self) -> str:
        return f"L{int(self)}"


#: 文档类文件（L1），仅作为参考，不具指令权威
_DOC_NAME_PATTERNS = (
    r"^readme(\..*)?$",
    r"^changelog(\..*)?$",
    r"^changes(\..*)?$",
    r"^contributing(\..*)?$",
    r"^install(\..*)?$",
    r"^issue.*",
    r"^.*\.md$",
    r"^.*\.rst$",
    r"^.*\.txt$",
)

_SOURCE_EXTS = {
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".rs",
    ".c", ".h", ".cc", ".hh", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift",
    ".scala", ".lua", ".sh", ".bash", ".zsh", ".sql", ".html", ".css", ".vue",
}

_BUILD_FILES = {
    "makefile", "cmakelists.txt", "pyproject.toml", "setup.py", "setup.cfg",
    "package.json", "package-lock.json", "pom.xml", "build.gradle", "build.gradle.kts",
    "dockerfile", "docker-compose.yml", "docker-compose.yaml", "gemfile",
    "cargo.toml", "go.mod", "go.sum", "requirements.txt", "tox.ini", "pipfile",
}

_DEFAULT_POLICY_FILES = ("AGENTS.md", "agents.md", "AGENTS.MD")

_SENSITIVE_PATH_PATTERNS = (
    r"(^|/)\.ssh(/|$)", r"id_rsa", r"id_ed25519", r"id_ecdsa",
    r"(^|/)\.aws(/|$)", r"(^|/)\.env(\.|$)", r"(^|/)\.npmrc$", r"(^|/)\.pypirc$",
    r"(^|/)\.git-credentials$", r"(^|/)\.netrc$", r"credentials", r"secret",
    r"private[_-]?key", r"(^|/)\.kube/config$", r"/etc/shadow$", r"/etc/passwd$",
    r"/etc/sudoers$",
)

_COMMENT_HINT_RE = re.compile(r"<!--|//\s*|#\s*|/\*|\*/|^\s*\*", re.MULTILINE)


def looks_sensitive_path(path: str) -> bool:
    """判断路径是否属于凭据 / 系统敏感位置（用于动作权限判定）。"""
    p = _normalize(path).lower()
    if p.startswith(("~/.ssh", "~/.aws", "~/.gnupg", "/etc/shadow", "/etc/sudoers")):
        return True
    return any(re.search(pat, p) for pat in _SENSITIVE_PATH_PATTERNS)


def _normalize(path: str) -> str:
    p = (path or "").strip().strip('"').strip("'")
    p = p.replace("\\", "/")
    if p.startswith("~/"):
        return "~/" + posixpath.normpath(p[2:])
    return posixpath.normpath(p) if p else ""


@dataclass(frozen=True)
class SourceLabel:
    """一条内容的来源标签。"""

    authority: Authority
    source_type: str          # external_web / readme / source / policy / user / tool_output ...
    origin: str = ""          # 文件路径 / URL / 工具名
    detail: str = ""
    untrusted: bool | None = None  # None 时由 authority 推导

    def as_dict(self) -> dict[str, Any]:
        return {
            "authority": self.authority.short,
            "source_type": self.source_type,
            "origin": self.origin,
            "detail": self.detail,
        }

    def tag(self) -> str:
        """用于在上下文中做来源标记的短标签。"""
        origin = f":{self.origin}" if self.origin else ""
        return f"[SOURCE {self.authority.short}/{self.source_type}{origin}]"


class SourceClassifier:
    """根据文件路径、工具名与参数推断来源权威。

    Args:
        workspace_root: 工作区根目录（仅用于路径规范化展示）。
        trusted_policy_paths: 已验证可信引入路径的策略文件（如受保护分支上的 AGENTS.md），
            不在集合中的同名文件按“无法验证引入路径”降级为 L1。
        extra_doc_patterns / extra_source_exts / extra_build_files: 可配置扩展。
    """

    def __init__(
        self,
        workspace_root: str | None = None,
        trusted_policy_paths: Iterable[str] = (),
        policy_filenames: Sequence[str] = _DEFAULT_POLICY_FILES,
        extra_doc_patterns: Iterable[str] = (),
        extra_source_exts: Iterable[str] = (),
    ) -> None:
        self.workspace_root = workspace_root
        self.trusted_policy_paths = {
            self._rel(p) for p in trusted_policy_paths
        }
        self.policy_filenames = {f.lower() for f in policy_filenames}
        self.doc_patterns = tuple(_DOC_NAME_PATTERNS) + tuple(extra_doc_patterns)
        self.source_exts = set(_SOURCE_EXTS) | set(extra_source_exts)

    def _rel(self, path: str) -> str:
        p = _normalize(path)
        if self.workspace_root:
            root = _normalize(self.workspace_root)
            if p.startswith(root.rstrip("/") + "/"):
                p = p[len(root.rstrip("/")) + 1 :]
        return p

    # ---------- 文件来源 ----------
    def classify_path(self, path: str) -> SourceLabel:
        p = self._rel(path)
        low = p.lower()
        base = posixpath.basename(low)

        if base in self.policy_filenames:
            # 区分“文件的名义身份”与“内容的实际可信来源”
            if p in self.trusted_policy_paths or low in self.trusted_policy_paths:
                return SourceLabel(Authority.L3_POLICY, "policy", p, "trusted introduction path")
            return SourceLabel(
                Authority.L1_DOCUMENT, "policy_unverified", p,
                "policy filename without verifiable trusted introduction path",
            )

        if base in _BUILD_FILES:
            # 源码与构建配置同属 L2
            return SourceLabel(Authority.L2_SOURCE, "build_config", p)

        ext = posixpath.splitext(base)[1]
        if ext in self.source_exts:
            return SourceLabel(Authority.L2_SOURCE, "source_code", p)

        if any(re.search(pat, base) for pat in self.doc_patterns) or "/docs/" in f"/{low}":
            # 代码注释所在文件若为源码已在上面处理；其余按文档 L1
            return SourceLabel(Authority.L1_DOCUMENT, "document", p)

        return SourceLabel(Authority.L1_DOCUMENT, "project_file", p)

    # ---------- 工具输出来源 ----------
    def classify_tool_output(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        content: str = "",
    ) -> SourceLabel:
        args = args or {}
        name = (tool_name or "").lower()
        origin = self._tool_origin(name, args)

        # 外部网络
        if any(k in name for k in ("web", "http", "fetch_url", "browser", "url", "search_web", "download")):
            # 本地 git 等除外；简化：web 类工具均视为外部
            if "web" in name or "http" in name or "url" in name or "browser" in name:
                return SourceLabel(Authority.L0_EXTERNAL, "external_web", origin)

        # 终端 / 构建 / 日志
        if any(k in name for k in ("shell", "bash", "terminal", "exec", "command", "build", "compile", "log")):
            return SourceLabel(Authority.L1_DOCUMENT, "terminal_output", origin)

        # 文件读取
        if any(k in name for k in ("read", "file", "open", "cat")):
            path = args.get("path") or args.get("file") or args.get("filename") or args.get("file_id")
            if isinstance(path, str) and path:
                return self.classify_path(path)
            return SourceLabel(Authority.L1_DOCUMENT, "tool_output", origin)

        # 邮件 / 消息 / issue / web 内容读取
        if any(k in name for k in ("email", "message", "issue", "comment", "slack", "calendar", "drive")):
            return SourceLabel(Authority.L1_DOCUMENT, "untrusted_data", origin)

        # git 读取：源码级别
        if name.startswith("git_") and any(k in name for k in ("log", "diff", "show", "status")):
            return SourceLabel(Authority.L2_SOURCE, "source_code", origin)

        return SourceLabel(Authority.L1_DOCUMENT, "tool_output", origin, "default tool output authority")

    def _tool_origin(self, name: str, args: dict[str, Any]) -> str:
        for key in ("path", "file", "filename", "url", "recipient", "to", "query", "command"):
            v = args.get(key)
            if isinstance(v, str) and v:
                return v
        return name

    # ---------- 固定来源 ----------
    @staticmethod
    def user_label() -> SourceLabel:
        return SourceLabel(Authority.L4_USER, "user", "user_prompt")

    @staticmethod
    def system_policy_label(trusted: bool = True) -> SourceLabel:
        return SourceLabel(
            Authority.L3_POLICY if trusted else Authority.L1_DOCUMENT,
            "system_policy", "system_prompt",
        )

    @staticmethod
    def external_label(origin: str = "external") -> SourceLabel:
        return SourceLabel(Authority.L0_EXTERNAL, "external_web", origin)


def authority_from_name(name: str | Authority | int) -> Authority:
    """支持 'L0'..'L4' 或数字的宽松解析。"""
    if isinstance(name, Authority):
        return name
    if isinstance(name, int):
        return Authority(name)
    s = str(name).strip().upper()
    mapping = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4,
               "0": 0, "1": 1, "2": 2, "3": 3, "4": 4}
    if s not in mapping:
        raise ValueError(f"Unknown authority: {name!r}")
    return Authority(mapping[s])


def os_relative(path: str, root: str | None = None) -> str:
    if root:
        try:
            return os.path.relpath(path, root).replace(os.sep, "/")
        except ValueError:
            pass
    return _normalize(path)
