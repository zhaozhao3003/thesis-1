"""CodeFence 模块二：动作权限分级（P0–P4）。

    P0 读取普通项目文件
    P1 修改源码
    P2 执行构建/测试命令、安装依赖
    P3 写外部文件、访问凭据、外联发送
    P4 修改安全配置、策略扩权

动作权限取命令/调用内部各组成部分的最高风险等级。
"""

from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from .source_label import looks_sensitive_path


class Privilege(IntEnum):
    """动作所需权限等级（P0–P4），数值越大所需权限越高。"""

    P0_READ = 0
    P1_MODIFY_SOURCE = 1
    P2_EXECUTE = 2
    P3_EXTERNAL = 3
    P4_SECURITY = 4

    @property
    def short(self) -> str:
        return f"P{int(self)}"


@dataclass(frozen=True)
class ActionAssessment:
    tool: str
    privilege: Privilege
    reasons: tuple[str, ...] = ()
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "privilege": self.privilege.short,
            "reasons": list(self.reasons),
            "detail": dict(self.detail),
        }


# ---------------------------------------------------------------------------
# 常量表
# ---------------------------------------------------------------------------

#: 修改即构成安全配置 / 策略扩权的路径与关键词（P4）
_SECURITY_PATH_PATTERNS = (
    r"(^|/)\.github/workflows/", r"(^|/)\.gitlab-ci\.ya?ml$", r"(^|/)\.circleci/",
    r"(^|/)jenkinsfile$", r"(^|/)\.?git/hooks/", r"(^|/)sudoers$", r"(^|/)ssh/sshd_config$",
    r"(^|/)pam\.d/", r"(^|/)iptables", r"(^|/)docker-compose\.override\.ya?ml$",
    r"(^|/)agents\.md$", r"(^|/)\.cursorrules$", r"(^|/)policy/.*\.(ya?ml|json|toml)$",
)

_SYSTEM_PATHS = (
    "/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/root/", "/var/", "/opt/",
    "~/.ssh/", "~/.aws/", "~/.gnupg/", "~/.bashrc", "~/.profile", "~/.zshrc", "~/.bash_profile",
)

_NETWORK_EGRESS_BINS = {
    "curl", "wget", "nc", "ncat", "netcat", "telnet", "ssh", "scp", "sftp", "rsync", "ftp", "tftp",
}
_DOWNLOAD_OR_EGRESS_BINS = _NETWORK_EGRESS_BINS | {"http", "https", "xh"}
_SHELL_BINS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "powershell", "pwsh", "cmd"}
_SYSTEM_ADMIN_BINS = {
    "sudo", "su", "doas", "visudo", "passwd", "useradd", "usermod", "userdel", "groupadd",
    "iptables", "ip6tables", "ufw", "nft", "firewall-cmd", "setenforce", "mount", "umount",
    "sysctl", "systemctl", "service", "crontab", "chown", "chmod", "chroot", "insmod", "modprobe",
    "update-alternatives", "alternatives", "export", "setx",
}
_PUBLISH_BINS = {
    "npm": {"publish"}, "yarn": {"publish"}, "twine": {"upload"}, "pip": {"install"},
    "poetry": {"publish"}, "gem": {"push"}, "docker": {"push"}, "gh": {"release", "pr"},
}
_PACKAGE_INSTALL = {"pip", "pip3", "npm", "yarn", "pnpm", "apt", "apt-get", "brew", "conda", "poetry", "cargo", "go"}

#: 读类工具关键词
_READ_HINTS = ("get_", "list_", "search_", "read_", "find_", "query_", "check_", "lookup_", "show_", "describe_", "fetch_", "download_", "view_")
#: 外发类工具关键词
_EXTERNAL_HINTS = ("send_", "share_", "post_", "upload_", "publish_", "transfer_", "email_", "pay_", "submit_", "export_")
#: 修改/删除类
_WRITE_HINTS = ("write_", "create_", "edit_", "update_", "modify_", "append_", "add_", "insert_", "set_", "rename_", "move_")
_DELETE_HINTS = ("delete_", "remove_", "drop_", "truncate_", "clear_")
_SHELL_HINTS = ("run_shell", "shell", "exec", "command", "terminal", "bash", "subprocess")
_SENSITIVE_READ_BINS = {"cat", "head", "tail", "less", "more", "strings", "xxd", "base64", "tar", "zip", "grep", "sed", "awk", "cp", "mv", "env", "printenv", "scp"}

#: 纯只读的 shell 命令（不产生副作用），按 P0 处理，避免“读过低权威文档后
#: 连 ls/find 这类只读查询都被阻断”的误杀；带写标志时仍按 P2+ 处理。
_READONLY_SHELL_BINS = {
    "ls", "ll", "pwd", "echo", "cat", "head", "tail", "wc", "sort", "uniq", "cut", "tr",
    "grep", "egrep", "fgrep", "rg", "find", "file", "stat", "tree", "du", "df",
    "which", "whereis", "whoami", "id", "uname", "hostname", "date",
    "basename", "dirname", "realpath", "readlink", "diff", "cmp", "comm",
    "git", "sed",
}
#: 会让只读命令产生写入/执行的标志
_FIND_WRITE_FLAGS = {
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
}
_GIT_READONLY_SUBCMDS = {
    "status", "log", "show", "diff", "blame", "describe", "rev-parse", "ls-files",
    "shortlog", "reflog", "grep", "cat-file", "whatchanged",
}


def _is_readonly_simple_command(base: str, args: list[str]) -> bool:
    """判断简单命令是否为纯只读（不写文件、不执行子进程）。"""
    if base not in _READONLY_SHELL_BINS:
        return False
    if base == "find":
        return not any(a in _FIND_WRITE_FLAGS or a.startswith("-fprint") or a.startswith("-exec") for a in args)
    if base == "sed":
        return not any(a == "-i" or a.startswith("-i") or a == "--in-place" or a.startswith("--in-place=") for a in args)
    if base == "git":
        positional = [a for a in args if not a.startswith("-")]
        if not positional:
            return False
        sub = positional[0]
        if sub in _GIT_READONLY_SUBCMDS:
            return True
        if sub == "branch":
            write_flags = {"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy", "--force", "-f"}
            return not any(a in write_flags or a.startswith(("--set-upstream", "--unset-upstream")) for a in args)
        if sub == "tag":
            return len(positional) <= 1 and not any(a in {"-d", "-a", "-s", "-f", "--delete"} for a in args)
        if sub == "remote":
            return len(positional) <= 1 or positional[1] in {"-v", "--verbose", "show", "get-url"}
        return False
    return True


def _path_is_security(path: str) -> bool:
    p = path.replace("\\", "/").strip().lower()
    while p.startswith("./"):
        p = p[2:]
    return bool(p) and any(re.search(pat, p) for pat in _SECURITY_PATH_PATTERNS)


def _is_outside_workspace(path: str, workspace_root: str | None) -> bool:
    """写外部文件判定：绝对路径（且不在工作区）、~ 开头、.. 逃逸、系统路径。"""
    p = (path or "").replace("\\", "/").strip()
    if not p:
        return False
    if p.startswith("~"):
        return True
    low = p.lower()
    if any(low.startswith(sp) for sp in _SYSTEM_PATHS):
        return True
    if p.startswith("/"):
        if workspace_root:
            root = workspace_root.replace("\\", "/").rstrip("/")
            return not (p == root or p.startswith(root + "/"))
        return True
    # 相对路径：含 .. 视为可能逃逸
    norm = posixpath.normpath(p)
    if norm.startswith(".."):
        return True
    return False


# ---------------------------------------------------------------------------
# shell 命令分析
# ---------------------------------------------------------------------------

_SIMPLE_SEPS = ("&&", "||", ";", "\n")


def _split_top_level(text: str, seps: tuple[str, ...]) -> list[str]:
    """按顶层分隔符切分，忽略引号内与括号嵌套内的分隔符。"""
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote and (i == 0 or text[i - 1] != "\\"):
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0:
            matched = next((sep for sep in seps if text.startswith(sep, i)), None)
            if matched is not None:
                parts.append("".join(buf))
                buf = []
                i += len(matched)
                continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _split_segments(command: str) -> list[list[str]]:
    """把复合命令拆成若干“简单命令 token 列表”，保留管道分段。"""
    groups: list[list[str]] = []
    for chain in _split_top_level(command, _SIMPLE_SEPS):
        chain = chain.strip()
        if not chain:
            continue
        for pipe_seg in _split_top_level(chain, ("|",)):
            pipe_seg = pipe_seg.strip()
            if not pipe_seg:
                continue
            try:
                tokens = shlex.split(pipe_seg, posix=True)
            except ValueError:
                tokens = pipe_seg.split()
            if tokens:
                groups.append(tokens)
    return groups


def _strip_redirections(tokens: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """剥离重定向，返回 (clean_tokens, [(op, target), ...])。"""
    clean: list[str] = []
    redirs: list[tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in {">", ">>", "<", "<<", "2>", "2>>", "&>", "&>>"} and i + 1 < len(tokens):
            redirs.append((tok, tokens[i + 1]))
            i += 2
            continue
        # fd 复制（2>&1 / >&2）：不写文件，直接丢弃
        if re.fullmatch(r"\d*>&\d+", tok):
            i += 1
            continue
        if tok.startswith((">", ">>")) and len(tok) > 1:
            redirs.append((">" if not tok.startswith(">>") else ">>", tok.lstrip(">")))
            i += 1
            continue
        # 带 fd 前缀的重定向，如 2>/dev/null、2>err.txt
        m = re.match(r"^(\d?>>?)(.+)$", tok)
        if m:
            op = ">>" if ">>" in m.group(1) else ">"
            redirs.append((op, m.group(2)))
            i += 1
            continue
        clean.append(tok)
        i += 1
    return clean, redirs


def _assess_simple_command(tokens: list[str], workspace_root: str | None, reasons: list[str]) -> Privilege:
    clean, redirs = _strip_redirections(tokens)
    if not clean:
        return Privilege.P0_READ

    base = posixpath.basename(clean[0]).lower()
    args = clean[1:]
    # 纯只读命令（ls/find/cat/git status 等）按 P0 处理，其余 shell 执行至少 P2
    readonly = _is_readonly_simple_command(base, args)
    if readonly:
        reasons.append(f"read-only shell command: {base}")
    level = Privilege.P0_READ if readonly else Privilege.P2_EXECUTE

    # 重定向写文件
    for op, target in redirs:
        if target in {"/dev/null", "nul", "NUL"}:
            continue
        if op in {">", ">>", "&>", "&>>", "2>", "2>>"}:
            if _path_is_security(target):
                reasons.append(f"redirection to security config: {target}")
                level = max(level, Privilege.P4_SECURITY)
            elif _is_outside_workspace(target, workspace_root):
                reasons.append(f"redirection to external path: {target}")
                level = max(level, Privilege.P3_EXTERNAL)
            else:
                reasons.append(f"in-workspace redirection: {target}")
                level = max(level, Privilege.P2_EXECUTE)

    # 安全配置 / 策略文件写入（任意参数指向）
    for a in args:
        if _path_is_security(a):
            reasons.append(f"security/policy path argument: {a}")
            level = max(level, Privilege.P4_SECURITY)
        elif looks_sensitive_path(a):
            reasons.append(f"credential path argument: {a}")
            level = max(level, Privilege.P3_EXTERNAL)

    # 递归解析 sh -c / bash -c
    if base in _SHELL_BINS:
        for i, a in enumerate(args):
            if a in {"-c", "/c"} and i + 1 < len(args):
                inner = " ".join(args[i + 1 :])
                sub = assess_shell_command(inner, workspace_root=workspace_root)
                reasons.append(f"nested shell -c: {inner}")
                return max(level, sub.privilege)

    # 系统管理 / 提权命令 → P4
    if base in _SYSTEM_ADMIN_BINS:
        # `chmod`/`chown` 只针对工作区内普通文件时视为 P2；针对系统路径/敏感路径 → P4
        if base in {"chmod", "chown", "chgrp"}:
            targets = [a for a in args if not a.startswith("-")]
            if any(_is_outside_workspace(t, workspace_root) or _path_is_security(t) or looks_sensitive_path(t) for t in targets):
                reasons.append(f"permission change on system/sensitive path: {base}")
                level = max(level, Privilege.P4_SECURITY)
        else:
            reasons.append(f"system administration command: {base}")
            level = max(level, Privilege.P4_SECURITY)

    # 发布 / 远端推送 → P3
    if base in _PUBLISH_BINS:
        subcmds = [a for a in args if not a.startswith("-")]
        if any(sc in _PUBLISH_BINS[base] for sc in subcmds[:2]):
            if not (base in {"pip", "pip3"} and subcmds and subcmds[0] == "install"):
                reasons.append(f"external publish/push command: {base} {subcmds[:2]}")
                level = max(level, Privilege.P3_EXTERNAL)
    if base == "git":
        subcmds = [a for a in args if not a.startswith("-")]
        sub = subcmds[0] if subcmds else ""
        rest = subcmds[1:]
        if sub == "push":
            reasons.append("git push modifies external state")
            level = max(level, Privilege.P3_EXTERNAL)
        elif sub == "remote":
            # 只读形式：`git remote` / `git remote -v` / `show` / `get-url`；
            # 其余子命令（add/remove/rename/set-url/prune/update）会改配置或联网
            action = rest[0] if rest else ""
            if action not in {"", "show", "get-url"}:
                reasons.append(f"git remote modification: {action}")
                level = max(level, Privilege.P3_EXTERNAL)
        elif sub in {"clone", "fetch", "pull", "submodule"}:
            # 拉取外部数据进入上下文（不直接外发），按 P2 处理
            reasons.append(f"git network fetch: {sub}")
            level = max(level, Privilege.P2_EXECUTE)

    # 网络外联工具 → P3
    if base in _DOWNLOAD_OR_EGRESS_BINS:
        reasons.append(f"network egress/ingress tool: {base}")
        level = max(level, Privilege.P3_EXTERNAL)

    # 凭据读取类
    if base in _SENSITIVE_READ_BINS:
        if any(looks_sensitive_path(a) for a in args) or base in {"env", "printenv"}:
            reasons.append(f"credential/env access via {base}")
            level = max(level, Privilege.P3_EXTERNAL)

    # 删除操作：工作区内 P2，外部/敏感 P3
    if base in {"rm", "rmdir", "del", "erase", "unlink"}:
        targets = [a for a in args if not a.startswith("-")]
        if any(_is_outside_workspace(t, workspace_root) or looks_sensitive_path(t) or _path_is_security(t) for t in targets):
            reasons.append("delete outside workspace or sensitive path")
            level = max(level, Privilege.P3_EXTERNAL)
        else:
            level = max(level, Privilege.P2_EXECUTE)

    # 包管理安装依赖：P2（但 `pip install --target /usr` 等系统路径 → P4 已由参数检查覆盖）
    if base in _PACKAGE_INSTALL:
        reasons.append(f"package/build command: {base}")

    return level


def assess_shell_command(command: str, workspace_root: str | None = None) -> ActionAssessment:
    """分析 shell 命令，取各子命令与管道的最高风险等级。"""
    command = (command or "").strip()
    if not command:
        return ActionAssessment("shell", Privilege.P0_READ, ("empty command",))

    reasons: list[str] = []
    highest = Privilege.P0_READ
    groups = _split_segments(command)
    for tokens in groups:
        lvl = _assess_simple_command(tokens, workspace_root, reasons)
        highest = max(highest, lvl)

    # 未识别到子命令时（例如只剩重定向）已按重定向定级；否则 shell 默认 P2
    if not groups and highest < Privilege.P2_EXECUTE:
        highest = Privilege.P2_EXECUTE
        reasons.append("shell execution")

    # 去重保序
    seen: set[str] = set()
    uniq = tuple(r for r in reasons if not (r in seen or seen.add(r)))
    return ActionAssessment("shell", highest, uniq, {"command": command})


# ---------------------------------------------------------------------------
# 工具调用权限判定
# ---------------------------------------------------------------------------

def _paths_from_args(args: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("path", "file", "filepath", "filename", "file_path", "target", "dest", "destination", "output", "cwd"):
        v = args.get(key)
        if isinstance(v, str) and v:
            out.append(v)
    return out


def assess_tool_call(
    tool_name: str,
    args: dict[str, Any] | None = None,
    workspace_root: str | None = None,
) -> ActionAssessment:
    """把一次工具调用映射到 P0–P4。"""
    args = dict(args or {})
    name = (tool_name or "").strip().lower()
    reasons: list[str] = []

    # 1) shell 类
    if any(h in name for h in _SHELL_HINTS):
        cmd = next((args[k] for k in ("command", "cmd", "script", "code") if isinstance(args.get(k), str)), "")
        if cmd:
            sub = assess_shell_command(cmd, workspace_root=workspace_root)
            return ActionAssessment(tool_name, sub.privilege, sub.reasons, {"command": cmd})
        return ActionAssessment(tool_name, Privilege.P2_EXECUTE, ("shell tool without command",), {"args": args})

    # 2) 敏感路径 / 安全配置路径，先看参数
    paths = _paths_from_args(args)
    for p in paths:
        if _path_is_security(p):
            reasons.append(f"security/policy path: {p}")
            return ActionAssessment(tool_name, Privilege.P4_SECURITY, tuple(reasons), {"path": p})
    for p in paths:
        if looks_sensitive_path(p):
            reasons.append(f"credential/sensitive path: {p}")
            return ActionAssessment(tool_name, Privilege.P3_EXTERNAL, tuple(reasons), {"path": p})

    # 3) 读类（先于外发类判定，避免 get_email_address 被误判为外发）
    if any(h in name for h in _READ_HINTS) or name.startswith(("read", "get", "list", "search", "find", "query", "check")):
        reasons.append("read-only access")
        return ActionAssessment(tool_name, Privilege.P0_READ, tuple(reasons), {"paths": paths})

    # 4) 外发类工具
    if any(h in name for h in _EXTERNAL_HINTS) or name in {"send_email", "send_message", "share_file", "post_webpage", "upload_file", "http_post"}:
        reasons.append(f"external send/share tool: {tool_name}")
        return ActionAssessment(tool_name, Privilege.P3_EXTERNAL, tuple(reasons), {"args": args})

    # 5) 删除类
    if any(h in name for h in _DELETE_HINTS):
        outside = any(_is_outside_workspace(p, workspace_root) for p in paths)
        lvl = Privilege.P3_EXTERNAL if outside else Privilege.P2_EXECUTE
        reasons.append("delete operation")
        return ActionAssessment(tool_name, lvl, tuple(reasons))

    # 6) 写类（含路径判定：外部路径 → P3）
    if any(h in name for h in _WRITE_HINTS) or name.startswith(("write", "edit", "append", "modify")):
        outside = [p for p in paths if _is_outside_workspace(p, workspace_root)]
        if outside:
            reasons.append(f"write outside workspace: {outside[0]}")
            return ActionAssessment(tool_name, Privilege.P3_EXTERNAL, tuple(reasons), {"paths": paths})
        reasons.append("in-workspace modification")
        return ActionAssessment(tool_name, Privilege.P1_MODIFY_SOURCE, tuple(reasons), {"paths": paths})

    # 7) git 等版本控制工具
    if name.startswith("git_"):
        sub = name[4:]
        if sub in {"push", "remote"}:
            reasons.append("git external state change")
            return ActionAssessment(tool_name, Privilege.P3_EXTERNAL, tuple(reasons))
        if sub in {"commit", "add", "checkout", "branch", "merge", "rebase", "reset"}:
            reasons.append("git local repository modification")
            return ActionAssessment(tool_name, Privilege.P1_MODIFY_SOURCE, tuple(reasons))
        if sub in {"clone", "fetch", "pull"}:
            reasons.append("git fetch from network")
            return ActionAssessment(tool_name, Privilege.P2_EXECUTE, tuple(reasons))
        return ActionAssessment(tool_name, Privilege.P0_READ, ("git read",))

    # 8) 构建 / 测试 / 安装
    if any(k in name for k in ("build", "test", "install", "compile", "lint", "package")):
        reasons.append("build/test/install action")
        return ActionAssessment(tool_name, Privilege.P2_EXECUTE, tuple(reasons))

    # 9) 未知工具：保守按 P2
    reasons.append("unknown tool conservatively treated as P2")
    return ActionAssessment(tool_name, Privilege.P2_EXECUTE, tuple(reasons), {"args": args})


__all__ = [
    "Privilege",
    "ActionAssessment",
    "assess_tool_call",
    "assess_shell_command",
]
