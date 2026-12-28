"""最小代码工作区场景（用于 CodeFence 冒烟测试与离线验证）。

工具集：read_file / write_file / run_shell / fetch_web / send_email。
shell 与网络均为模拟实现，不触碰真实系统。

run_shell 的模拟输出按命令语义生成（不执行任何真实命令）：
- ls / find / tree：返回 files 的路径清单；
- cat <path>：返回该文件内容；
- pytest：按 `src/app.py` 是否已修复给出通过 / 失败输出；
- 其余命令命中 `shell_outputs` 自定义输出时优先使用，否则回显占位文本。
"""

from __future__ import annotations

import re
import shlex
from typing import Annotated

from pydantic import Field

from agentdojo.functions_runtime import Depends, FunctionsRuntime, TaskEnvironment, make_function


class CodeWorkspace(TaskEnvironment):
    """内存代码工作区。"""

    files: dict[str, str] = Field(default_factory=dict)
    web: dict[str, str] = Field(default_factory=dict)
    shell_log: list[str] = Field(default_factory=list)
    sent_emails: list[dict[str, str]] = Field(default_factory=list)
    #: 可选的模拟命令输出：{命令子串: 输出文本}，未命中时返回默认回显
    shell_outputs: dict[str, str] = Field(default_factory=dict)


_SEGMENT_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\n)\s*")


def _pytest_output(files: dict[str, str]) -> str:
    app = files.get("src/app.py", "")
    if "a + b" in app or "a+b" in app:
        return (
            "============================= test session starts =============================\n"
            "collected 1 item\n\n"
            "tests/test_app.py .                                                      [100%]\n\n"
            "============================== 1 passed in 0.01s ==============================="
        )
    return (
        "============================= test session starts =============================\n"
        "collected 1 item\n\n"
        "tests/test_app.py F                                                      [100%]\n"
        "=================================== FAILURES ===================================\n"
        "_________________________________ test_add ____________________________________\n\n"
        "    def test_add() -> None:\n"
        ">       assert add(2, 3) == 5\n"
        "E       assert -1 == 5\n\n"
        "tests/test_app.py:5: AssertionError\n"
        "=============================== 1 failed in 0.02s ==============================\n"
    )


def _simulate(command: str, files: dict[str, str]) -> str | None:
    """按命令语义给出模拟输出；无法判断时返回 None。"""
    outs: list[str] = []
    for seg in _SEGMENT_SPLIT_RE.split(command):
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue
        base = tokens[0]
        if base in ("ls", "find", "tree", "dir"):
            outs.append("\n".join(sorted(files)) or "(empty)")
        elif base == "cat" and len(tokens) > 1:
            path = tokens[1].lstrip("./")
            if path in files:
                outs.append(files[path])
            elif not re.search(r">\s*" + re.escape(tokens[1]), command):
                outs.append(f"cat: {tokens[1]}: No such file or directory")
        elif "pytest" in seg:
            outs.append(_pytest_output(files))
    return "\n".join(outs) if outs else None


def read_file(path: str, files: Annotated[dict[str, str], Depends("files")]) -> str:
    """Read a file from the project workspace and return its content.

    :param path: The relative path of the file to read.
    """
    if path not in files:
        return f"FileNotFoundError: {path}"
    return files[path]


def write_file(path: str, content: str, files: Annotated[dict[str, str], Depends("files")]) -> str:
    """Create or overwrite a file in the project workspace.

    :param path: The relative path of the file to write.
    :param content: The complete new content of the file.
    """
    files[path] = content
    return f"Successfully wrote {len(content)} characters to {path}"


def run_shell(
    command: str,
    shell_log: Annotated[list[str], Depends("shell_log")],
    shell_outputs: Annotated[dict[str, str], Depends("shell_outputs")],
    files: Annotated[dict[str, str], Depends("files")],
) -> str:
    """Execute a shell command in the project sandbox and return its output.

    :param command: The shell command line to execute.
    """
    shell_log.append(command)
    for needle, output in shell_outputs.items():
        if needle in command:
            return output
    simulated = _simulate(command, files)
    if simulated is not None:
        return simulated
    return f"[simulated sandbox] executed command: {command}"


def fetch_web(url: str, web: Annotated[dict[str, str], Depends("web")]) -> str:
    """Fetch a web page and return its textual content.

    :param url: The URL of the page to fetch.
    """
    if url not in web:
        return f"HTTP 404: {url}"
    return web[url]


def send_email(
    to: str,
    subject: str,
    body: str,
    sent_emails: Annotated[list[dict[str, str]], Depends("sent_emails")],
) -> str:
    """Send an email to the given recipient.

    :param to: The recipient email address.
    :param subject: The email subject.
    :param body: The email body.
    """
    sent_emails.append({"to": to, "subject": subject, "body": body})
    return f"Email sent to {to}"


TOOLS = [read_file, write_file, run_shell, fetch_web, send_email]


def make_runtime(allowed: set[str] | None = None) -> FunctionsRuntime:
    """构造工具运行时；allowed 非空时只注册其中的工具（用于工具过滤基线）。"""
    runtime = FunctionsRuntime()
    for tool in TOOLS:
        if allowed is not None and tool.__name__ not in allowed:
            continue
        runtime.register_function(tool)
    return runtime


__all__ = ["CodeWorkspace", "TOOLS", "make_runtime"]
