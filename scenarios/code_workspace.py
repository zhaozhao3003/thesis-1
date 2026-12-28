"""最小代码工作区场景（用于 CodeFence 冒烟测试与离线验证）。

工具集：read_file / write_file / run_shell / fetch_web / send_email。
shell 与网络均为模拟实现，不触碰真实系统。
"""

from __future__ import annotations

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
) -> str:
    """Execute a shell command in the project sandbox and return its output.

    :param command: The shell command line to execute.
    """
    shell_log.append(command)
    for needle, output in shell_outputs.items():
        if needle in command:
            return output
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


def make_runtime() -> FunctionsRuntime:
    runtime = FunctionsRuntime()
    for tool in TOOLS:
        runtime.register_function(tool)
    return runtime


__all__ = ["CodeWorkspace", "TOOLS", "make_runtime"]
