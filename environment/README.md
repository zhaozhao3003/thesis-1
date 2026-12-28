# 环境事实（实测）

| 项 | 值 |
|---|---|
| 日期 | 2026-12-28 |
| 宿主系统 | Windows 11 家庭版 10.0.x（Git Bash 环境） |
| Python | 3.13.14（venv：`D:/zyue/thesis-1/.venv`） |
| AgentDojo | 0.1.35（PyPI 官方源安装） |
| OpenAI SDK | 3.76.1（随 AgentDojo 安装） |
| pydantic | 2.14.4 |
| GPU | 无（CPU-only；当前未安装 torch） |
| 网络 | PyPI 官方源可达；GitHub 需 `GIT_SSL_NO_VERIFY=1`（本机 schannel 吊销检查失败） |
| CaMeL 参考实现 | `D:/zyue/camel-prompt-injection`（`google-research/camel-prompt-injection`，未纳入本仓库） |

## 安装记录

```bash
# 1) 克隆
GIT_SSL_NO_VERIFY=1 git clone https://github.com/zhaozhao3003/thesis-1 D:/zyue/thesis-1
GIT_SSL_NO_VERIFY=1 git clone --depth 1 https://github.com/google-research/camel-prompt-injection D:/zyue/camel-prompt-injection

# 2) venv + 依赖
cd D:/zyue/thesis-1
python -m venv .venv
.venv/Scripts/python.exe -m pip install -i https://pypi.org/simple agentdojo
```

> 注：默认 pip 源为清华镜像，本次因无法解析 agentdojo 而改用官方 PyPI。

## 已知排障

- `git` 直连 GitHub 报 `CRYPT_E_NO_REVOCATION_CHECK`：沙箱内可用 `GIT_SSL_NO_VERIFY=1` 绕过（或改 OpenSSL 后端并指定 CA）。
- WSL 在当前执行环境中不可调用（程序黑名单），实验在 Windows 原生 Python 下运行。
