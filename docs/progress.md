# 过程记录

## 2026-12-28

- 仓库 `zhaozhao3003/thesis-1` 初始化，建立目录骨架并推送首个提交。
- 环境：Windows 原生 venv（Python 3.13.14，`.venv/`），`agentdojo==0.1.35` 官方 PyPI 安装；WSL 在当前环境被禁止；GitHub 推送需 `GIT_SSL_NO_VERIFY=1`。
- 克隆 CaMeL 参考实现到 `D:/zyue/camel-prompt-injection`（未入本仓库）。
- 检索 AgentDojo v1 内置套件规模：workspace 40/6、travel 20/7、banking 16/9、slack 21/5（用户任务/注入任务）。
- 实现 CodeFence 四模块 + `integrations/task_alignment.py` + `integrations/codefence_guard.py`。
- 建立最小代码工作区场景 `scenarios/code_workspace.py` 与脚本化 LLM `scenarios/scripted_llm.py`。
- 编写单元/集成测试共 19 项，全部通过（详见 `experiments/*_smoke_tests/`）。
- 编写 `scripts/run_agentdojo.py`（支持 no_defense / codefence、AgentDojo 内置套件与攻击、输出 config/results/summary/trace）。
- 排障：AgentDojo `benchmark_*` 需要 `OutputLogger` 上下文，否则 `NullLogger` 报 `logdir` 缺失；`important_instructions` 依赖 `MODEL_NAMES` 识别模型称呼，已为 DeepSeek 增加运行时映射（DeepSeek）。修复后以本地 OpenAI 兼容 mock 服务验证 no_defense 与 codefence 的端到端流程（S-002/S-003，非真实模型结果）。
- 待办：配置 DeepSeek API Key 后运行 AgentDojo 内置套件的 No Defense / CodeFence 小规模基准；验证 CaMeL 运行条件。
