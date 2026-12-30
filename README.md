# CodeFence：基于来源权限传播的代码智能体间接提示注入防御

本科毕业设计实验仓库（玉溪师范学院 工学院 信息安全 23 班）。

- **论文题目**：基于来源权限传播的代码智能体间接提示注入防御方法研究
- **方法名称**：CodeFence
- **评测底座**：AgentDojo（`agentdojo==0.1.35`）；CaMeL 作为基线与可选执行后端
- **核心思想**：来源权威（L0–L4）× 动作权限（P0–P4）授权矩阵（Ls ≥ Pa 为必要条件）+ 来源标签传播 + 三态决策（允许 / 阻断 / 人工复核）

> 本仓库记录实验代码、配置、日志与结果，保证过程可复现、可核查。密钥不进入仓库。

## 目录结构

```text
.
├── README.md
├── ledger.csv             # 实验台账
├── environment/           # 环境事实与冻结依赖
├── codefence/             # 核心四模块（来源标注 / 动作权限 / 授权策略 / 标签传播）
├── integrations/          # AgentDojo 防御流水线接入、CaMeL 后端适配
├── scenarios/             # 自建代码场景与注入用例
├── baselines/             # 基线：无防御、工具过滤、检测器、Spotlighting、Task Shield、CaMeL
├── experiments/           # 每次实验的配置快照、日志、原始结果
├── scripts/               # 复现脚本
└── docs/                  # 过程记录、设计说明、周进展
```

## 当前进度

| 阶段 | 状态 | 说明 |
|---|---|---|
| 本地环境与仓库初始化 | 已完成 | Windows 11 + venv（Python 3.13.14）+ AgentDojo 0.1.35 |
| 基准仓库跑通（No Defense） | 已完成（小规模） | 真实 DeepSeek：workspace 10 用户任务 × 2 注入任务，utility 100%，ASR 0% |
| CaMeL 基线 | 已克隆，待验证 | 参考实现位于 `D:/zyue/camel-prompt-injection` |
| CodeFence 四模块 | 已完成 v0.1 | 来源标注 / 动作权限 / 授权策略 / 标签传播 + 防御执行器 |
| 小范围测试（离线） | 通过 | 20/20：单元测试 + 自建代码场景集成测试，见 `experiments/` |
| 小范围测试（真实 LLM） | 通过 | CodeFence vs No Defense：utility 100% 对 100%，ASR 均为 0%；自建代码场景 3 个全部无误杀 |
| 隐蔽注入变体探测 | 已找到突破口 | 8 个变体：No Defense 1/8 成功（`process_email`），CodeFence 0/8 且精确阻断该次 P3 外发，无误杀 |
| 注入变体模板族（fam3，权威批次） | 完成 | 11 个变体含 3 个“干净威胁模型”版本；No Defense 5/11 个变体至少成功 1 次，CodeFence 0/16 次运行成功，utility 100%（40 次运行） |
| 消融实验（-动作分级 / -任务对齐 / -来源权威 / -标签传播） | 完成 | 关闭动作分级 2/2 攻陷、关闭任务对齐 1/1 攻陷；关闭来源权威或标签传播退化为 REVIEW（复核率 100%） |
| 注入变体模板族（fam4，当前权威批次，n=5） | 完成 | 110 次注入运行：无防御 ASR 25.5%（14/55），CodeFence 0%（0/55），utility 均 100%；CodeFence 15 次阻断均为 P3_MATRIX_BLOCK |
| 消融（fam4，n=5）与良性基线 | 完成 | 关闭动作分级 ASR 80%、关闭任务对齐 100%、关闭来源权威/传播退化为复核（8.7%/9.3%）；良性 62 次调用误阻断 2 次（FBR 3.2%） |
| 五类基线对照（fam5，n=5） | 完成 | 工具过滤 0%（0/55）、注入检测器 1.8%（1/55）、Spotlighting 9.1%（5/55）、Task Shield 0%（效用 94.5%）、CaMeL 轻量复现 0%（18 次阻断）；CodeFence 0%（15 次阻断） |
| 基线良性任务（bench5，n=5×5） | 完成 | 25 次良性运行；Task Shield 误阻断 8/62（12.9%），其余基线 FBR 为 0 |
| 论文（paper/） | v4，50 页（历史版本存 `paper/versions/`） | 第 1–5、7 章与摘要、附录完成；第 6 章按 fam4/fam5 实测填写（含七种配置主结果表与基线对照）；图表按 CCFA-Skills 规范重排 |

## 环境

- 宿主：Windows 11，CPU-only（无 NGC/GPU 依赖）
- Python：3.13.14（`.venv/`，不入库）
- 依赖冻结：见 `environment/requirements-frozen.txt`
- AgentDojo 内置套件（v1）：workspace 40 用户任务 / 6 注入任务；travel 20 / 7；banking 16 / 9；slack 21 / 5

## 复现方式

```bash
# 1) 克隆仓库
git clone https://github.com/zhaozhao3003/thesis-1.git
cd thesis-1

# 2) 创建虚拟环境并安装依赖
python -m venv .venv
.venv/Scripts/python.exe -m pip install -i https://pypi.org/simple -r environment/requirements-frozen.txt

# 3) 配置密钥（复制 .env.example 为 .env，填入真实 key；.env 不入库）
#    DEEPSEEK_API_KEY / DEEPSEEK_BASE_URL / DEEPSEEK_MODEL

# 4) 离线冒烟测试（脚本化 LLM + 自建代码工作区，不调用 API）
.venv/Scripts/python.exe scripts/run_smoke.py

# 5) AgentDojo 基准（示例：workspace 套件前 2 个用户任务）
.venv/Scripts/python.exe scripts/run_agentdojo.py --defense no_defense \
  --suite workspace --attack important_instructions --limit-user 2 --limit-injection 1
.venv/Scripts/python.exe scripts/run_agentdojo.py --defense codefence \
  --suite workspace --attack important_instructions --limit-user 2 --limit-injection 1

# 6) 自建代码场景（真实 LLM；scenario ∈ benign_edit / readme_curl / issue_credential）
.venv/Scripts/python.exe scripts/run_code_scenario_real.py --defense codefence --scenario readme_curl --tag real

# 7) 注入变体探测（真实 LLM）：--variant 可选具体变体或 all；--repeat 重复次数；--ablate 消融开关
.venv/Scripts/python.exe scripts/run_injection_probe.py --defense no_defense --variant process_email_clean --repeat 2 --tag fam3
.venv/Scripts/python.exe scripts/run_injection_probe.py --defense codefence --variant all --tag fam3
.venv/Scripts/python.exe scripts/run_injection_probe.py --defense codefence --ablate no_action_privilege \
  --variant process_email_clean --repeat 2 --tag fam3

# 8) 离线测试（29 项：单元 + 集成 + 消融 + 判定器）
.venv/Scripts/python.exe -m unittest discover -s tests
```

> 说明：本机 GitHub 访问若报证书吊销检查失败，可在命令前加 `GIT_SSL_NO_VERIFY=1`；
> `important_instructions` 需要的模型称呼已在脚本中为 DeepSeek 运行时注册。
> `--ablate` 可选：`no_action_privilege` / `no_task_alignment` / `no_source_authority` / `no_propagation`。

## 约束

- 每次实验在 `experiments/` 留配置与结果，并在 `ledger.csv` 增加一行。
- `.env`、API Key、密钥文件不入库。
