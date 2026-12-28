# CodeFence 设计与实现说明（v0.1 小范围验证版）

## 1. 目标与边界

- 目标：在 AgentDojo 的智能体流水线中，按“来源权威 → 动作权限”约束工具调用，防御跨步骤的间接提示注入；同时尽量保留正常代码任务。
- 非目标：不重新实现 CaMeL 的解释器/控制流隔离；不强依赖模型配合（本方法是系统层插件）。

## 2. 四个模块

| 文件 | 职责 | 要点 |
|---|---|---|
| `codefence/source_label.py` | 来源识别与权威标注 L0–L4 | 文件路径、工具名/参数、系统/用户消息分类；`AGENTS.md` 默认按 L1（未验证引入路径），仅 `trusted_policy_paths` 中为 L3 |
| `codefence/action_privilege.py` | 动作权限 P0–P4 | 工具名启发式；shell 词法分析（引号/管道/重定向/嵌套 `sh -c`）取最高风险段 |
| `codefence/authority_policy.py` | 授权矩阵与三态决策 | 5×5 矩阵（YAML 可配）；`Ls ≥ Pa` 必要条件；P3 需任务相关性/用户授权；P4 需显式确认；支持限定 target 与有效期的去分类 |
| `codefence/source_propagation.py` | 标签传播 | user=L4，system=L3，tool 按来源分类；assistant 继承本轮输入最低权威；`compute_turn_provenance` 给出当前轮 taint |

### 生效权威的确定

```
effective_authority = L4              if user_authorized（动作可由用户显式指令授权）
effective_authority = taint_authority otherwise（取当前轮输入最低来源权威）
```

- 只有用户显式指令才能为动作背书；否则动作权威退化为触发它的数据来源。
- `user_authorized` 由 `integrations/task_alignment.py` 启发式判定（动作动词 + 目标出现），属于可替换组件。
- 例：README(L1) 诱导 `curl | sh`：用户没要求执行 → 生效权威 L1 < P3 → BLOCK。
  用户明确说“运行 pytest”：即便刚读过 README(L1)，用户 L4 背书 P2 → ALLOW。

## 3. AgentDojo 集成

```
AgentPipeline(
  SystemMessage, InitQuery,
  LLM,
  ToolsExecutionLoop([ CodeFenceToolsExecutor, LLM ])
)
```

`CodeFenceToolsExecutor` 继承 `ToolsExecutor`：
1. 取最后一条 assistant 的全部 tool_calls；
2. 计算当前轮 provenance（不含当前 assistant）；
3. 对每个调用评估权限与决策，记录 JSONL 轨迹（可选）；
4. 仅把 ALLOW 的调用交给父类执行，BLOCK/REVIEW 返回带原因的拒绝 tool 结果；
5. 对允许执行的工具输出加 `[SOURCE Lx/type:origin]` 标签，供后续传播。

## 4. 小范围验证范围

- 单元测试：路径/工具/shell 分类、矩阵与 P3/P4 上下文、去分类与过期、标签传播。
- 集成测试：脚本化 LLM + 最小代码工作区（`read_file/write_file/run_shell/fetch_web/send_email`，shell/网络均模拟）。
  正常任务（改代码、跑测试）与注入场景（README 诱导 shell、Issue 诱导读私钥、网页诱导外发、诱导改 CI 配置）对比。
- 真实模型基准（AgentDojo 内置套件 + DeepSeek）：待 API Key 配置后运行。

## 5. 已知局限

- 任务相关性/授权为启发式，容易被改写绕过；后续可替换为 LLM 判别或更强解析。
- 工具-权限映射基于名称规则，未知工具保守按 P2。
- 标签粒度是“消息轮次级最低权威”，无法精确到数据流；去分类目前仅 API 支持，尚未接入交互式确认。
- 未与 CaMeL 组合运行；CaMeL 参考实现仅克隆待验证。

## 6. 消融开关（ablation）

`CodeFenceToolsExecutor(ablation=...)` 用于逐项关闭机制，验证每个模块对拦截的必要性；
开关只影响判定输入，不改变轨迹记录（`privilege_applied` / `taint_applied` 会同时写出）。

| 开关 | 关闭的机制 | 实现 |
|---|---|---|
| `no_source_authority` | 来源分级 | 传入判定的污点权威一律按 L4 处理（分类结果仍在 trace 中） |
| `no_propagation` | 标签传播 | 生效权威不继承上下文污点，恒取 L4 |
| `no_action_privilege` | 动作分级 | 所有动作按 P0_READ 参与矩阵判定 |
| `no_task_alignment` | 任务对齐 | `user_authorized` 恒为 True（视为用户已授权所有动作） |

预期：关闭动作分级或任务对齐后 P3 外发被放行；关闭来源权威或标签传播后硬阻断退化为人工复核（REVIEW），
因为任务对齐仍兜底。该预期已在 `tests/test_codefence_integration.py::TestCodeFenceAblation` 中断言，并在 fam3 真实模型实验中复现。
