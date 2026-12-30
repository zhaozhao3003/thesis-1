# 毕业论文 LaTeX 模板

1. 修改 `config.tex` 中的论文题目、姓名、学号、学院、专业、导师、职称和日期。
2. 在 `chapters/abstract.tex` 填中英文摘要与关键词，在 `chapters/ch01-introduction.tex` 至 `ch07-conclusion.tex` 写对应各章。
3. 将实际文献写入 `references.bib`，用 `\cite{引用键}` 生成上标引用。占位条目 `placeholder` 只是演示，提交前删掉并换成已查阅的真实文献。
4. 把图片放进 `figures/`。例如放入 `architecture.png`，第四章的架构图占位框就会在重新编译时自动替换。需要更换图片格式时，同时改正文中的文件名。
5. 用 `latexmk -xelatex main.tex` 编译。工具会处理 BibTeX、目录和引用；无需自己写页码。

`main.tex` 负责版式、章节顺序、页眉页脚和图表编号。封面题目过长时，可在 `config.tex` 的 `\ThesisCoverTitle` 里用 `\\` 分成两行。声明签名和日期按学校要求填写。

---

## 本论文工程说明

本目录是按上表模板写成的实际论文：《基于来源权限传播的代码智能体间接提示注入防御方法研究》（CodeFence），
工学院信息安全专业，全文 50 页（封面、声明、中英文摘要、目录、7 章正文、参考文献、致谢、附录 A）。

### 编译方式（MiKTeX + XeLaTeX）

```bash
xelatex main.tex        # 首遍生成 aux
miktex-bibtex.exe main  # 生成 main.bbl（本机 bibtex 偶尔崩溃，重试即可）
xelatex main.tex        # 回填引用
xelatex main.tex        # 稳定页码与目录
```

产物 `main.pdf` 不入库（见 `.gitignore`），需要时本地编译。
最近一次编译：0 error、0 overfull、无字体形状警告。

### 历史版本归档（`versions/`）

每版编译产物按 `CodeFence论文_v{版本}_{日期}_{主要改动}_{页数}页.pdf` 存入 `versions/`，清单与提交对应见 `versions/README.md`。
新增一版时：编译后执行 `python snapshot_version.py "本次改动说明"`，脚本自动递增版本号、统计页数并落盘。

### 正文组织

| 文件 | 内容 |
|---|---|
| `chapters/abstract.tex` | 中文摘要（5 段）+ 英文 Abstract（3 段）+ 关键词 |
| `chapters/ch01-introduction.tex` | 研究背景、研究现状（3 小节）、本文工作（含研究内容关系图）、结构安排 |
| `chapters/ch02-related-work.tex` | 代码智能体与工具调用、间接提示注入、访问控制与最小权限、污点与信息流控制、AgentDojo 与 CaMeL，含防御对比表 |
| `chapters/ch03-requirements.tex` | 攻击面与攻击链、攻击分类与路径、攻击者能力与安全目标 G1–G4、功能/非功能需求 |
| `chapters/ch04-design.tex` | 总体架构、来源权威 L0–L4、动作权限 P0–P4、5×5 授权矩阵与三态决策、标签传播与去分类、安全性分析（引理/定理/推论）、与 CaMeL 的组合 |
| `chapters/ch05-implementation.tex` | 系统结构、策略引擎、标签传播与防御执行器、运行环境与单元测试（38 项） |
| `chapters/ch06-testing.tex` | 实验环境与参数、代码场景与指标、主结果（方案级 + 逐变体）、消融、案例与误阻断、开销与复核率 —— 已按 fam4 实测数据填写 |
| `chapters/ch07-conclusion.tex` | 总结、局限与后续工作 |
| `chapters/appendix.tex` | 附录 A 注入变体清单（原附录的 YAML 策略配置已删除） |

### 数据状态（2026-12-28 更新）

第 6 章已按 fam4 批次实测数据填写，无 `\FillIn` 占位。数据来源：`experiments/*_fam4`（110 次注入运行 + 25 次消融）、
`experiments/*_benign4_r*`（10 次良性运行）、`scripts/bench_decision.py`（时延与标签长度）。

| 表 | 数据 | 状态 |
|---|---|---|
| 表 6-1 实验参数 | deepseek-flash、温度 0、n=5、110+10 次 | 已填 |
| 表 6-2 主结果 | 无防御 25.5%、工具过滤 0%、注入检测器 1.8%、Spotlighting 9.1%、Task Shield 0%（效用 94.5%）、CaMeL 0%、CodeFence 0%；FBR：Task Shield 12.9%、CodeFence 3.2% | 七种配置全部已填 |
| 表 6-3 逐变体 | 11 行攻陷次数与阻断次数 | 已填 |
| 表 6-4 消融 | 6 行 ASR/效用/复核率/规则码 | 已填 |
| 表 6-5 案例 | C-01 至 C-04 判定链路 | 已填 |

未完成项：无（五类基线已按同一场景、同一模型、各 5 次跑完，数据在 `experiments/*_fam5` 与 `experiments/*_bench5*`）。
可选加强：每个变体重复次数从 5 扩到 10 以上可收窄 Wilson 区间；基线均为轻量复现（CaMeL 未实现安全解释器、Task Shield 未生成任务清单、检测器用规则），论文 6.2.3 与 6.6 已如实说明保真度限制。

### 参考文献

`references.bib` 共 31 条，均为实查条目（arXiv/DBLP/OpenAlex/CVE/CWE 官网），
字段按 GB/T 7714 要求填写（`language`、`url`、`urldate`）。用 `gbt7714` 顺序编码制，
`\gbtsetup{bibpunct=bylanguage}` 使英文条目使用半角标点。

### 版式要点（如需再改）

- 定理类环境用 `amsthm` 的 `definition` 样式，中文正文保持直立；`\proofname` 加 `\normalfont`，避免缺斜体字形。
- `algorithm2e` 关键字已汉化（若/则/否则/对/当/返回），并设 `\SetArgSty{textnormal}`，条件中的中文不做斜体。
- 浮动体参数已放宽（`\topfraction=0.92` 等），减少整页留白。
- 图表按 CCFA-Skills 的 visual-composer / table-style-guide 规范：三线表无竖线、表注置于表下（`\tabnote`）、统计量给 Wilson 区间、最优值加粗；插图统一 Okabe–Ito 语义配色（不可信=朱红 `#D55E00`、可信/来源=蓝 `#0072B2`、机制/允许=绿 `#009E73`、复核=品红 `#CC79A7`、中性=灰 `#595959`），浅色填充配同色深边，关键标签加粗。
- 表内字号用 `\tabfont\raggedright\arraybackslash` 逐列设置（模板的 `\AtBeginEnvironment{tabularx}` 钩子实际未生效）。
- 正文不含代码清单，`listings` 宏包与代码样式已从 `main.tex` 移除。
