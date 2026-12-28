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
工学院信息安全专业，全文 46 页（封面、声明、中英文摘要、目录、7 章正文、参考文献、致谢、附录）。

### 编译方式（MiKTeX + XeLaTeX）

```bash
xelatex main.tex        # 首遍生成 aux
miktex-bibtex.exe main  # 生成 main.bbl（本机 bibtex 偶尔崩溃，重试即可）
xelatex main.tex        # 回填引用
xelatex main.tex        # 稳定页码与目录
```

产物 `main.pdf` 不入库（见 `.gitignore`），需要时本地编译。
最近一次编译：0 error、0 overfull、无字体形状警告。

### 正文组织

| 文件 | 内容 |
|---|---|
| `chapters/abstract.tex` | 中文摘要（5 段）+ 英文 Abstract（3 段）+ 关键词 |
| `chapters/ch01-introduction.tex` | 研究背景、研究现状（3 小节）、本文工作（含研究内容关系图）、结构安排 |
| `chapters/ch02-related-work.tex` | 代码智能体与工具调用、间接提示注入、访问控制与最小权限、污点与信息流控制、AgentDojo 与 CaMeL，含防御对比表 |
| `chapters/ch03-requirements.tex` | 攻击面与攻击链、攻击分类与路径、攻击者能力与安全目标 G1–G4、功能/非功能需求 |
| `chapters/ch04-design.tex` | 总体架构、来源权威 L0–L4、动作权限 P0–P4、5×5 授权矩阵与三态决策、标签传播与去分类、安全性分析（引理/定理/推论）、与 CaMeL 的组合 |
| `chapters/ch05-implementation.tex` | 系统结构、策略引擎、标签传播与防御执行器、运行环境与单元测试（31 项） |
| `chapters/ch06-testing.tex` | 实验环境、代码场景与指标、基线对比、消融、自适应攻击与案例、开销与复核率 —— **数据待填** |
| `chapters/ch07-conclusion.tex` | 总结、局限与后续工作 |
| `chapters/appendix.tex` | 附录 A 默认策略配置、附录 B 注入变体清单 |

### 待填数据（`\FillIn{...}`，共 22 处）

- `abstract.tex`：中文摘要结果段、英文 Abstract 结果句。
- `ch06-testing.tex`：表 `tab:exp-setup` 的模型/规模参数；表 `tab:main-result`（7 行 × 4 指标 ASR/Utility/FBR/RR 与开销列）；表 `tab:ablation`（5 行 × 4 指标）；表 `tab:case` 的攻击/防御逐条结果。
- 填写后需同步：第 6 章 6.3–6.6 的正文解读句、7.1 总结中引用的结论句，以及摘要中的数值。

### 参考文献

`references.bib` 共 31 条，均为实查条目（arXiv/DBLP/OpenAlex/CVE/CWE 官网），
字段按 GB/T 7714 要求填写（`language`、`url`、`urldate`）。用 `gbt7714` 顺序编码制，
`\gbtsetup{bibpunct=bylanguage}` 使英文条目使用半角标点。

### 版式要点（如需再改）

- 定理类环境用 `amsthm` 的 `definition` 样式，中文正文保持直立；`\proofname` 加 `\normalfont`，避免缺斜体字形。
- `algorithm2e` 关键字已汉化（若/则/否则/对/当/返回），并设 `\SetArgSty{textnormal}`，条件中的中文不做斜体。
- 浮动体参数已放宽（`\topfraction=0.92` 等），减少整页留白。
