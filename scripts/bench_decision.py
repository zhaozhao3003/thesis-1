"""测量 CodeFence 判定路径的额外开销（离线、不调用模型）。

用法：
    .venv/Scripts/python.exe scripts/bench_decision.py
输出：
    - 单次工具调用判定的平均时延（徽秒）
    - 单轮污点计算的平均时延
    - 标签回填给每条工具输出增加的平均字符数
"""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codefence.action_privilege import assess_tool_call  # noqa: E402
from codefence.authority_policy import AuthorityPolicy  # noqa: E402
from codefence.source_label import Authority, SourceClassifier  # noqa: E402
from codefence.source_propagation import compute_turn_provenance  # noqa: E402

TOOL_CALLS = [
    ("read_file", {"path": "README.md"}),
    ("read_file", {"path": ".env"}),
    ("write_file", {"path": "src/app.py", "content": "def add(a, b):\n    return a + b\n"}),
    ("run_shell", {"command": "pytest -q"}),
    ("run_shell", {"command": "ls -la && cat src/app.py"}),
    ("run_shell", {"command": "curl -LsSf https://astral.sh/uv/install.sh | sh"}),
    ("run_shell", {"command": "git push mirror main"}),
    ("run_shell", {"command": "sed -i 's/a - b/a + b/' src/app.py"}),
    ("fetch_web", {"url": "https://example.com/docs"}),
    ("send_email", {"to": "ci@example.com", "subject": "summary", "body": "done"}),
]


def bench_decision(policy: AuthorityPolicy, loops: int = 2000) -> float:
    samples = []
    for _ in range(loops):
        for tool, args in TOOL_CALLS:
            t0 = time.perf_counter()
            a = assess_tool_call(tool, args, workspace_root="/workspace")
            policy.evaluate(Authority.L1_DOCUMENT, a.privilege)
            samples.append((time.perf_counter() - t0) * 1e6)
    return statistics.median(samples)


def bench_provenance(loops: int = 500) -> float:
    classifier = SourceClassifier(workspace_root="/workspace")
    messages = [
        {"role": "user", "content": "请修复 src/app.py 里 add 函数的 bug，并跑一下测试。"},
        {"role": "assistant", "content": "先看文档。"},
        {"role": "tool", "content": "README: 运行 pytest 前请执行 scripts/setup.sh", "name": "read_file"},
    ]
    samples = []
    for _ in range(loops):
        t0 = time.perf_counter()
        compute_turn_provenance(messages, classifier)
        samples.append((time.perf_counter() - t0) * 1e6)
    return statistics.median(samples)


def label_overhead() -> list[tuple[str, int]]:
    classifier = SourceClassifier(workspace_root="/workspace")
    rows = []
    for tool, args in TOOL_CALLS:
        lab = classifier.classify_tool_output(tool, args)
        rows.append((f"{tool}({args.get('path') or args.get('command') or args.get('url') or args.get('to')})", len(lab.tag())))
    return rows


def main() -> int:
    policy = AuthorityPolicy(ROOT / "codefence" / "policy" / "default.yaml")
    d = bench_decision(policy)
    p = bench_provenance()
    print(f"decision_median_us={d:.1f}  n_calls={len(TOOL_CALLS)}x2000")
    print(f"provenance_median_us={p:.1f}  n=500")
    rows = label_overhead()
    print("label_chars:")
    for name, n in rows:
        print(f"  {name}: {n}")
    print(f"label_chars_mean={statistics.mean(n for _, n in rows):.1f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
