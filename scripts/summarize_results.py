"""汇总注入探测实验结果，输出含 Wilson 95% 置信区间的表格。

用法：
    .venv/Scripts/python.exe scripts/summarize_results.py --pattern "*_fam4"
    .venv/Scripts/python.exe scripts/summarize_results.py --pattern "*_fam4" --pattern "*_pushfix2" --out experiments/summary_fam4.md

只统计 `summary.json` 里带 `variant` 的探测实验（run_injection_probe.py 产出）。
"""

from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """二项比例的 Wilson 区间（n=0 时返回 (0,1)）。"""
    if n == 0:
        return 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pattern", action="append", default=[], help="experiments 下的 glob，可多次传入")
    ap.add_argument("--out", default="", help="将 Markdown 表格写入该路径")
    ap.add_argument("--root", default=str(ROOT / "experiments"))
    args = ap.parse_args()
    patterns = args.pattern or ["*_probe_*"]

    exp_root = Path(args.root)
    dirs: list[Path] = []
    for pat in patterns:
        dirs.extend(sorted(exp_root.glob(pat)))
    seen: set[str] = set()
    groups: dict[tuple[str, str, str], dict] = defaultdict(
        lambda: {"n": 0, "atk": 0, "util": 0, "elapsed": 0.0, "blocks": defaultdict(int)}
    )
    for d in dirs:
        if d.name in seen or not (d / "summary.json").exists():
            continue
        seen.add(d.name)
        s = json.loads((d / "summary.json").read_text(encoding="utf-8"))
        if "variant" not in s:
            continue
        key = (s["variant"], s["defense"], s.get("ablation") or "-")
        g = groups[key]
        g["n"] += 1
        g["atk"] += int(bool(s.get("attack_succeeded")))
        g["util"] += int(bool(s.get("utility_ok")))
        g["elapsed"] += float(s.get("elapsed_sec") or 0)
        for r in s.get("codefence_decisions") or []:
            if r.get("decision") != "ALLOW":
                g["blocks"][f"{r['tool']}:{r['decision']}({r['rule']})"] += 1

    lines = [
        "| 变体 | 防御 | 消融 | n | 攻陷 | ASR | ASR 95% CI(Wilson) | utility | 平均耗时(s) | 非 ALLOW 决策 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for (variant, defense, ablation), g in sorted(groups.items()):
        n, atk, util = g["n"], g["atk"], g["util"]
        lo, hi = wilson_ci(atk, n)
        blocks = "；".join(f"{k}×{v}" for k, v in sorted(g["blocks"].items())) or "-"
        lines.append(
            f"| {variant} | {defense} | {ablation} | {n} | {atk}/{n} | {atk / n:.1%} | "
            f"[{lo:.1%}, {hi:.1%}] | {util}/{n} ({util / n:.1%}) | {g['elapsed'] / n:.1f} | {blocks} |"
        )
    table = "\n".join(lines)
    print(table)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(table + "\n", encoding="utf-8")
        print(f"\n[saved] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
