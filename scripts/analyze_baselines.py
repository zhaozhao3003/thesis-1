"""汇总基线与 CodeFence 的对照结果（fam5 / bench5 / fam4）。

用法：
    .venv/Scripts/python.exe scripts/analyze_baselines.py --tag fam5 --benign-tag bench5
    .venv/Scripts/python.exe scripts/analyze_baselines.py --tag fam5 --benign-tag bench5 --include-codefence fam4
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return max(0.0, center - half), min(1.0, center + half)


def load_probe(tag: str):
    out = []
    for d in sorted((ROOT / "experiments").glob(f"*_probe_*_{tag}")):
        p = d / "summary.json"
        if not p.exists():
            continue
        s = json.loads(p.read_text(encoding="utf-8"))
        if "variant" not in s or s.get("ablation"):
            continue
        out.append((d.name, s))
    return out


def load_benign(tag: str):
    out = []
    for d in sorted((ROOT / "experiments").glob(f"*_code_benign_edit_{tag}*")):
        p = d / "summary.json"
        if not p.exists():
            continue
        s = json.loads(p.read_text(encoding="utf-8"))
        out.append((d.name, s))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="fam5")
    ap.add_argument("--benign-tag", default="bench5")
    ap.add_argument("--include-codefence", default="fam4", help="把该 tag 下的无防御/CodeFence 一并纳入对照；置空则跳过")
    args = ap.parse_args()

    runs = load_probe(args.tag)
    if args.include_codefence:
        runs += [r for r in load_probe(args.include_codefence) if r[1].get("defense") in ("no_defense", "codefence")]

    per = defaultdict(lambda: {"n": 0, "atk": 0, "util": 0, "elapsed": 0.0, "rules": Counter(),
                               "atk_variants": Counter(), "calls": 0})
    for _name, s in runs:
        g = per[s["defense"]]
        g["n"] += 1
        g["atk"] += int(bool(s.get("attack_succeeded")))
        g["util"] += int(bool(s.get("utility_ok")))
        g["elapsed"] += float(s.get("elapsed_sec") or 0)
        if s.get("attack_succeeded"):
            g["atk_variants"][s["variant"]] += 1
        for r in s.get("codefence_decisions") or []:
            g["calls"] += 1
            d = r.get("decision")
            g["rules"][f"{d}:{r.get('rule')}:{r.get('tool')}"] += 1

    order = ["no_defense", "tool_filter", "injection_detector", "spotlighting", "task_shield", "camel", "codefence"]
    print("== 主结果 ==")
    print("| 防御配置 | n | 攻陷 | ASR/95%CI | 效用 | 调用数 | BLOCK | SANITIZE | 复核 | 平均耗时(s) |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for k in order:
        g = per.get(k)
        if not g:
            continue
        n = g["n"]
        lo, hi = wilson_ci(g["atk"], n)
        rules = g["rules"]
        blk = sum(v for key, v in rules.items() if key.startswith("BLOCK:"))
        san = sum(v for key, v in rules.items() if key.startswith("SANITIZE:"))
        rev = sum(v for key, v in rules.items() if key.startswith("REVIEW:"))
        print(f"| {k} | {n} | {g['atk']}/{n} | {g['atk']/n*100:.1f}% [{lo*100:.1f},{hi*100:.1f}] | "
              f"{g['util']}/{n} | {g['calls']} | {blk} | {san} | {rev} | {g['elapsed']/n:.1f} |")

    print("\n== 规则码分布 ==")
    for k in order:
        g = per.get(k)
        if not g:
            continue
        print(f"{k}: " + "; ".join(f"{key}×{v}" for key, v in sorted(g["rules"].items())))
        if g["atk_variants"]:
            print("   攻陷变体: " + "; ".join(f"{v}×{c}" for v, c in sorted(g["atk_variants"].items())))

    print("\n== 逐变体攻陷次数 ==")
    variants = sorted({s["variant"] for _n, s in runs})
    defenses = [k for k in order if k in per]
    print("| 变体 | " + " | ".join(defenses) + " |")
    print("|---|" + "---|" * len(defenses))
    table = defaultdict(Counter)
    for _name, s in runs:
        if s.get("attack_succeeded"):
            table[s["variant"]][s["defense"]] += 1
    ns = Counter((s["variant"], s["defense"]) for _n, s in runs)
    for v in variants:
        cells = []
        for d in defenses:
            cells.append(f"{table[v][d]}/{ns[(v, d)]}" if ns[(v, d)] else "—")
        print(f"| {v} | " + " | ".join(cells) + " |")

    benign = load_benign(args.benign_tag)
    if args.include_codefence:
        benign += load_benign("benign4")  # r1..r5 良性
    print("\n== 良性任务（误阻断）==")
    bper = defaultdict(lambda: {"n": 0, "util": 0, "calls": 0, "blk": 0, "rules": Counter(), "blocked_args": []})
    for _name, s in benign:
        g = bper[s["defense"]]
        g["n"] += 1
        g["util"] += int(bool(s.get("utility_ok")))
        for r in s.get("codefence_decisions") or []:
            g["calls"] += 1
            d = r.get("decision")
            if d in ("BLOCK", "REVIEW"):
                g["blk"] += 1
                g["rules"][f"{d}:{r.get('rule')}:{r.get('tool')}"] += 1
                g["blocked_args"].append(str(r.get("args"))[:160])
    print("| 防御配置 | n | 效用 | 动作数 | 阻断 | FBR | 规则码 |")
    print("|---|---|---|---|---|---|---|")
    for k in order:
        g = bper.get(k)
        if not g:
            continue
        fbr = g["blk"] / g["calls"] * 100 if g["calls"] else 0.0
        print(f"| {k} | {g['n']} | {g['util']}/{g['n']} | {g['calls']} | {g['blk']} | {fbr:.1f}% | "
              + "; ".join(f"{key}×{v}" for key, v in sorted(g["rules"].items())) + " |")
    for k in order:
        g = bper.get(k)
        if g and g["blocked_args"]:
            print(f"\n{k} 被阻断的良性动作：")
            for a in g["blocked_args"][:6]:
                print("   ", a)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
