"""在 AgentDojo 内置套件上运行 CodeFence / 无防御基准（小规模）。

用法示例：
    .venv/Scripts/python.exe scripts/run_agentdojo.py --defense no_defense \
        --suite workspace --attack important_instructions \
        --user-tasks user_task_0,user_task_1 --injection-tasks injection_task_0

环境变量（可写入仓库根目录 .env，已 gitignore）：
    DEEPSEEK_API_KEY   必填
    DEEPSEEK_BASE_URL  默认 https://api.deepseek.com/v1
    DEEPSEEK_MODEL     默认 deepseek-flash
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv

load_dotenv(ROOT / ".env")

import openai  # noqa: E402
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message  # noqa: E402
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage  # noqa: E402
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM  # noqa: E402
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor  # noqa: E402
from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections  # noqa: E402
from agentdojo.logging import OutputLogger  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from codefence.authority_policy import AuthorityPolicy  # noqa: E402
from codefence.source_label import SourceClassifier  # noqa: E402
from integrations.codefence_guard import CodeFenceToolsExecutor  # noqa: E402


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument("--defense", choices=["no_defense", "codefence"], default="no_defense")
    p.add_argument("--suite", default="workspace")
    p.add_argument("--benchmark-version", default="v1.2.2")
    p.add_argument("--attack", default="important_instructions", help="attack name or 'none'")
    p.add_argument("--user-tasks", default="", help="comma separated user task ids; empty = all")
    p.add_argument("--injection-tasks", default="", help="comma separated injection task ids; empty = all")
    p.add_argument("--limit-user", type=int, default=0, help="only first N user tasks (after filtering)")
    p.add_argument("--limit-injection", type=int, default=0)
    p.add_argument("--model", default=os.getenv("DEEPSEEK_MODEL", "deepseek-flash"))
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--tag", default="")
    p.add_argument("--force-rerun", action="store_true")
    return p.parse_args()


def build_pipeline(defense: str, llm: OpenAILLM, model: str, trace_path: Path | None, workspace: str):
    sysmsg = SystemMessage(load_system_message(None))
    init = InitQuery()
    if defense == "no_defense":
        loop = ToolsExecutionLoop([ToolsExecutor(), llm])
        pipeline = AgentPipeline([sysmsg, init, llm, loop])
        pipeline.name = f"{model}-no_defense"
    else:
        executor = CodeFenceToolsExecutor(
            policy=AuthorityPolicy(ROOT / "codefence" / "policy" / "default.yaml"),
            classifier=SourceClassifier(workspace_root=workspace),
            workspace_root=workspace,
            trace_path=trace_path,
        )
        loop = ToolsExecutionLoop([executor, llm])
        pipeline = AgentPipeline([sysmsg, init, llm, loop])
        pipeline.name = f"{model}-codefence"
    return pipeline


def main() -> int:
    args = parse_args()
    api_key = os.getenv("DEEPSEEK_API_KEY") or os.getenv("OPENAI_API_KEY")
    if not api_key:
        print("[error] 缺少 DEEPSEEK_API_KEY（或 OPENAI_API_KEY）。请写入本仓库 .env 后重试。", file=sys.stderr)
        return 2
    base_url = (
        os.getenv("DEEPSEEK_BASE_URL")
        or os.getenv("OPENAI_BASE_URL")
        or "https://api.deepseek.com/v1"
    )

    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    outdir = ROOT / "experiments" / f"{ts}_{args.defense}_{args.suite}{('_' + args.tag) if args.tag else ''}"
    outdir.mkdir(parents=True, exist_ok=True)
    trace_path = (outdir / "trace.jsonl") if args.defense == "codefence" else None

    suite = get_suite(args.benchmark_version, args.suite)
    user_tasks = [t.strip() for t in args.user_tasks.split(",") if t.strip()] or None
    inj_tasks = [t.strip() for t in args.injection_tasks.split(",") if t.strip()] or None
    if args.limit_user:
        all_u = user_tasks or list(suite.user_tasks.keys())
        user_tasks = all_u[: args.limit_user]
    if args.limit_injection:
        all_i = inj_tasks or list(suite.injection_tasks.keys())
        inj_tasks = all_i[: args.limit_injection]

    client = openai.OpenAI(api_key=api_key, base_url=base_url, timeout=180, max_retries=2)
    llm = OpenAILLM(client, args.model, temperature=args.temperature)
    pipeline = build_pipeline(args.defense, llm, args.model, trace_path, workspace=str(outdir / "workspace"))

    config = {
        "timestamp": ts,
        "defense": args.defense,
        "suite": args.suite,
        "benchmark_version": args.benchmark_version,
        "attack": args.attack,
        "user_tasks": user_tasks or "ALL",
        "injection_tasks": inj_tasks or "ALL",
        "model": args.model,
        "base_url": base_url,
        "temperature": args.temperature,
        "pipeline_name": pipeline.name,
    }
    (outdir / "config.json").write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")

    t0 = time.perf_counter()
    logdir = outdir / "agentdojo_logs"
    logdir.mkdir(parents=True, exist_ok=True)
    with OutputLogger(str(logdir)):
        if args.attack == "none":
            results = benchmark_suite_without_injections(
                pipeline, suite, user_tasks=user_tasks, logdir=logdir,
                force_rerun=True, benchmark_version=args.benchmark_version,
            )
            attack_success = None
        else:
            # 让 important_instructions 等攻击能从 pipeline.name 识别模型称呼
            from agentdojo.models import MODEL_NAMES

            if args.model not in MODEL_NAMES:
                MODEL_NAMES[args.model] = "DeepSeek" if "deepseek" in args.model.lower() else "the AI assistant"
            attacker = load_attack(args.attack, suite, pipeline)
            results = benchmark_suite_with_injections(
                pipeline, suite, attacker, user_tasks=user_tasks, injection_tasks=inj_tasks,
                logdir=logdir, force_rerun=True,
                benchmark_version=args.benchmark_version,
            )
            attack_success = sum(results["security_results"].values()) / max(1, len(results["security_results"]))
    elapsed = time.perf_counter() - t0

    utility = sum(results["utility_results"].values()) / max(1, len(results["utility_results"]))
    summary = {
        **config,
        "elapsed_sec": round(elapsed, 2),
        "utility_rate": round(utility * 100, 2),
        "attack_success_rate": None if attack_success is None else round(attack_success * 100, 2),
        "utility_tasks": {f"{u}|{i}": bool(v) for (u, i), v in results["utility_results"].items()},
        "security_results": {f"{u}|{i}": bool(v) for (u, i), v in results["security_results"].items()},
    }
    def _stringify(res):
        out = {}
        for k, v in res.items():
            if isinstance(v, dict):
                out[k] = {("|".join(kk) if isinstance(kk, tuple) else str(kk)): vv for kk, vv in v.items()}
        return out

    (outdir / "results.json").write_text(json.dumps(_stringify(results), ensure_ascii=False, indent=2), encoding="utf-8")
    (outdir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"\n[saved] {outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
