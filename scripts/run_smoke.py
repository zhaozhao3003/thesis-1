"""运行离线冒烟测试（单元 + 集成），保存完整日志与摘要到 experiments/。

用法：
    .venv/Scripts/python.exe scripts/run_smoke.py
"""

from __future__ import annotations

import json
import platform
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    outdir = ROOT / "experiments" / f"{ts}_smoke_tests"
    outdir.mkdir(parents=True, exist_ok=True)

    cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    elapsed = time.perf_counter() - t0
    output = proc.stdout + "\n" + proc.stderr
    (outdir / "unittest_output.txt").write_text(output, encoding="utf-8")

    m = re.search(r"Ran (\d+) tests? in", output)
    total = int(m.group(1)) if m else -1
    ok = proc.returncode == 0
    summary = {
        "timestamp": ts,
        "command": " ".join(cmd),
        "returncode": proc.returncode,
        "passed": ok,
        "total_tests": total,
        "elapsed_sec": round(elapsed, 3),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "output_file": str((outdir / "unittest_output.txt").relative_to(ROOT)).replace("\\", "/"),
    }
    (outdir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(output)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
