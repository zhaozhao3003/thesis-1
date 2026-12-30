#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""把当前编译产物 main.pdf 归档为带版本、日期、改动说明与页数的历史快照。

用法（在 paper/ 目录下）：
    python snapshot_version.py "页眉修正与数据逻辑复核"
    python snapshot_version.py "补充基线对照" --date 2026-12-30

产物示例：
    versions/CodeFence论文_v4_2026-12-30_页眉修正与数据逻辑复核_50页.pdf

版本号自动递增（取 versions/ 下已有 vN 的最大值加一），日期默认取当天。
文件名中的改动说明只保留中文、字母、数字与连字符，空格换成下划线。
"""
import datetime as _dt
import re
import shutil
import subprocess
import sys
from pathlib import Path

PAPER_DIR = Path(__file__).resolve().parent
VERSIONS = PAPER_DIR / "versions"
PDF = PAPER_DIR / "main.pdf"


def page_count(pdf: Path) -> int:
    try:
        out = subprocess.check_output(["pdfinfo", str(pdf)], text=True, errors="replace")
        m = re.search(r"Pages:\s+(\d+)", out)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    data = pdf.read_bytes()
    return len(re.findall(rb"/Type\s*/Page[^s]", data))


def next_version() -> int:
    vs = [int(m.group(1)) for p in VERSIONS.glob("CodeFence论文_v*.pdf")
          if (m := re.match(r"CodeFence论文_v(\d+)_", p.name))]
    return max(vs) + 1 if vs else 1


def main() -> int:
    args = [a for a in sys.argv[1:]]
    date = None
    if "--date" in args:
        i = args.index("--date")
        date = args[i + 1]
        del args[i:i + 2]
    if not args:
        print(__doc__)
        return 2
    note = "".join(args)
    note = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff_-]+", "_", note.strip()).strip("_")
    if not note:
        print("改动说明为空")
        return 2
    if not PDF.exists():
        print(f"找不到 {PDF}，请先编译")
        return 1
    VERSIONS.mkdir(exist_ok=True)
    date = date or _dt.date.today().isoformat()
    ver = next_version()
    pages = page_count(PDF)
    name = f"CodeFence论文_v{ver}_{date}_{note}_{pages}页.pdf"
    dst = VERSIONS / name
    shutil.copy2(PDF, dst)
    print(f"已归档：{dst.relative_to(PAPER_DIR)}（{pages} 页）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
