# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""CLI 入口。

用法：
  python -m pipeline assess --repo https://github.com/python-poetry/poetry --version 1.7.1
  python -m pipeline assess --repo https://github.com/mochajs/mocha --version v10.2.0
  python -m pipeline assess --repo https://github.com/junit-team/junit-framework --version r6.1.3
  python -m pipeline resume --run-dir runs/<run_id>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .orchestrator import Orchestrator


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="supply-chain-risk-pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("assess", help="对 GitHub 仓库的指定版本做完整评估")
    p1.add_argument("--repo", required=True, help="GitHub 仓库 URL")
    p1.add_argument("--version", required=True, help="Tag / Release / Commit SHA")
    p1.add_argument("--out", default="runs", help="输出根目录")
    p1.add_argument("--run-id", default=None, help="指定 run id（默认按 仓库-版本-时间 生成）")
    p1.add_argument("--config", default=None, help="评估规则 YAML 路径")
    p1.add_argument("--github-token", default=None, help="GitHub token（可选，提高 API 限额）")
    p1.add_argument("--skip-scan", action="store_true", help="仅执行阶段1-5（调试用）")
    p1.add_argument("--skip-image-lock", action="store_true",
                    help="显式豁免镜像 digest 预检（A1；记入运行状态，慎用）")

    p2 = sub.add_parser("resume", help="从已有 run 目录断点续跑")
    p2.add_argument("--run-dir", required=True)
    p2.add_argument("--skip-scan", action="store_true")
    p2.add_argument("--skip-image-lock", action="store_true")

    args = ap.parse_args(argv)

    if args.cmd == "assess":
        orch = Orchestrator.from_cli(args)
        return orch.run()
    if args.cmd == "resume":
        orch = Orchestrator.resume(Path(args.run_dir),
                                   skip_scan=args.skip_scan,
                                   skip_image_lock=args.skip_image_lock)
        return orch.run()

    return 2


if __name__ == "__main__":
    sys.exit(main())
