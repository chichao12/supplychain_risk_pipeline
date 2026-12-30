# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""运行状态与断点续跑。

每个评估运行对应 runs/<run_id>/ 目录：
  state.json      阶段状态机（断点续跑依据）
  logs/<stage>.log 阶段独立日志
  raw/            工具原始输出（证据留存）
  cache/          HTTP 响应 / 源码 / 组件制品缓存
  normalized/     归一化中间产物
  report/         最终报告

stage 状态：pending -> running -> done | failed | skipped
resume 时 done 的阶段直接复用其产物。
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from .models import now_iso

STAGES = [
    "s01_identify", "s02_software_metadata", "s03_fetch_sources",
    "s04_dependencies", "s05_components", "s06_scan",
    "s07_normalize", "s08_compliance", "s09_report",
]


class RunPaths:
    def __init__(self, run_dir: Path):
        self.run_dir = Path(run_dir)
        self.logs = self.run_dir / "logs"
        self.raw = self.run_dir / "raw"
        self.cache = self.run_dir / "cache"
        self.normalized = self.run_dir / "normalized"
        self.report = self.run_dir / "report"
        self.src = self.cache / "src"          # 目标软件源码（只读使用）
        self.comp_src = self.cache / "components"

    def ensure(self) -> None:
        for p in (self.run_dir, self.logs, self.raw, self.cache,
                  self.normalized, self.report, self.src, self.comp_src):
            p.mkdir(parents=True, exist_ok=True)

    def tool_raw_dir(self, tool: str, target: str = "software") -> Path:
        d = self.raw / f"{tool}.{target}"
        d.mkdir(parents=True, exist_ok=True)
        # 工具容器多以非 root（uid 1000）运行：宿主机 root 建的目录默认 755
        # 会导致容器写输出 EACCES（实测：cdxgen /out/bom.json、dep-scan /out）。
        # 幂等 chmod，已存在的旧目录同样修正。Windows 上 chmod 为近似 no-op。
        try:
            os.chmod(d, 0o777)
        except OSError:
            pass
        return d


class RunState:
    def __init__(self, run_dir: Path, inputs: dict[str, Any]):
        self.paths = RunPaths(run_dir)
        self.file = self.paths.run_dir / "state.json"
        self.data: dict[str, Any] = {
            "run_id": self.paths.run_dir.name,
            "created_at": now_iso(),
            "inputs": inputs,
            "stages": {s: self._new_stage() for s in STAGES},
            "artifacts": {},
            "failures": [],
        }
        self.paths.ensure()

    @staticmethod
    def _new_stage() -> dict[str, Any]:
        return {"status": "pending", "started_at": None, "ended_at": None,
                "error": None, "outputs": [], "log": None}

    # ---------- IO ----------
    @classmethod
    def load(cls, run_dir: Path) -> "RunState":
        rs = cls.__new__(cls)
        rs.paths = RunPaths(run_dir)
        rs.file = rs.paths.run_dir / "state.json"
        rs.data = json.loads(rs.file.read_text(encoding="utf-8"))
        # 前向兼容：缺失的阶段补全结构；已存在的阶段补缺失键
        # （手改 state.json / 旧版本状态文件都不会再 KeyError）
        for s in STAGES:
            sd = rs.data["stages"].setdefault(s, cls._new_stage())
            for k, v in cls._new_stage().items():
                sd.setdefault(k, v)
        return rs

    def save(self) -> None:
        self.file.write_text(json.dumps(self.data, ensure_ascii=False, indent=2),
                             encoding="utf-8")

    # ---------- 阶段操作 ----------
    def stage(self, name: str) -> dict[str, Any]:
        return self.data["stages"][name]

    def is_done(self, name: str) -> bool:
        return self.stage(name)["status"] == "done"

    def begin(self, name: str) -> None:
        st = self.stage(name)
        st.update(status="running", started_at=now_iso(), ended_at=None, error=None)
        log = self.paths.logs / f"{name}.log"
        log.touch(exist_ok=True)
        st["log"] = str(log)

    def done(self, name: str, outputs: Optional[list[str]] = None) -> None:
        st = self.stage(name)
        st.update(status="done", ended_at=now_iso(),
                  outputs=sorted(set(st["outputs"] + (outputs or []))))

    def failed(self, name: str, error: str) -> None:
        self.stage(name).update(status="failed", ended_at=now_iso(), error=error)
        self.data["failures"].append({"stage": name, "at": now_iso(), "error": error})

    def skipped(self, name: str, reason: str) -> None:
        self.stage(name).update(status="skipped", ended_at=now_iso(), error=reason)

    def log(self, name: str, msg: str) -> None:
        log = self.paths.logs / f"{name}.log"
        with log.open("a", encoding="utf-8") as f:
            f.write(f"[{now_iso()}] {msg}\n")

    def artifact(self, key: str, path: str) -> None:
        self.data["artifacts"][key] = path

    def artifact_path(self, key: str) -> Optional[Path]:
        v = self.data["artifacts"].get(key)
        return Path(v) if v else None
