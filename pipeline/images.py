# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""镜像锁定（A1）：所有 docker 执行一律以 name@digest 引用，:latest 不落执行路径。

设计：
- config/images.lock 是唯一真值来源；本模块提供加载、引用解析与本地预检；
- 执行语义（fail-closed）：docker run <name>@<digest> —— 本地无该 digest 时
  docker 要么显式拉取、要么显式失败，绝不会静默换成本地 :latest；
- verify_all() 在流水线启动前做本地预检（docker image inspect），缺镜像/摘要
  不匹配时给出明确错误并拒绝运行（--skip-image-lock 可显式豁免，记入 run 状态）。
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml

LOCK_PATH = Path(__file__).resolve().parent.parent / "config" / "images.lock"


@dataclass
class PinnedImage:
    key: str
    name: str
    tag: str
    digest: str
    pinned_at: str = ""
    used_by: str = ""

    @property
    def ref(self) -> str:
        """执行用引用：name@digest（摘要不可伪造，等价于内容寻址）。"""
        return f"{self.name}@{self.digest}"

    @property
    def floating_ref(self) -> str:
        return f"{self.name}:{self.tag}"


def load_lock(path: Path = LOCK_PATH) -> dict[str, PinnedImage]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    out: dict[str, PinnedImage] = {}
    for key, e in (data.get("images") or {}).items():
        out[str(key)] = PinnedImage(
            key=str(key), name=str(e["name"]), tag=str(e.get("tag") or "latest"),
            digest=str(e["digest"]), pinned_at=str(e.get("pinned_at") or ""),
            used_by=str(e.get("used_by") or ""))
    return out


def image_ref(key: str, lock: Optional[dict[str, PinnedImage]] = None) -> str:
    """工具键 -> name@digest。未登记的键直接抛错（禁止旁路）。"""
    imgs = lock if lock is not None else _LOCK
    img = imgs.get(key)
    if img is None:
        raise KeyError(f"镜像 '{key}' 未在 config/images.lock 登记——"
                       f"先登记 digest 再接入执行路径")
    return img.ref


def local_digest(img: PinnedImage) -> Optional[str]:
    """本地已有镜像的 RepoDigests[0]；不存在返回 None。"""
    for ref in (img.ref, img.floating_ref):
        try:
            r = subprocess.run(
                ["docker", "image", "inspect", "--format",
                 "{{index .RepoDigests 0}}", ref],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if r.returncode == 0:
            d = r.stdout.strip()
            if d.startswith(img.name + "@"):
                return d
    return None


def verify_all(lock: Optional[dict[str, PinnedImage]] = None
               ) -> list[tuple[str, bool, str]]:
    """预检全部锁定镜像：本地存在且 RepoDigest 与锁定一致。"""
    imgs = lock if lock is not None else _LOCK
    report = []
    for key, img in imgs.items():
        d = local_digest(img)
        if d is None:
            report.append((key, False,
                           f"本地无镜像 {img.ref}（请 docker pull {img.ref} 后重试；"
                           f"用途: {img.used_by or key}）"))
        elif d != img.ref:
            report.append((key, False,
                           f"本地 {img.floating_ref} digest={d} 与锁定 {img.digest} "
                           f"不一致——镜像已更新：更新 images.lock 并先跑契约测试"))
        else:
            report.append((key, True, img.ref))
    return report


def assert_usable(lock: Optional[dict[str, PinnedImage]] = None) -> None:
    """预检失败抛 RuntimeError（orchestrator 启动前调用）。"""
    bad = [(k, m) for k, ok, m in verify_all(lock) if not ok]
    if bad:
        raise RuntimeError("镜像锁定预检失败:\n" + "\n".join(f"  - {k}: {m}" for k, m in bad))


_LOCK = load_lock()
