# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""证据质量元数据（A2）：VDB 漏洞库快照新鲜度显性化。

背景（probe42 实测）：dep-scan 使用本地 VDB 快照（vdb.meta 含 created_utc /
cve_data_count / schema_version），扫描结论只覆盖"快照时点已知"的漏洞。
此前该新鲜度信息对报告读者不可见——快照过旧会把"库旧"误读成"组件干净"。

实现：读取 PIPELINE_VDB_DIR/vdb.meta + GitHub API 查 AppThreat/vulnerability-db
最新 release（走 HttpCache，有磁盘缓存，避免消耗匿名限额），两者对比得出：
- vdb_created_utc / vdb_cve_count / vdb_schema_version：本地快照事实；
- vdb_upstream_release / vdb_upstream_published_at：上游最新 release 事实；
- vdb_age_days：快照至今天数；vdb_is_current：本地创建时间 >= 上游发布时间。

缺失一律 Unknown 并记录原因，不编造；上游 API 失败不影响本地事实字段。
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .models import Confidence, MetaValue, now_iso

VDB_REPO_LATEST = "https://api.github.com/repos/AppThreat/vulnerability-db/releases/latest"
SOURCE_LOCAL = "vdb.meta (本地 VDB 快照)"
SOURCE_UPSTREAM = "github.com/AppThreat/vulnerability-db (latest release)"

_FRESH_FIELDS = ("vdb_created_utc", "vdb_cve_count", "vdb_schema_version",
                 "vdb_upstream_release", "vdb_upstream_published_at",
                 "vdb_age_days", "vdb_is_current")


def read_vdb_meta(vdb_dir: Optional[str]) -> dict[str, Any]:
    """vdb.meta 解析（JSON 优先，key=value 行回退）。文件缺失/坏损返回 {}。"""
    if not vdb_dir:
        return {}
    p = Path(vdb_dir) / "vdb.meta"
    if not p.exists():
        return {}
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return {}
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except ValueError:
        pass
    out: dict[str, Any] = {}
    for line in text.splitlines():
        k, _, v = line.partition("=")
        if k.strip() and v.strip():
            out[k.strip()] = v.strip()
    return out


def _parse_utc(s: Any) -> Optional[datetime]:
    if not isinstance(s, str) or not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def vdb_freshness(cache_dir: Path, vdb_dir: Optional[str] = None) -> dict[str, MetaValue]:
    """组装 vdb_* 元数据字段（s02 消费）。vdb_dir 缺省取 PIPELINE_VDB_DIR。"""
    vdb_dir = vdb_dir or os.environ.get("PIPELINE_VDB_DIR") or str(Path.home() / ".cache" / "scrp" / "vdb")
    from .gh import HttpCache
    cache = HttpCache(Path(cache_dir))

    out: dict[str, MetaValue] = {}
    meta = read_vdb_meta(vdb_dir)

    def mv(name: str, value: Any, source: str, conf: str = Confidence.HIGH.value,
           missing: str = "") -> None:
        out[name] = (MetaValue(value, source, now_iso(), conf)
                     if value is not None else
                     MetaValue(None, source, now_iso(), Confidence.UNKNOWN.value,
                               missing_reason=missing or "无证据"))

    created_raw = meta.get("created_utc")
    mv("vdb_created_utc", created_raw, SOURCE_LOCAL,
       missing="vdb.meta 缺失或无 created_utc")
    mv("vdb_cve_count", meta.get("cve_data_count"), SOURCE_LOCAL,
       missing="vdb.meta 缺失或无 cve_data_count")
    mv("vdb_schema_version", meta.get("schema_version"), SOURCE_LOCAL,
       missing="vdb.meta 缺失或无 schema_version")

    created = _parse_utc(created_raw)

    # 上游 latest release（匿名 GitHub API，走 HttpCache 24h 磁盘缓存）
    data, req_meta = cache.get(VDB_REPO_LATEST)
    status = req_meta.get("status")
    tag = published = None
    if isinstance(data, dict):
        tag = data.get("tag_name")
        published = data.get("published_at")
    mv("vdb_upstream_release", tag, SOURCE_UPSTREAM,
       missing=f"GitHub latest release 查询失败 status={status}（匿名限额 60/h）")
    mv("vdb_upstream_published_at", published, SOURCE_UPSTREAM,
       missing=f"GitHub latest release 查询失败 status={status}")

    published_dt = _parse_utc(published)
    age = None
    if created is not None:
        age = max(0, (datetime.now(timezone.utc) - created).days)
    mv("vdb_age_days", age, SOURCE_LOCAL, missing="created_utc 不可解析")

    is_current = None
    if created is not None and published_dt is not None:
        # 快照创建不早于上游最新发布 → 视为当前（同日多 release 也算覆盖）
        is_current = created >= published_dt
    mv("vdb_is_current", is_current, f"{SOURCE_LOCAL} × {SOURCE_UPSTREAM}",
       missing="本地快照时间或上游发布时间缺失，无法判定")
    return out


def evidence_quality_view(md: dict[str, MetaValue]) -> dict[str, Any]:
    """s09 报告"证据质量"段：从软件元数据中抽取 vdb_*/scorecard 等字段。"""
    out: dict[str, Any] = {}
    for k in _FRESH_FIELDS:
        if k in md:
            out[k] = asdict(md[k])
    sc = md.get("scorecard_score")
    if sc is not None:
        out["openssf_scorecard"] = asdict(sc)
        low = md.get("scorecard_low_checks")
        if low is not None:
            out["scorecard_low_checks"] = asdict(low)
    return out
