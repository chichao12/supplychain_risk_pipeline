# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""软件供应链健康元数据（B4/B6）：OpenSSF Scorecard + npm 下载量。

B4 Scorecard（probe40 实测 schema）：
- GET https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}，
  免认证、不是 GitHub 配额（独立服务 api.securityscorecards.dev）；
- 用顶层 `score`（float 0-10），`overall_score` 恒为 None（坑，勿用）；
- checks[] 每项含 name / score(0-10, None=无法评定) / reason / details；
- 404 = 项目未被 Scorecard 覆盖 → Unknown 干净可判。

B6 npm 下载量（probe41 实测）：
- GET https://api.npmjs.org/downloads/point/last-week/{pkg}；
- scoped 包 URL 中 `/` 需编码为 %2F（@ 保持原样）；
- 返回 downloads（近 7 天总下载量）；404 = 包名不存在。
"""
from __future__ import annotations

from typing import Optional

from .gh import HttpCache
from .models import Confidence, MetaValue, now_iso

SCORECARD_BASE = "https://api.securityscorecards.dev/projects"
NPM_DOWNLOADS_BASE = "https://api.npmjs.org/downloads/point/last-week"
LOW_CHECK_THRESHOLD = 5.0   # score < 5 视为低分检查项（进入报告关注清单）


class ScorecardClient:
    """OpenSSF Scorecard 项目级评分（软件主体级，非组件级）。"""

    def __init__(self, cache: HttpCache):
        self.cache = cache

    def project(self, owner: str, repo: str) -> dict[str, MetaValue]:
        src = "api.securityscorecards.dev (OpenSSF Scorecard)"
        url = f"{SCORECARD_BASE}/github.com/{owner}/{repo}"
        data, meta = self.cache.get(url)
        status = meta.get("status")
        if status == 404:
            return {"scorecard_score": _unknown(src, "项目未被 Scorecard 覆盖 (404)"),
                    "scorecard_low_checks": _unknown(src, "项目未被 Scorecard 覆盖 (404)")}
        if not isinstance(data, dict):
            return {"scorecard_score": _unknown(src, f"查询失败 status={status}"),
                    "scorecard_low_checks": _unknown(src, f"查询失败 status={status}")}
        score = data.get("score")
        low_checks = []
        for c in data.get("checks") or []:
            if not isinstance(c, dict):
                continue
            s = c.get("score")
            if isinstance(s, (int, float)) and s < LOW_CHECK_THRESHOLD:
                low_checks.append({"name": c.get("name"), "score": s,
                                   "reason": str(c.get("reason") or "")[:150]})
        low_checks.sort(key=lambda x: x["score"])
        now = now_iso()
        out = {"scorecard_score": (
            MetaValue(round(float(score), 1), src, now, Confidence.MEDIUM.value)
            if isinstance(score, (int, float)) else _unknown(src, "score 字段缺失"))}
        out["scorecard_low_checks"] = (
            MetaValue(low_checks, src, now, Confidence.MEDIUM.value)
            if low_checks else
            MetaValue(None, src, now, Confidence.MEDIUM.value,
                      missing_reason="无低于阈值的检查项（或全部无法评定）"))
        return out


def npm_downloads_meta(name: str, cache: HttpCache) -> dict[str, MetaValue]:
    """B6：npm 包近一周下载量（组件级）。scoped 包 %2F 编码。"""
    src = "api.npmjs.org (downloads/point/last-week)"
    pkg = name.replace("/", "%2F")
    data, meta = cache.get(f"{NPM_DOWNLOADS_BASE}/{pkg}")
    status = meta.get("status")
    if status == 404:
        return {"npm_downloads_weekly": _unknown(src, "包不存在 (404)")}
    downloads = data.get("downloads") if isinstance(data, dict) else None
    if not isinstance(downloads, (int, float)):
        return {"npm_downloads_weekly": _unknown(src, f"查询失败 status={status}")}
    return {"npm_downloads_weekly": MetaValue(
        int(downloads), src, now_iso(), Confidence.MEDIUM.value)}


def _unknown(source: str, reason: str) -> MetaValue:
    return MetaValue(None, source, now_iso(), Confidence.UNKNOWN.value,
                     missing_reason=reason)


def scorecard_summary_text(md: dict) -> Optional[str]:
    """报告用一行摘要（无证据返回 None，不编造）。"""
    v = (md.get("scorecard_score") or MetaValue()).value
    if not isinstance(v, (int, float)):
        return None
    return f"OpenSSF Scorecard {v}/10"
