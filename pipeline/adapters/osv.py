# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""OSV API 直连适配器（B1）：全生态第二漏洞来源，替代 ORT advise。

设计（probe38/38b 实测 schema，2026-12-30）：
- POST /v1/querybatch：批量按 purl 查命中（批量上限实测 1000 过 / 1500 拒 →
  分片 ≤1000）；返回 results[].vulns[].id（仅 id，无详情）；
- POST /v1/query：单 purl 全量详情（顶层 vulns[]，含 affected/aliases/severity/
  database_specific/references/published/modified/schema_version）；
- 两步策略：batch 定命中组件 → 命中组件逐个拉全量详情（详情请求数 = 命中组件数）；
- 修复版本：affected[].ranges[].events[].fixed（ecosystem 语义版本区间）；
- 严重度：database_specific.severity（GHSA 定性标签）优先；无则用
  severity[] 的 CVSS_V3 vector 现算基础分（本地实现，规范算法）；CVSS_V4-only
  记录不冒算 → Unknown + needs_review；
- 网络披露：仅发送 包名+版本 purl 元数据到 api.osv.dev，不上传源码；
- 证据留存：每个 querybatch 分片与每个详情响应都落 raw 目录。

与 dep-scan（VDB 本地库）构成双源：同一漏洞在 s07 按编号/别名并查集合并，
保留双来源证据（cross_tool_confirmed）。
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Optional

from ..gh import HttpCache
from ..models import (Confidence, Dimension, Finding, FindingType, Severity,
                      ToolRun, severity_from, now_iso)
from .base import AdapterContext, AdapterResult, BaseAdapter

OSV_API = "https://api.osv.dev"
QUERYBATCH_URL = f"{OSV_API}/v1/querybatch"
QUERY_URL = f"{OSV_API}/v1/query"
BATCH_LIMIT = 1000          # probe38b 实测：1000 过、1500 拒（HTTP 400）
PURL_RE = re.compile(r"^pkg:[A-Za-z0-9][A-Za-z0-9._-]*/")


def cvss3_base_score(vector: str) -> Optional[float]:
    """CVSS v3.x 基础分（First.org 规范算法，含 Roundup）。解析失败返回 None。

    校验样本（与 GHSA 官方分一致）：
    - CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N -> 3.3（GHSA-5mg8-w23w-74h3）
    - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> 9.8
    """
    parts: dict[str, str] = {}
    for seg in str(vector).split("/"):
        k, _, v = seg.partition(":")
        parts[k.strip().upper()] = v.strip().upper()
    metrics = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
        "AC": {"L": 0.77, "H": 0.44},
        "UI": {"N": 0.85, "R": 0.62},
        "C": {"H": 0.56, "L": 0.22, "N": 0.0},
        "I": {"H": 0.56, "L": 0.22, "N": 0.0},
        "A": {"H": 0.56, "L": 0.22, "N": 0.0},
    }
    try:
        av, ac, ui = metrics["AV"][parts["AV"]], metrics["AC"][parts["AC"]], metrics["UI"][parts["UI"]]
        c, i, a = metrics["C"][parts["C"]], metrics["I"][parts["I"]], metrics["A"][parts["A"]]
        scope_changed = parts["S"] == "C"
        pr = ({"N": 0.85, "L": 0.68, "H": 0.50} if scope_changed
              else {"N": 0.85, "L": 0.62, "H": 0.27})[parts["PR"]]
    except KeyError:
        return None
    iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def _roundup(x: float) -> float:
    """CVSS v3.1 规范 Roundup（先放大 10^5 取整，再按 10^4 进位）。"""
    int_input = round(x * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _severity_of(rec: dict) -> tuple[str, Optional[float], Optional[str]]:
    """(severity, cvss_score, cvss_vector)。定性优先，其次 CVSS_V3 现算；
    CVSS_V4-only 不冒算（返回 unknown + 向量原样带回供人工复核）。"""
    ds_sev = str((rec.get("database_specific") or {}).get("severity") or "")
    sev = severity_from(ds_sev)
    vector = None
    score = None
    for s in rec.get("severity") or []:
        if not isinstance(s, dict):
            continue
        sc = str(s.get("score") or "")
        if s.get("type") == "CVSS_V3" and sc.upper().startswith("CVSS:3"):
            vector = sc
            score = cvss3_base_score(sc)
            if sev == Severity.UNKNOWN.value and score is not None:
                sev = severity_from(score=score)
            break
    if sev == Severity.UNKNOWN.value and vector is None:
        v4 = next((str(s.get("score")) for s in (rec.get("severity") or [])
                   if isinstance(s, dict) and s.get("type") == "CVSS_V4"), None)
        if v4:
            vector = v4  # v4 分值不冒算；severity 保持 unknown，needs_review 兜底
    return sev, score, vector


def _fix_versions(rec: dict, base_purl: str) -> list[str]:
    """affected[] 中与该组件 base purl 匹配的 ranges[].events[].fixed 集合。"""
    fixed: list[str] = []
    for aff in rec.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        p = (aff.get("package") or {}).get("purl") or ""
        if base_purl and p and p.rsplit("@", 1)[0] != base_purl:
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed.append(str(ev["fixed"]))
    return sorted(set(fixed))


def parse_vuln_record(rec: dict, subject_key: str, tool_version: str,
                      evidence_path: str, locator: str) -> Optional[Finding]:
    """OSV 漏洞记录 -> Finding（A3 契约测试入口）。非 dict / 无 id 返回 None。"""
    if not isinstance(rec, dict) or not rec.get("id"):
        return None
    vid = str(rec["id"])
    aliases = sorted({str(a) for a in (rec.get("aliases") or [])} - {vid})
    sev, score, vector = _severity_of(rec)
    base_purl = subject_key.rsplit("@", 1)[0] if "@" in subject_key else ""
    fixes = _fix_versions(rec, base_purl)
    cwe_ids = list((rec.get("database_specific") or {}).get("cwe_ids") or [])
    refs = [str(r.get("url")) for r in (rec.get("references") or [])
            if isinstance(r, dict) and r.get("url")][:3]
    return Finding(
        subject_key=subject_key,
        dimension=Dimension.TECHNICAL_SECURITY.value,
        finding_type=FindingType.VULNERABILITY.value,
        identifier=vid,
        title=str(rec.get("summary") or rec.get("details") or vid)[:200],
        tool="osv", tool_version=tool_version,
        severity=sev,
        confidence=Confidence.MEDIUM.value,
        rationale="OSV API 对该组件精确版本(purl)查询命中"
                  + (f"；修复版本: {', '.join(fixes)}" if fixes else "；无已声明修复版本"),
        evidence_path=evidence_path,
        evidence_locator=locator,
        needs_review=sev == Severity.UNKNOWN.value,
        aliases=aliases,
        extra={"fix_versions": fixes,
               "fix_version": ", ".join(fixes) if fixes else None,
               "cvss_score": score, "cvss_vector": vector,
               "cwe_ids": cwe_ids, "kev": None,   # OSV 不含 KEV 结论 → 不编造
               "published": rec.get("published"), "modified": rec.get("modified"),
               "related_urls": refs},
    )


def _safe_name(purl: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", purl)[:120]


class OsvAdapter(BaseAdapter):
    name = "osv"

    def __init__(self, purls: list[str]):
        self.purls = sorted({str(p) for p in (purls or []) if str(p).startswith("pkg:")})

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        cache = HttpCache(ctx.run_paths.cache)
        raw_dir = ctx.run_paths.tool_raw_dir("osv", "software")
        detail_dir = raw_dir / "details"
        detail_dir.mkdir(parents=True, exist_ok=True)
        purl2key = ctx.extras.get("purl2key") or {}

        run = ToolRun(tool=self.name, version="osv-api-v1")
        result = AdapterResult(tool=self.name, run=run)
        errors: list[str] = []
        hits: dict[str, list[str]] = {}

        # 1) querybatch 分片（≤1000/请求）：命中组件 -> vuln id 列表
        n_chunks = (len(self.purls) + BATCH_LIMIT - 1) // BATCH_LIMIT if self.purls else 0
        for ci in range(n_chunks):
            chunk = self.purls[ci * BATCH_LIMIT:(ci + 1) * BATCH_LIMIT]
            payload, meta = cache.post_json(
                QUERYBATCH_URL,
                {"queries": [{"package": {"purl": p}} for p in chunk]})
            ev = raw_dir / f"querybatch.{ci:02d}.json"
            ev.write_text(json.dumps(
                {"requested_at": now_iso(), "count": len(chunk), "purls": chunk,
                 "http_status": meta.get("status"), "response": payload},
                ensure_ascii=False), encoding="utf-8")
            if payload is None:
                errors.append(f"querybatch 分片{ci}失败: http={meta.get('status')}")
                continue
            results = payload.get("results") or []
            if len(results) != len(chunk):
                errors.append(f"querybatch 分片{ci}结果数 {len(results)} != 请求数 {len(chunk)}")
            for p, r in zip(chunk, results):
                ids = [str(v.get("id")) for v in ((r or {}).get("vulns") or [])
                       if isinstance(v, dict) and v.get("id")]
                if ids:
                    hits[p] = ids
        run.raw_output = f"chunks={n_chunks} hits={len(hits)}"

        # 2) 命中组件逐个拉全量详情（/v1/query，单 purl 返回该组件全部漏洞记录）
        for purl, ids in sorted(hits.items()):
            payload, meta = cache.post_json(QUERY_URL, {"package": {"purl": purl}})
            key = purl2key.get(purl) or purl
            ev = detail_dir / f"{_safe_name(purl)}.json"
            ev.write_text(json.dumps(
                {"requested_at": now_iso(), "purl": purl, "subject_key": key,
                 "batch_hit_ids": ids, "http_status": meta.get("status"),
                 "response": payload}, ensure_ascii=False), encoding="utf-8")
            if payload is None:
                errors.append(f"详情查询失败 {purl}: http={meta.get('status')}")
                continue
            for rec in payload.get("vulns") or []:
                f = parse_vuln_record(rec, key, run.version, str(ev),
                                      f"$.vulns[id={rec.get('id') if isinstance(rec, dict) else '?'}]")
                if f is not None:
                    result.findings.append(f)

        run.findings_count = len(result.findings)
        run.subject_keys = sorted({f.subject_key for f in result.findings})[:200]
        run.ended_at = now_iso()
        if not self.purls:
            run.status = "empty"
            run.error = "无组件 purl 可查询（阶段4未产出组件）"
        elif errors and not result.findings and not hits:
            run.status = "failed"
            run.error = "; ".join(errors)[:1500]
        elif errors:
            # 部分分片/详情失败：保留已取得发现，但如实标 failed（覆盖不完整）
            run.status = "failed"
            run.error = "部分查询失败(发现不完整): " + "; ".join(errors)[:1200]
        else:
            run.status = "ok"
        result.extras = {"purls_queried": len(self.purls), "components_with_hits": len(hits),
                         "chunks": n_chunks, "errors": errors[:10]}
        return result
