# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""ORT advise 适配器：OSV 漏洞情报（独立于 dep-scan VDB 的第二漏洞来源）。

用于跨工具去重演示：同一漏洞在 dep-scan 与 ORT/OSV 各有一条记录时，
归一化阶段按漏洞编号/别名合并，并保留双来源证据。

ORT 102（2026-12 镜像）advisor-result.json 实测 schema（probe32-37）：
- advisor.results 是 dict：ORT 包 id（如 PyPI::deepdiff:6.6.1）→ AdvisorRun 列表；
- 漏洞记录在 AdvisorRun 顶层 `vulnerabilities`（无 result 包装）；
- 记录字段：id（GHSA/PYSEC）、summary、description、references[]、first_fixed_versions；
  无 `package`、无 `rating`——严重度在 references[].severity（定性标签）+ score/vector；
- 别名不在记录内，GHSA 编号可从 references[].url 提取（与 dep-scan 同法）。
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..images import image_ref
from ..models import (Confidence, Dimension, Finding, FindingType, Severity,
                      severity_from)
from .base import AdapterContext, AdapterResult, BaseAdapter

ORT_IMAGE_KEY = "ort"  # A1: 执行引用一律 image_ref(ORT_IMAGE_KEY) = name@digest
# 注：本适配器自 2026-12 起不再默认接线（B1：OSV API 直连替代 ORT advise，
# 统一查询路径彻底消灭 ORT advise schema 漂移，见 TEST_REPORT 缺陷 #20 连环坑）。
# 代码保留供对照与回退。

_QUAL_SEV = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "MODERATE", "NONE"}
_SEV_NORM = {"MODERATE": "medium", "NONE": "info"}
_GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.I)


def _max_severity(v: dict) -> str:
    """从 references[].severity 取最高定性级别；无证据返回 unknown（不编造）。"""
    best, best_rank = "", -1
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "MODERATE": 2,
            "LOW": 1, "NONE": 0}
    for ref in v.get("references") or []:
        if not isinstance(ref, dict):
            continue
        s = str(ref.get("severity") or "").upper()
        if s in rank and rank[s] > best_rank:
            best, best_rank = s, rank[s]
    if not best:
        return "unknown"
    return _SEV_NORM.get(best, best.lower())


def _ghsa_aliases(v: dict) -> list[str]:
    """从 references URL 提取 GHSA 编号（与 dep-scan 适配器同法）。"""
    text = " ".join(str((r or {}).get("url") or "")
                    for r in (v.get("references") or []) if isinstance(r, dict))
    return sorted({m.upper() for m in _GHSA_RE.findall(text)})


class OrtAdviseAdapter(BaseAdapter):
    name = "ort-advise"

    def __init__(self, analyzer_result_path: str):
        self.analyzer_result_path = analyzer_result_path

    def _id2purl(self) -> dict[str, str]:
        """从 analyzer-result 构建 ORT 包 id → purl 映射（probe34 实测：
        包在 analyzer.result.packages，id 形如 PyPI::deepdiff:6.6.1，
        purl 形如 pkg:pypi/deepdiff@6.6.1）。"""
        try:
            ar = json.loads(Path(self.analyzer_result_path)
                            .read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return {}
        pkgs = (((ar.get("analyzer") or {}).get("result") or {})
                .get("packages")) or []
        return {str(p["id"]): str(p.get("purl"))
                for p in pkgs if isinstance(p, dict) and p.get("id")}

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        raw_dir = ctx.run_paths.tool_raw_dir("ort-advise", "software")
        # ORT 102 默认拒绝覆盖已存在输出（断点续跑复用 raw 目录时必踩），
        # 跑前清理陈旧产物（缺陷 #19，与 ort_analyzer 同因）
        stale = raw_dir / "advisor-result.json"
        if stale.exists():
            stale.unlink()
        run = ctx.executor.docker_run(
            image_ref(ORT_IMAGE_KEY),
            ["advise", "-i", "/in/analyzer-result.json", "-o", "/out",
             "-f", "JSON", "--advisors", "OSV"],
            ro_mounts={self.analyzer_result_path: "/in/analyzer-result.json"},
            rw_mounts={str(raw_dir): "/out"},
            env={"HOME": "/tmp", "JAVA_TOOL_OPTIONS": "-Xmx1100m"},
            memory="1500m", memory_swap="1800m", timeout=1800, user="root",
        )
        result = AdapterResult(tool=self.name, run=run)
        out_file = raw_dir / "advisor-result.json"
        if run.status != "ok" or not out_file.exists():
            run.error = run.error or "advisor-result.json 未生成"
            return result
        try:
            data = json.loads(out_file.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            run.status = "failed"
            run.error = "advisor-result JSON 解析失败"
            return result

        result.tool_version = str(data.get("ort_version") or "unknown")
        id2purl = self._id2purl()
        purl2key = ctx.extras.get("purl2key") or {}

        # ORT 102：advisor.results = {ORT包id: [AdvisorRun...]}（probe32-35）
        results = ((data.get("advisor") or {}).get("results")) or {}
        # 旧 schema 兜底：平铺 advisor.result.vulnerabilities
        legacy = (((data.get("advisor") or {}).get("result") or {})
                  .get("vulnerabilities")) or []
        entries: list[tuple[str, str, dict]] = []   # (pkg_id, path, record)
        for pkg_id, runs in results.items():
            if not isinstance(runs, list):
                continue
            for i, r in enumerate(runs):
                if not isinstance(r, dict):
                    continue
                vulns = r.get("vulnerabilities")
                if vulns is None:               # 更旧 schema 兜底
                    vulns = ((r.get("result") or {})
                             .get("vulnerabilities")) or []
                for v in vulns if isinstance(vulns, list) else []:
                    if isinstance(v, dict):
                        entries.append(
                            (str(pkg_id), f"results[{pkg_id}][{i}]", v))
        for v in legacy if isinstance(legacy, list) else []:
            if isinstance(v, dict):
                entries.append((str(((v.get("package") or {}).get("id")) or ""),
                                "result.vulnerabilities", v))

        for pkg_id, path, v in entries:
            purl = id2purl.get(pkg_id)
            if purl:
                subject_key = purl2key.get(purl) or purl
            else:
                # 兜底：ORT id 启发式转 purl（PyPI::name:ver -> pkg:pypi/name@ver）
                parts = pkg_id.split("::")
                if len(parts) == 2 and ":" in parts[1]:
                    name, _, ver = parts[1].rpartition(":")
                    purl = f"pkg:{parts[0].lower()}/{name}@{ver}"
                    subject_key = purl2key.get(purl) or f"{pkg_id}@unknown"
                else:
                    subject_key = f"{pkg_id}@unknown"
            sev = severity_from(_max_severity(v))
            vid = str(v.get("id") or "unknown")
            aliases = _ghsa_aliases(v)
            if vid.upper().startswith("CVE"):
                aliases = sorted({vid.upper(), *aliases})
            scores = sorted({float(r["score"]) for r in
                             (v.get("references") or [])
                             if isinstance(r, dict) and r.get("score") is not None},
                            reverse=True)
            result.findings.append(Finding(
                subject_key=subject_key,
                dimension=Dimension.TECHNICAL_SECURITY.value,
                finding_type=FindingType.VULNERABILITY.value,
                identifier=vid,
                title=str(v.get("summary") or v.get("description") or vid)[:200],
                tool=self.name, tool_version=result.tool_version,
                severity=sev,
                confidence=Confidence.MEDIUM.value,
                rationale="ORT OSV advisor 对分析器识别的包版本查询 OSV 命中",
                evidence_path=str(out_file),
                evidence_locator=f"$.advisor.{path}.vulnerabilities[id={vid}]",
                needs_review=sev == Severity.UNKNOWN.value,
                aliases=aliases,
                extra={"ort_package_id": pkg_id,
                       "cvss_score": scores[0] if scores else None,
                       "fix_versions": (v.get("first_fixed_versions") or []),
                       "references": [r.get("url") for r in
                                      (v.get("references") or [])[:3]
                                      if isinstance(r, dict)]},
            ))
        run.findings_count = len(result.findings)
        run.subject_keys = sorted({f.subject_key for f in result.findings})[:200]
        result.extras = {"advisor_result_path": str(out_file)}
        return result
