# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""dep-scan (OWASP dep-scan v7) 适配器：漏洞 + 许可证合规扫描。

输入：已生成的 CycloneDX BOM（--target-kind bom）。
输出格式按实测做容错解析：v7 可能输出 JSON 数组或 SARIF；缺失字段记 Unknown。
网络访问目的披露：VDB（本地 sqlite 漏洞库）同步，仅查询 包名+版本 元数据。
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from ..images import image_ref
from ..models import (Confidence, Dimension, Finding, FindingType, Severity,
                      severity_from)
from ..models import MetaValue, now_iso
from .base import AdapterContext, AdapterResult, BaseAdapter

DEPSCAN_IMAGE_KEY = "depscan"  # A1: 执行引用一律 image_ref(...) = name@digest


class DepscanAdapter(BaseAdapter):
    name = "dep-scan"

    def __init__(self, bom_path: str, checks: str | None = None,
                 vdb_dir: str | None = None, vdb_flavor: str | None = None):
        self.bom_path = bom_path
        self.checks = checks  # 如 "SCA,license"（v7 --checks）
        # VDB 持久化目录（宿主机）。首次运行需下载数据库，必须挂载复用；
        # 默认取环境变量 PIPELINE_VDB_DIR，未设置则使用用户缓存。
        self.vdb_dir = vdb_dir or os.environ.get("PIPELINE_VDB_DIR") or str(Path.home() / ".cache" / "scrp" / "vdb")
        # VDB flavor（v7 --vdb-flavor）。默认 app-only：仅应用生态公告，
        # 落地约 2.1G（full 含 OS 发行版公告约 8.9G，共享数据盘装不下——
        # 见 docs/tool_matrix.md 边界 #6）。可用环境变量 PIPELINE_VDB_FLAVOR 覆盖。
        # 注意：flavor 必须与 VDB_HOME 中已下载变体一致，否则触发重新下载。
        self.vdb_flavor = vdb_flavor or os.environ.get("PIPELINE_VDB_FLAVOR", "app-only")

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        raw_dir = ctx.run_paths.tool_raw_dir("dep-scan", "bom")
        mounts_rw = {str(raw_dir): "/out"}
        if self.vdb_dir:
            cache = Path(self.vdb_dir).expanduser().resolve()
            cache.mkdir(parents=True, exist_ok=True)
            self.vdb_dir = str(cache)
            # 容器 HOME 被覆盖为 /tmp（隔离容器内杂项写入），depscan 按
            # $HOME/.local/share/vdb 解析 VDB 路径——挂载点必须一致，
            # 否则挂到 /home/owasp/... 会被无视，VDB 重新下载进容器 /tmp
            # （tmpfs≈内存一半，解压 1.8G 必 ENOSPC，E2E 首跑实测）。
            mounts_rw[self.vdb_dir] = "/tmp/.local/share/vdb"
        run = ctx.executor.docker_run(
            image_ref(DEPSCAN_IMAGE_KEY),
            ["depscan", "scan", "/in/bom.json", "--target-kind", "bom",
             "--no-banner", "--format", "json",
             "--vdb-flavor", self.vdb_flavor]
            + (["--checks", self.checks] if self.checks else [])
            + ["-o", "/out"],
            ro_mounts={self.bom_path: "/in/bom.json"},
            rw_mounts=mounts_rw,
            env={"HOME": "/tmp"},
            user=f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") and os.getuid() else None,
            memory="2000m", memory_swap="3000m",
            timeout=3600 if self.vdb_dir else 2400,
        )
        result = AdapterResult(tool=self.name, run=run)
        # v7 输出文件名形如 depscan-bom.json / depscan-bom-*.json；取全部 json 兜底
        result_files = sorted(raw_dir.glob("*.json"))
        if run.status != "ok" and not result_files:
            run.error = run.error or "无输出文件"
            return result
        if not result_files:
            run.status = "empty"
            run.error = "dep-scan 运行成功但无 JSON 输出（可能未发现且未生成报告）"
            return result
        if run.status == "ok":
            result.tool_version = _probe_version(ctx, raw_dir)

        purl2key = ctx.extras.get("purl2key") or {}
        n_vuln = 0
        for f in result_files:
            data = _load(f)
            if data is None:
                continue
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict) and isinstance(data.get("findings"), list):
                items = data["findings"]          # v7: depscan.findings.json（实测结构）
            elif isinstance(data, dict) and "runs" in data:   # SARIF
                items = _sarif_items(data)
            else:
                items = []   # bom.vdr.json / manifest / focus 等非发现文档：跳过
            for it in items:
                for fd in (_parse_finding(it, f, ctx, purl2key,
                                          result.tool_version) or []):
                    result.findings.append(fd)
                    if fd.finding_type == FindingType.VULNERABILITY.value:
                        n_vuln += 1

        run.findings_count = n_vuln
        run.subject_keys = sorted({fd.subject_key for fd in result.findings})[:200]
        result.extras = {
            "output_files": [str(p) for p in result_files],
            "vuln_count": n_vuln,
        }
        return result


def _parse_finding(it: dict, src: Path, ctx: AdapterContext,
                   purl2key: dict, tool_version: str) -> list[Finding]:
    """解析 v7 发现条目（2026-12-30 cve-lab 实测 schema）：
    id=dsf1:hash（工具内部号）；rule=CVE/GHSA 编号；components=[purl]；
    fix.fixed_versions=[..]；exploitability.grade；references 含 GHSA advisory URL；
    无 cvss_score / kev / aliases 字段（app-only flavor 实测 0/362 含 kev 字样）。
    返回列表：一条发现涉及多个组件时拆成多条（各组件独立风险对象）。"""
    if not isinstance(it, dict):
        return []
    vid = str(it.get("rule") or it.get("id") or "")
    if not vid:
        return []
    purls = [str(p) for p in (it.get("components") or []) if isinstance(p, str)]
    matched_by = str(it.get("matched_by") or "")
    if matched_by and matched_by not in purls:
        purls.append(matched_by)
    subject_keys = [purl2key[p] for p in purls if p in purl2key]
    if not subject_keys:
        subject_keys = [purls[0]] if purls else ["unknown@unknown"]

    sev = severity_from(it.get("severity"), None)
    fix = it.get("fix") or {}
    fixed_versions = [str(v) for v in (fix.get("fixed_versions") or [])
                      if v is not None]
    fix_str = ", ".join(fixed_versions) if fixed_versions else None
    # KEV：v7 常规输出不含 KEV 结论——缺证据记 None（Unknown），
    # 绝不写 False 冒充"已确认不在 KEV"（未扫描不判 PASS）
    kev: bool | None = None
    for pr in it.get("properties") or []:
        if isinstance(pr, dict) and "kev" in str(pr.get("name", "")).lower():
            kev = str(pr.get("value", "")).strip().lower() in ("true", "1", "yes")
    grade = ((it.get("exploitability") or {}).get("grade")) or None
    insights = None
    for pr in it.get("properties") or []:
        if isinstance(pr, dict) and pr.get("name") == "depscan:insights":
            insights = pr.get("value")
    aliases = _ghsa_aliases(it)
    title = str(it.get("title") or vid)[:200]
    rationale = "VDB(app-only) 匹配到该组件版本；" \
        + (f"修复版本: {fix_str}" if fix_str else "无已知修复版本") \
        + (f"；exploitability={grade}" if grade else "")
    related = [str(r.get("url")) for r in (it.get("references") or [])
               if isinstance(r, dict) and r.get("url")][:3]
    out: list[Finding] = []
    for sk in subject_keys:
        out.append(Finding(
            subject_key=sk,
            dimension=Dimension.TECHNICAL_SECURITY.value,
            finding_type=FindingType.VULNERABILITY.value,
            identifier=vid,
            title=title,
            tool="dep-scan", tool_version=tool_version,
            severity=sev,
            confidence=Confidence.MEDIUM.value,
            rationale=rationale,
            evidence_path=str(src),
            evidence_locator=f"$.rule={vid} id={str(it.get('id') or '')[:24]}",
            needs_review=sev == Severity.UNKNOWN.value,
            aliases=aliases,
            extra={"fix_version": fix_str, "kev": kev, "cvss_score": None,
                   "package": (purls[0].rsplit("/", 1)[-1] if purls else None),
                   "match_via": it.get("match_via") or [],
                   "insights": insights,
                   "related_urls": related},
        ))
    return out


def _ghsa_aliases(it: dict) -> list[str]:
    """从 title/references URL 中提取 GHSA 编号作为跨工具去重别名。"""
    text = str(it.get("title") or "") + " " + " ".join(
        str((r or {}).get("url") or "") for r in (it.get("references") or [])
        if isinstance(r, dict))
    found = {m.upper() for m in
             re.findall(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", text, re.I)}
    return sorted(found)


def _sarif_items(sarif: dict) -> list[dict]:
    items = []
    for r in sarif.get("runs") or []:
        for res in r.get("results") or []:
            props = res.get("properties") or {}
            flat = dict(props)
            flat.setdefault("id", (res.get("ruleId") or ""))
            msg = ((res.get("message") or {}).get("text") or "")
            flat.setdefault("short_description", msg)
            flat.setdefault("severity", props.get("severity"))
            items.append(flat)
    return items


def _load(p: Path) -> Any:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def _probe_version(ctx: AdapterContext, raw_dir: Path) -> str:
    # v7 manifest 自带 depscanVersion，优先直读；失败再起容器探测
    mf = raw_dir / "depscan.manifest.json"
    if mf.exists():
        d = _load(mf)
        if isinstance(d, dict) and d.get("depscanVersion"):
            return str(d["depscanVersion"])
    r = ctx.executor.docker_run(
        image_ref(DEPSCAN_IMAGE_KEY), ["depscan", "version"], entrypoint=None,
        network="none", timeout=120, env={"HOME": "/tmp"})
    out = (r.raw_output or "").strip()
    if out:
        return out.splitlines()[0].strip()[:40]
    return "unknown"
