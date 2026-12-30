# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""ORT 分析器适配器：Python 生态依赖识别（Poetry/Pip 项目）。

实测结论（tool_matrix.md 边界 #1/#3）：
- ORT Poetry 分析器通过内部 poetry export 读取锁文件，不执行目标代码 → 安全可用；
- ORT NPM 分析器需要执行 npm install 构建 node_modules → 违反约束，npm 走 cdxgen；
- ORT analyze 耗时较长（poetry 30 包约 2m15s），需配置文件控制仅启用所需包管理器。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..images import image_ref
from ..models import Confidence, Finding, Dimension, FindingType, Subject, now_iso
from ..models import MetaValue
from .base import AdapterContext, AdapterResult, BaseAdapter

ORT_IMAGE_KEY = "ort"  # A1: 执行引用一律 image_ref(ORT_IMAGE_KEY) = name@digest

# ORT 102 双配置文件（实测 probe23/25b/27/29，见 tool_matrix 边界 #3b/#3c）：
# - 全局 config（-c）：ort.analyzer 块（启用包管理器等）
# - RepositoryConfiguration（--repository-configuration-file）：顶层 excludes，
#   排除 tests/** 等目录——仓库测试夹具含故意损坏的 poetry.lock
#   （tests/fixtures/incompatible_lock 等），ORT 尝试解析会报
#   unresolved errors → exit=2（实测排除后消失）
_ORT_GLOBAL_TMPL = """---
ort:
  analyzer:
    enabled_package_managers: [{managers}]
    allow_dynamic_versions: false
    skip_excluded: true
"""

_ORT_REPO_TMPL = """---
excludes:
  paths:
    - pattern: "tests/**"
      reason: "TEST_OF"
    - pattern: "examples/**"
      reason: "EXAMPLE_OF"
"""


class OrtAnalyzerAdapter(BaseAdapter):
    name = "ort-analyzer"

    def __init__(self, package_managers: list[str] | None = None):
        # python 生态默认仅 Poetry（poetry.lock 项目）；Pip 走 python-inspector，较慢
        self.package_managers = package_managers or ["Poetry"]

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        src = Path(ctx.subjects["software"].source_dir or "")
        raw_dir = ctx.run_paths.tool_raw_dir("ort-analyzer", "software")
        cfg = raw_dir / "ort-config.yml"
        cfg.write_text(_ORT_GLOBAL_TMPL.format(managers=", ".join(self.package_managers)),
                       encoding="utf-8")
        repo_cfg = raw_dir / "ort-repo-config.yml"
        repo_cfg.write_text(_ORT_REPO_TMPL, encoding="utf-8")
        # ORT 102 默认拒绝覆盖已存在的输出（断点续跑复用 raw 目录时必踩），
        # analyze 无 force CLI 旗标 → 跑前清理陈旧产物（缺陷 #19）
        stale = raw_dir / "analyzer-result.json"
        if stale.exists():
            stale.unlink()
        run = ctx.executor.docker_run(
            image_ref(ORT_IMAGE_KEY),
            # ORT 102（2026-12 镜像）配置重构：analyzer 配置移入全局 config
            # （-c），excludes 留在 RepositoryConfiguration（顶层键，无 ort:
            # 包装）——两文件分传（实测 UnrecognizedPropertyException 定位）。
            ["-c", "/cfg/ort-config.yml", "analyze", "-i", "/in", "-o", "/out",
             "-f", "JSON",
             "--repository-configuration-file", "/cfg/ort-repo-config.yml"],
            ro_mounts={str(src): "/in", str(raw_dir): "/cfg"},
            rw_mounts={str(raw_dir): "/out"},
            env={"HOME": "/tmp", "JAVA_TOOL_OPTIONS": "-Xmx1100m"},
            memory="1500m", memory_swap="1800m",
            timeout=1800, user="root",
        )
        result = AdapterResult(tool=self.name, run=run)
        out_file = raw_dir / "analyzer-result.json"
        if run.status != "ok" or not out_file.exists():
            run.error = run.error or "analyzer-result.json 未生成"
            return result
        data = _load(out_file)
        if not isinstance(data, dict):
            run.status = "failed"
            run.error = "ORT 结果 JSON 解析失败"
            return result

        res = data.get("analyzer") or {}
        res = res.get("result") or res  # v102: {"analyzer": {"result": ...}}
        env_meta = res.get("environment") or {}
        tv = env_meta.get("tool_versions") or env_meta.get("ort_version")
        result.tool_version = (str(tv.get("ORT")) if isinstance(tv, dict) and tv.get("ORT")
                               else str(tv) if tv else "unknown")
        projects = res.get("projects") or []
        packages = res.get("packages") or []
        dep_graphs = res.get("dependency_graphs") or {}
        issues = res.get("issues") or {}

        # 包 id -> purl
        pkg_by_id: dict[str, dict] = {}
        for p in packages:
            pid = p.get("id") or ""
            if pid:
                pkg_by_id[pid] = p

        # 直接依赖：每个 project 的依赖图第一层
        direct_ids: set[str] = set()
        transitive_ids: set[str] = set()
        for proj in projects:
            pid = proj.get("id") or ""
            graph = dep_graphs.get(pid) or {}
            for child in graph.get(pid) or []:
                direct_ids.add(child)
            # BFS 其余层
            seen = {pid, *direct_ids}
            queue = [c for c in (graph.get(pid) or [])]
            while queue:
                node = queue.pop()
                for ch in graph.get(node) or []:
                    if ch not in seen:
                        seen.add(ch)
                        transitive_ids.add(ch)
                        queue.append(ch)

        lockfile = (src / "poetry.lock").exists() or (src / "Pipfile.lock").exists()
        for pid, p in pkg_by_id.items():
            name = p.get("name") or pid.split(":")[-2 if pid.count(":") >= 2 else -1]
            version = str(p.get("version") or "unknown")
            purl = p.get("purl") or pid
            subj = Subject(
                kind="component",
                name=str(name), version=version, purl=str(purl),
                ecosystem=str(purl.split("/")[1].split(":")[0]) if "/" in str(purl) else "pypi",
                declared_version_basis="lockfile-pin" if lockfile else "range-resolution",
                dep_type="runtime" if pid in direct_ids else None,
            )
            subj.metadata["identified_by"] = MetaValue(
                "ORT analyzer (" + ",".join(self.package_managers) + ")",
                f"ort {run.version or 'unknown'}", now_iso(), Confidence.HIGH.value)
            declared = p.get("declared_licenses") or p.get("declared_licenses_processed") or {}
            lic = declared.get("spdx_expression") if isinstance(declared, dict) else declared
            if lic:
                subj.metadata["declared_license"] = MetaValue(
                    lic, "ORT analyzer", now_iso(), Confidence.MEDIUM.value)
            result.packages[subj.key] = subj

        # 分析器自身 issues（如 python-inspector 的解析瑕疵）作为低危发现保留
        for proj_id, msgs in (issues or {}).items():
            for m in msgs if isinstance(msgs, list) else [msgs]:
                text = m.get("message") if isinstance(m, dict) else str(m)
                if text:
                    result.findings.append(Finding(
                        subject_key=ctx.subjects["software"].key,
                        dimension=Dimension.SUPPLY_CHAIN.value,
                        finding_type=FindingType.TRACEABILITY.value,
                        identifier="ort-analyzer-issue",
                        title=f"ORT 分析器告警（{proj_id}）：{str(text)[:120]}",
                        tool=self.name, tool_version=run.version or "unknown",
                        severity="low", confidence=Confidence.HIGH.value,
                        rationale="分析过程中的非致命告警，保留为可追溯性证据",
                        evidence_path=str(out_file),
                        needs_review=False,
                    ))

        direct_keys = [result.packages[f"{p.get('purl') or pid}@{p.get('version')}"].key
                       for pid, p in pkg_by_id.items() if pid in direct_ids
                       if f"{p.get('purl') or pid}@{p.get('version')}" in result.packages]
        result.extras = {
            "analyzer_result_path": str(out_file),
            "direct_keys": direct_keys,
            "total_components": len(result.packages),
            "project_ids": [p.get("id") for p in projects],
        }
        result.findings.append(Finding(
            subject_key=ctx.subjects["software"].key,
            dimension=Dimension.SUPPLY_CHAIN.value,
            finding_type=FindingType.SBOM.value,
            identifier="sbom-ort",
            title=f"SBOM 生成成功（Python/ORT）：{len(result.packages)} 个组件，"
                  f"直接依赖 {len(direct_keys)} 个",
            tool=self.name, tool_version=run.version or "unknown",
            severity="info", confidence=Confidence.HIGH.value,
            rationale="ORT 分析器读取锁文件生成（不执行目标代码）",
            evidence_path=str(out_file),
        ))
        run.findings_count = len(result.findings)
        run.subject_keys = [ctx.subjects["software"].key]
        return result


def _load(p: Path) -> Any:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
