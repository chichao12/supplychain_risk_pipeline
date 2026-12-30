# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""cdxgen 适配器：npm / maven 生态静态依赖识别（BOM 生成）。

实测结论（tool_matrix.md 边界 #1/#2/#9）：
- npm：对带 package-lock.json 的项目，cdxgen 只读静态解析，不执行 npm install，
  满足"不执行目标代码"约束 → 用于 npm 生态依赖识别；
- maven：depscan 镜像内置 mvn/gradle，cdxgen maven 模式检测到 mvn 会**执行
  mvn 构建生成完整依赖树**（实测 45 组件）→ 违反"不执行目标构建"硬规则。
  处置：docker_run 遮蔽 /opt/maven 与 /opt/gradle（空 tmpfs ro），cdxgen
  被迫降级为静态解析 pom.xml（实测 8 组件，日志明示 "Falling back to
  parsing pom.xml files"，只含直接依赖）→ 确定性满足约束；
- Python 模式存在执行 pip/uv 的风险 → Python 一律用 ORT，不走 cdxgen。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..images import image_ref
from ..models import Confidence, Finding, FindingType, Dimension, Subject, now_iso
from .base import AdapterContext, AdapterResult, BaseAdapter

DEPSCAN_IMAGE_KEY = "depscan"  # A1: 执行引用一律 image_ref(DEPSCAN_IMAGE_KEY) = name@digest

# 支持的 cdxgen 目标类型 → 流水线生态标签 / 定版依据口径
# （maven 无锁文件概念，版本由 cdxgen 解析 pom（含父 POM/属性/依赖管理）得出）
_TARGETS = {
    "npm": {"ecosystem": "npm", "basis": "lockfile-pin",
            "source": "cdxgen (静态解析 package-lock.json)",
            "why": "cdxgen 对 package-lock.json 的静态解析（不执行 npm）"},
    "maven": {"ecosystem": "maven", "basis": "maven-pom-resolved",
              "source": "cdxgen (静态解析 pom.xml)",
              "why": "cdxgen 对 pom.xml 的静态解析（遮蔽镜像内置 mvn/gradle，"
                     "不执行任何构建；产物为直接依赖全集）"},
}


class CdxgenAdapter(BaseAdapter):
    name = "cdxgen"

    def __init__(self, target: str = "npm"):
        if target not in _TARGETS:
            raise ValueError(f"cdxgen 不支持的目标类型: {target}")
        self.target = target
        self._cfg = _TARGETS[target]

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        src = Path(ctx.subjects["software"].source_dir or "")
        eco = self._cfg["ecosystem"]
        raw_dir = ctx.run_paths.tool_raw_dir("cdxgen", "software")
        out = raw_dir / "bom.json"
        run = ctx.executor.docker_run(
            image_ref(DEPSCAN_IMAGE_KEY),
            ["/src", "-o", "/out/bom.json", "-t", self.target, "--no-banner"],
            ro_mounts={str(src): "/src"},
            rw_mounts={str(raw_dir): "/out"},
            env={"HOME": "/tmp", "CDXGEN_NO_BANNER": "true"},
            entrypoint="cdxgen",
            # maven 模式必须遮蔽镜像内置构建工具链（执行安全实验 exp_maven_exec_safety2）
            block_paths=["/opt/maven", "/opt/gradle"] if self.target == "maven" else None,
            timeout=900,
        )
        result = AdapterResult(tool=self.name, run=run)
        if run.status != "ok" or not out.exists():
            run.error = run.error or "bom.json 未生成"
            return result

        bom = _load(out)
        if not isinstance(bom, dict):
            run.status = "failed"
            run.error = "BOM JSON 解析失败"
            return result

        # 版本探测（镜像内置 cdxgen 版本，实测 13.12.0）
        result.tool_version = _probe_version(ctx)

        parsed = parse_bom(bom)
        direct_purls = parsed["direct_purls"]
        root = parsed["root"]

        for c in parsed["components"]:
            purl = c.get("purl") or ""
            if not purl:
                continue  # 无 purl 的组件不做无据推断
            name = c.get("name") or "unknown"
            version = str(c.get("version") or "unknown")
            is_direct = purl in direct_purls or (
                root.get("purl") == purl)
            subj = Subject(
                kind="component", name=name, version=version, purl=purl,
                ecosystem=_purl_ecosystem(purl) or eco,
                declared_version_basis=self._cfg["basis"],
                dep_type="runtime" if is_direct else None,
            )
            subj.metadata["identified_by"] = _meta(self._cfg["source"],
                                                   result.tool_version)
            result.packages[subj.key] = subj

        result.extras = {
            "bom_path": str(out),
            "target": self.target,
            "direct_purls": sorted(direct_purls),
            "total_components": len(result.packages),
            "root_purl": root.get("purl"),
        }
        result.findings.append(Finding(
            subject_key=ctx.subjects["software"].key,
            dimension=Dimension.SUPPLY_CHAIN.value,
            finding_type=FindingType.SBOM.value,
            identifier="sbom-cdxgen",
            title=f"SBOM 生成成功（{eco}）：{len(result.packages)} 个组件，"
                  f"其中直接依赖 {len(direct_purls)} 个",
            tool=self.name, tool_version=result.tool_version,
            severity="info", confidence=Confidence.HIGH.value,
            rationale=self._cfg["why"],
            evidence_path=str(out),
        ))
        run.findings_count = len(result.findings)
        return result


def parse_bom(bom: dict) -> dict:
    """CycloneDX BOM 纯解析（A3 契约测试入口）：组件 / 直接依赖 purl / 根组件。

    返回 {"components": [原始组件dict(有purl的)], "direct_purls": set,
          "root": 根组件dict}。
    """
    components = [c for c in (bom.get("components") or [])
                  if isinstance(c, dict) and (c.get("purl") or "").startswith("pkg:")]
    root = ((bom.get("metadata") or {}).get("component") or {})
    ref2purl = {c.get("bom-ref"): (c.get("purl") or "") for c in components}
    direct_refs = set()
    for dep in bom.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("ref") == root.get("bom-ref"):
            direct_refs = set(dep.get("dependsOn") or [])
    direct_purls = {ref2purl.get(r, "") for r in direct_refs} - {""}
    return {"components": components, "direct_purls": direct_purls, "root": root}


def _purl_ecosystem(purl: str) -> str | None:
    """pkg:maven/g/a@v → maven；pkg:npm/x@1.0 → npm；解析失败返回 None。"""
    if not purl.startswith("pkg:"):
        return None
    return purl[4:].split("/", 1)[0] or None


def _load(p: Path) -> Any:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def _meta(source: str, version: str):
    from ..models import MetaValue
    return MetaValue(True, f"{source} (cdxgen {version})", now_iso(),
                     Confidence.HIGH.value)


def _probe_version(ctx: AdapterContext) -> str:
    """读取 cdxgen 版本（独立小容器，断网执行避免任何升级行为）。"""
    r = ctx.executor.docker_run(
        image_ref(DEPSCAN_IMAGE_KEY), ["--version"], entrypoint="cdxgen",
        network="none", timeout=120, env={"HOME": "/tmp"})
    out = (r.raw_output or "").strip()
    if out:
        return out.splitlines()[-1].strip()
    return "unknown"
