# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""gitleaks 适配器：源码敏感信息（硬编码凭据）检测。

目录模式（dir）扫描当前源码树；不扫 git 历史（边界已在 tool_matrix 记录）。
gitleaks 输出含敏感串本身 → 归一化时脱敏（只保留规则与位置，不保留 Secret 值）。
"""
from __future__ import annotations

import json
from pathlib import Path

from ..images import image_ref
from ..models import Confidence, Dimension, Finding, FindingType
from .base import AdapterContext, AdapterResult, BaseAdapter

GITLEAKS_IMAGE_KEY = "gitleaks"  # A1: 执行引用一律 image_ref(...) = name@digest


class GitleaksAdapter(BaseAdapter):
    name = "gitleaks"

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        sw = ctx.subjects["software"]
        src = Path(sw.source_dir or "")
        raw_dir = ctx.run_paths.tool_raw_dir("gitleaks", "software")
        report = raw_dir / "gitleaks.json"
        run = ctx.executor.docker_run(
            image_ref(GITLEAKS_IMAGE_KEY),
            ["dir", "/src", "--no-banner", "--report-format", "json",
             "--report-path", "/out/gitleaks.json", "--exit-code", "0",
             "--max-target-megabytes", "2048"],
            ro_mounts={str(src): "/src"},
            rw_mounts={str(raw_dir): "/out"},
            memory="800m", memory_swap="800m", timeout=1200,
        )
        result = AdapterResult(tool=self.name, run=run)
        if run.status != "ok" or not report.exists():
            run.error = run.error or "gitleaks.json 未生成"
            return result
        result.tool_version = _probe_version(ctx)

        try:
            items = json.loads(report.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            run.status = "failed"
            run.error = "gitleaks JSON 解析失败"
            return result
        if not isinstance(items, list):
            items = []

        for it in items:
            if not isinstance(it, dict):
                continue
            result.findings.append(parse_gitleaks_item(it, sw.key, self.name,
                                                       result.tool_version,
                                                       str(report)))
        run.findings_count = len(result.findings)
        run.subject_keys = [sw.key]
        result.extras = {"report_path": str(report), "count": len(items)}
        return result


def parse_gitleaks_item(it: dict, sw_key: str, tool: str, tool_version: str,
                        report_path: str) -> Finding:
    """单条 gitleaks 记录 -> Finding（A3 契约测试入口）。
    脱敏红线：Secret 值本身绝不写入 Finding（只留规则与位置）。"""
    return Finding(
        subject_key=sw_key,
        dimension=Dimension.TECHNICAL_SECURITY.value,
        finding_type=FindingType.SECRET.value,
        identifier=str(it.get("RuleID") or "unknown-rule"),
        title=f"疑似敏感信息: {it.get('Description') or it.get('RuleID')}",
        tool=tool, tool_version=tool_version,
        severity="high",
        confidence=Confidence.LOW.value,  # 高熵/规则匹配，需人工确认
        rationale="gitleaks 规则命中（含真实密钥的可能，存在误报）",
        evidence_path=report_path,
        evidence_locator=f"{it.get('File')}:{it.get('StartLine')}",
        needs_review=True,
        extra={"file": it.get("File"), "start_line": it.get("StartLine"),
               # Secret 值本身不写入任何报告（脱敏）
               "secret_redacted": "***"},
    )


def _probe_version(ctx: AdapterContext) -> str:
    r = ctx.executor.docker_run(image_ref(GITLEAKS_IMAGE_KEY), ["version"],
                                network="none", timeout=120)
    out = (r.raw_output or "").strip()
    return out.splitlines()[0].strip()[:30] if out else "unknown"
