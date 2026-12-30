# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""gitleaks 适配器：源码敏感信息（硬编码凭据）检测。

目录模式（dir）扫描当前源码树；不扫 git 历史（边界已在 tool_matrix 记录）。
gitleaks 输出含敏感串本身 → 归一化时脱敏（只保留规则与位置，不保留 Secret 值）。
"""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Confidence, Dimension, Finding, FindingType
from .base import AdapterContext, AdapterResult, BaseAdapter

GITLEAKS_IMAGE = "zricethezav/gitleaks:latest"


class GitleaksAdapter(BaseAdapter):
    name = "gitleaks"

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        sw = ctx.subjects["software"]
        src = Path(sw.source_dir or "")
        raw_dir = ctx.run_paths.tool_raw_dir("gitleaks", "software")
        report = raw_dir / "gitleaks.json"
        run = ctx.executor.docker_run(
            GITLEAKS_IMAGE,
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
            result.findings.append(Finding(
                subject_key=sw.key,
                dimension=Dimension.TECHNICAL_SECURITY.value,
                finding_type=FindingType.SECRET.value,
                identifier=str(it.get("RuleID") or "unknown-rule"),
                title=f"疑似敏感信息: {it.get('Description') or it.get('RuleID')}",
                tool=self.name, tool_version=result.tool_version,
                severity="high",
                confidence=Confidence.LOW.value,  # 高熵/规则匹配，需人工确认
                rationale="gitleaks 规则命中（含真实密钥的可能，存在误报）",
                evidence_path=str(report),
                evidence_locator=f"{it.get('File')}:{it.get('StartLine')}",
                needs_review=True,
                extra={"file": it.get("File"), "start_line": it.get("StartLine"),
                       # Secret 值本身不写入任何报告（脱敏）
                       "secret_redacted": "***"},
            ))
        run.findings_count = len(result.findings)
        run.subject_keys = [sw.key]
        result.extras = {"report_path": str(report), "count": len(items)}
        return result


def _probe_version(ctx: AdapterContext) -> str:
    r = ctx.executor.docker_run(GITLEAKS_IMAGE, ["version"], network="none", timeout=120)
    out = (r.raw_output or "").strip()
    return out.splitlines()[0].strip()[:30] if out else "unknown"
