# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""cloc 适配器：代码画像（规模/语言构成），native 运行（服务器已装 cloc 1.90）。"""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Confidence, Dimension, Finding, FindingType, MetaValue, now_iso
from .base import AdapterContext, AdapterResult, BaseAdapter


class ClocAdapter(BaseAdapter):
    name = "cloc"

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        sw = ctx.subjects["software"]
        src = Path(sw.source_dir or "")
        raw_dir = ctx.run_paths.tool_raw_dir("cloc", "software")
        out = raw_dir / "cloc.json"
        run = ctx.executor.native_run(
            ["cloc", "--json", "--quiet", "--out", str(out), str(src)],
            timeout=900, tool="cloc(native)")
        result = AdapterResult(tool=self.name, run=run)
        if run.status != "ok" or not out.exists():
            run.error = run.error or "cloc.json 未生成"
            return result
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            run.status = "failed"
            run.error = "cloc JSON 解析失败"
            return result

        parsed = parse_cloc(data)
        code = parsed["code"]
        profile = parsed["profile"]
        result.tool_version = parsed["version"]
        run.subject_keys = [sw.key]
        run.findings_count = 1
        result.extras = {"code": code, "languages": parsed["languages"],
                         "summary": parsed["summary"]}
        result.findings.append(Finding(
            subject_key=sw.key,
            dimension=Dimension.SUPPLY_CHAIN.value,
            finding_type=FindingType.CODE_PROFILE.value,
            identifier="code-profile",
            title=f"代码画像完成: {profile}",
            tool=self.name, tool_version=result.tool_version,
            severity="info", confidence=Confidence.HIGH.value,
            rationale="cloc 静态统计（只读）",
            evidence_path=str(out),
        ))
        # 软件主体补充 code_profile 元数据（HTML 报告引用）
        sw.metadata["code_profile"] = MetaValue(
            profile, "cloc (native)", now_iso(), Confidence.HIGH.value)
        return result


def parse_cloc(data: dict) -> dict:
    """cloc --json 输出纯解析（A3 契约测试入口）。"""
    total = data.get("SUM") or {}
    langs = {k: v.get("code") for k, v in data.items()
             if k not in ("SUM", "header") and isinstance(v, dict)}
    code = total.get("code")
    return {
        "code": code,
        "languages": langs,
        "summary": total,
        "profile": f"{code or 0} 行代码 / {len(langs)} 种语言",
        "version": str((data.get("header") or {}).get("cloc_version") or "native"),
    }
