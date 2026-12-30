# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""扫描工具适配器基类与上下文。

每个工具独立适配器，负责：真实运行工具 → 解析原始输出 → 归一化为
统一 Finding / Subject 结构，并保留原始输出路径作为证据。
适配器不得编造任何数据；解析失败时记录状态并让上层按"证据不足"处理。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..models import Confidence, Finding, MetaValue, Subject, ToolRun, now_iso


@dataclass
class AdapterContext:
    """一次扫描调用的上下文。"""
    run_paths: Any                     # pipeline.state.RunPaths
    executor: Any                      # pipeline.runner.ToolExecutor
    subjects: dict[str, Subject]       # key -> Subject（被扫描对象全集）
    github_token: Optional[str] = None
    extras: dict[str, Any] = field(default_factory=dict)
    # extras 约定：purl2key / nv2key / id2key / software_key（供适配器做对象映射）


@dataclass
class AdapterResult:
    tool: str
    tool_version: str = "unknown"
    run: Optional[ToolRun] = None
    findings: list[Finding] = field(default_factory=list)
    packages: dict[str, Subject] = field(default_factory=dict)   # 识别类适配器产物
    extras: dict[str, Any] = field(default_factory=dict)


class BaseAdapter:
    name = "base"

    def execute(self, ctx: AdapterContext) -> AdapterResult:
        raise NotImplementedError


def meta_of(value: Any, source: str,
            confidence: str = Confidence.MEDIUM.value) -> MetaValue:
    """工具输出 → 带出处的元数据；缺失一律 Unknown 并注明原因。"""
    if value is None or value == "" or value == []:
        return MetaValue(None, source, now_iso(), Confidence.UNKNOWN.value,
                         missing_reason="工具未输出该字段")
    return MetaValue(value, source, now_iso(), confidence)
