# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""统一数据结构：所有阶段共用的模型定义。

设计原则：
- 每条元数据字段记录 来源(source)、采集时间(collected_at)、可信度(confidence)；
- 所有扫描发现归一化为 Finding，携带原始证据位置与判定依据；
- 缺失字段一律 Unknown，不允许编造。
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class Confidence(str, Enum):
    HIGH = "high"        # 多来源一致 / 权威来源（官方 API 原始字段）
    MEDIUM = "medium"    # 单一可信来源
    LOW = "low"          # 推断性弱证据（需人工复核）
    UNKNOWN = "unknown"  # 无证据


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class Dimension(str, Enum):
    TECHNICAL_SECURITY = "technical_security"
    LEGAL_COMPLIANCE = "legal_compliance"
    SUPPLY_CHAIN = "supply_chain"


class FindingType(str, Enum):
    VULNERABILITY = "vulnerability"
    SAST = "sast"
    SECRET = "secret"
    MISCONFIG = "misconfig"
    SUSPICIOUS = "suspicious_pattern"
    LICENSE = "license"
    COPYRIGHT = "copyright"
    MAINTENANCE = "maintenance"
    LIFECYCLE = "lifecycle"
    SBOM = "sbom"
    TRACEABILITY = "traceability"
    PROCESS_SECURITY = "process_security"
    CODE_PROFILE = "code_profile"
    DEPINING = "dependency_pinning"


class SubjectKind(str, Enum):
    SOFTWARE = "software"
    COMPONENT = "component"


@dataclass
class MetaValue:
    """带出处的单个元数据字段值。value=None 表示 Unknown。"""
    value: Any = None
    source: str = "unknown"
    collected_at: str = field(default_factory=now_iso)
    confidence: str = Confidence.UNKNOWN.value
    missing_reason: Optional[str] = None

    def mark_unknown(self, reason: str) -> "MetaValue":
        return MetaValue(
            value=None, source=self.source, collected_at=self.collected_at,
            confidence=Confidence.UNKNOWN.value, missing_reason=reason,
        )


@dataclass
class Subject:
    """被评估对象：目标软件本身，或一个直接依赖组件。"""
    kind: str = SubjectKind.SOFTWARE.value          # software | component
    name: str = "unknown"
    version: str = "unknown"
    purl: str = "unknown"
    ecosystem: str = "unknown"                      # pypi | npm | maven | ...
    repo_url: Optional[str] = None
    commit_sha: Optional[str] = None
    declared_version_basis: Optional[str] = None    # 版本确定依据: exact-pin/lockfile/range-resolution/registry-tag
    dep_type: Optional[str] = None                  # runtime|build|dev|optional (仅组件)
    declared_version: Optional[str] = None          # 清单中声明的版本约束（仅组件）
    source_dir: Optional[str] = None                # 本地源码目录（只读使用）
    metadata: dict[str, MetaValue] = field(default_factory=dict)
    unknown_reason: Optional[str] = None            # 组件无法定位版本/源码时的原因

    @property
    def key(self) -> str:
        base = self.purl if self.purl != "unknown" else self.name
        # purl 规范本身含 @version（如 pkg:github/mochajs/mocha@v10.2.0），
        # 若已以 @version 结尾则不再追加，避免 @v10.2.0@v10.2.0 重复后缀
        if self.version != "unknown" and not base.endswith(f"@{self.version}"):
            return f"{base}@{self.version}"
        return base

    def to_dict(self) -> dict:
        d = asdict(self)
        d["metadata"] = {k: asdict(v) for k, v in self.metadata.items()}
        return d


@dataclass
class Finding:
    """统一证据记录：任何扫描工具的任何输出都先转成这个结构。"""
    subject_key: str                      # 被扫描对象及版本 (Subject.key)
    dimension: str                        # Dimension.*
    finding_type: str                     # FindingType.*
    identifier: str                       # 发现唯一标识（CVE/GHSA/规则ID/启发式键）
    title: str
    tool: str
    tool_version: str
    severity: str = Severity.UNKNOWN.value
    confidence: str = Confidence.MEDIUM.value
    rationale: str = ""                   # 判定依据
    evidence_path: str = ""               # 原始证据文件路径
    evidence_locator: str = ""            # 原始证据内的定位（json path / file:line）
    needs_review: bool = False            # 是否需要人工复核
    aliases: list[str] = field(default_factory=list)   # 漏洞别名，用于跨工具去重
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def finding_id(self) -> str:
        return new_id("f")

    def dedup_key(self) -> str:
        """跨工具去重键：对象 + 漏洞编号或别名集合。非漏洞类按 维度+类型+标识。"""
        ids = {self.identifier.lower()} | {a.lower() for a in self.aliases}
        return f"{self.subject_key}|{sorted(ids)}" if ids else \
            f"{self.subject_key}|{self.dimension}|{self.finding_type}|{self.identifier}"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ToolRun:
    """一次工具执行的记录（不论成败）。"""
    tool: str
    version: str = "unknown"
    status: str = "ok"                    # ok | empty | failed | timeout | skipped
    subject_keys: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=now_iso)
    ended_at: Optional[str] = None
    exit_code: Optional[int] = None
    error: Optional[str] = None
    raw_output: Optional[str] = None      # 原始输出文件路径
    findings_count: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RuleResult:
    """单项合规规则判定结果。"""
    rule_id: str
    dimension: str
    applies_to: str                       # software | component | all
    status: str = "UNKNOWN"               # PASS | FAIL | UNKNOWN | NA
    rationale: str = ""
    evidence_finding_ids: list[str] = field(default_factory=list)
    evidence_paths: list[str] = field(default_factory=list)
    severity: str = Severity.UNKNOWN.value
    weight: float = 1.0
    subject_key: Optional[str] = None     # 规则作用到的具体对象（组件级规则）
    needs_review: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


SEVERITY_ORDER = {
    Severity.CRITICAL.value: 5, Severity.HIGH.value: 4, Severity.MEDIUM.value: 3,
    Severity.LOW.value: 2, Severity.INFO.value: 1, Severity.UNKNOWN.value: 0,
}


def severity_from(text: Any = None, score: Any = None) -> str:
    """把工具输出的严重度文本或 CVSS 分数归一化为 Severity 枚举值。"""
    t = str(text or "").strip().lower()
    if t in ("critical", "crit"):
        return Severity.CRITICAL.value
    if t in ("high", "important"):
        return Severity.HIGH.value
    if t in ("medium", "moderate"):
        return Severity.MEDIUM.value
    if t == "low":
        return Severity.LOW.value
    if t in ("info", "informational", "none", "negligible"):
        return Severity.INFO.value
    try:
        s = float(score) if score is not None else None
    except (TypeError, ValueError):
        return Severity.UNKNOWN.value
    if s is None:
        return Severity.UNKNOWN.value
    if s >= 9.0:
        return Severity.CRITICAL.value
    if s >= 7.0:
        return Severity.HIGH.value
    if s >= 4.0:
        return Severity.MEDIUM.value
    if s > 0.0:
        return Severity.LOW.value
    return Severity.UNKNOWN.value
