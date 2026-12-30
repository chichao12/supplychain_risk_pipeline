# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
"""合规规则判定 + 量化评分 + 使用推荐（阶段 8）。

核心原则：
- 规则与证据分离：本模块只消费归一化后的聚合特征(features)，
  规则全部来自 config/rules.yaml；
- UNKNOWN 优先：所需证据维度没有工具产出或工具失败时，规则判 UNKNOWN，
  绝不自动 PASS；
- 评分透明：每个维度分数 = PASS 权重 / 可适用规则总权重，覆盖率 = 
  (PASS+FAIL) / 可适用规则数（两者都代表有证据），UNKNOWN/N/A 不计分母歧义；
- 综合推荐可追溯到具体规则与证据。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

import yaml

from .models import RuleResult, SEVERITY_ORDER

SAFE_ATTR = re.compile(r"^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)*$")


class Features:
    """按 subject 聚合的特征字典，形如 vuln.critical / license.conflicts。"""

    def __init__(self, subject_key: str):
        self.subject_key = subject_key
        self.d: dict[str, Any] = {}

    def set(self, dotted: str, value: Any) -> None:
        parts = dotted.split(".")
        cur = self.d
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value

    def get(self, dotted: str) -> Any:
        parts = dotted.split(".")
        cur: Any = self.d
        for p in parts:
            if not isinstance(cur, dict) or p not in cur:
                return None
            cur = cur[p]
        return cur


_SAFE_OPS = {">=", "<=", "==", "!=", ">", "<", "+"}

def _evaluate_condition(cond: str, features: Features, policy: dict) -> bool:
    """受限表达式求值：仅允许 features 点路径、policy 点路径、数字与比较运算。

    分词顺序要点：复合运算符（>=/<=/==/!=）先用哨兵字符保护，再做单字符
    替换，否则后续的 '<'/'>' 单字符替换会把 '<=' 拆成 '<' 和 '='。
    """
    s = (cond.replace(">=", "\x01").replace("<=", "\x02")
             .replace("==", "\x03").replace("!=", "\x04")
             .replace(">", " > ").replace("<", " < ")
             .replace(" and ", " _and_ ").replace(" or ", " _or_ ")
             .replace(" not ", " _not_ "))
    tokens = (s.replace("\x01", " >= ").replace("\x02", " <= ")
               .replace("\x03", " == ").replace("\x04", " != ").split())
    py = []
    for t in tokens:
        if t == "_and_":
            py.append("and")
        elif t == "_or_":
            py.append("or")
        elif t == "_not_":
            py.append("not")
        elif t in _SAFE_OPS:
            py.append(t)
        elif re.fullmatch(r"-?\d+(\.\d+)?", t):
            py.append(t)
        elif t in ("true", "false"):
            py.append(t.capitalize())
        elif SAFE_ATTR.match(t):
            if t.startswith("policy."):
                py.append(repr(_policy_get(policy, t.split(".", 1)[1])))
            else:
                py.append(repr(features.get(t)))
        else:
            raise ValueError(f"规则条件包含不安全片段: {t}")
    return bool(eval(" ".join(py), {"__builtins__": {}}))  # noqa: S307 受限命名空间


def _policy_get(policy: dict, dotted: str) -> Any:
    cur: Any = policy
    for p in dotted.split("."):
        cur = cur.get(p) if isinstance(cur, dict) else None
    return cur


@dataclass
class SubjectAssessment:
    subject_key: str
    results: list[RuleResult] = field(default_factory=list)

    def by_dimension(self, dim: str) -> list[RuleResult]:
        return [r for r in self.results if r.dimension == dim]


def evaluate_rules(features_by_subject: dict[str, Features],
                   software_key: str,
                   rules_cfg: dict) -> dict[str, SubjectAssessment]:
    """对每个 subject 评估所有适用规则。"""
    policy = rules_cfg["policy"]
    out: dict[str, SubjectAssessment] = {}
    for subject_key, feats in features_by_subject.items():
        sa = SubjectAssessment(subject_key=subject_key)
        subject_kind = feats.get("subject.kind") or "software"
        for rule in rules_cfg["rules"]:
            applies = rule.get("applies_to", "all")
            if applies == "software" and subject_kind != "software":
                continue
            if applies == "component" and subject_kind != "component":
                continue
            cond = rule["condition"]
            rr = RuleResult(
                rule_id=rule["id"], dimension=rule["dimension"],
                applies_to=applies, weight=float(rule.get("weight", 1.0)),
                subject_key=subject_key,
                severity=rule.get("fail_severity", "unknown"),
                needs_review=bool(rule.get("fail_requires_review", False)),
            )
            # 证据门禁：规则声明了 unknown_when_missing_evidence 时，特征缺失 → UNKNOWN
            expected_true = cond.strip().endswith("== true")
            feature_name = cond.split(" ")[0] if " " in cond else cond
            val = feats.get(feature_name)
            missing_evidence = (val is None)
            if missing_evidence:
                rr.status = "UNKNOWN"
                rr.rationale = f"证据不足：特征 {feature_name} 无任何工具产出或相关工具执行失败"
                rr.needs_review = True
            else:
                try:
                    ok = _evaluate_condition(cond, feats, policy)
                except Exception as e:  # 规则写错 → UNKNOWN 并记录
                    rr.status = "UNKNOWN"
                    rr.rationale = f"规则条件求值失败: {e}"
                    rr.needs_review = True
                else:
                    rr.status = "PASS" if ok else "FAIL"
                    rr.rationale = f"特征值 {feature_name}={val!r}，条件 '{cond}' 判定为 {rr.status}"
            sa.results.append(rr)
        out[subject_key] = sa
    return out


# ---------------- 评分 ----------------

DIM_WEIGHTS_DEFAULT = {"technical_security": 0.4, "legal_compliance": 0.3, "supply_chain": 0.3}


def score_subject(sa: SubjectAssessment,
                  dim_weights: Optional[dict] = None) -> dict:
    """返回透明评分：每维度 {score, coverage, pass/fail/unknown/na 计数与权重明细}。"""
    dim_weights = dim_weights or DIM_WEIGHTS_DEFAULT
    dims: dict[str, dict] = {}
    for dim, w in dim_weights.items():
        rs = sa.by_dimension(dim)
        applicable = [r for r in rs if r.status != "NA"]
        tw = sum(r.weight for r in applicable)
        passw = sum(r.weight for r in applicable if r.status == "PASS")
        evidence = [r for r in applicable if r.status in ("PASS", "FAIL")]
        fails = [r for r in applicable if r.status == "FAIL"]
        unknown = [r for r in applicable if r.status == "UNKNOWN"]
        dims[dim] = {
            "score": round(100 * passw / tw, 1) if tw > 0 else None,
            "coverage": round(100 * len(evidence) / len(applicable), 1) if applicable else 0.0,
            "counts": {"pass": len([r for r in applicable if r.status == 'PASS']),
                       "fail": len(fails), "unknown": len(unknown),
                       "na": len([r for r in rs if r.status == "NA"]),
                       "applicable": len(applicable)},
            "weight_in_overall": w,
            "fail_rules": [r.rule_id for r in fails],
            "unknown_rules": [r.rule_id for r in unknown],
        }
    tw_total = sum(v["weight_in_overall"] for v in dims.values() if v["score"] is not None)
    overall = (sum((v["score"] or 0) * v["weight_in_overall"]
                   for v in dims.values() if v["score"] is not None) / tw_total) if tw_total else None
    return {"dimensions": dims, "overall_score": round(overall, 1) if overall is not None else None}


# ---------------- 使用推荐 ----------------

def recommend(features: Features, scores: dict, policy: dict) -> dict:
    """按预设策略给出四档推荐，全部结论附带依据。"""
    th = policy["recommendation"]["thresholds"]
    dims = scores["dimensions"]
    blockers: list[str] = []
    cautions: list[str] = []

    tech_cov = dims["technical_security"]["coverage"]
    meta_cov = features.get("subject.metadata_coverage")
    vuln_c = features.get("vuln.critical") or 0
    vuln_h = features.get("vuln.high") or 0
    kev = features.get("vuln.kev") or 0
    secrets = features.get("secrets.confirmed") or 0
    if vuln_c > th["critical_vulns_max"]:
        blockers.append(f"Critical 级组件与公告匹配记录 {vuln_c} 个（上限 {th['critical_vulns_max']}）")
    if kev > th["kev_max"]:
        blockers.append(f"存在 CISA KEV 已知被利用漏洞 {kev} 个")
    if secrets > th["confirmed_secrets_max"]:
        blockers.append(f"检出敏感信息 {secrets} 处（上限 {th['confirmed_secrets_max']}）")
    if vuln_h > th["high_vulns_max"]:
        blockers.append(f"High 级组件与公告匹配记录 {vuln_h} 个（上限 {th['high_vulns_max']}）")
    if blockers:
        return {"recommendation": "暂不推荐", "reasons": blockers,
                "trace": ["vuln.*", "secrets.confirmed", "policy.recommendation.thresholds"]}

    if tech_cov < th["min_evidence_coverage"]:
        return {"recommendation": "证据不足，无法推荐",
                "reasons": [f"技术安全维度证据覆盖率 {tech_cov}% 低于阈值 {th['min_evidence_coverage']}%"],
                "trace": ["policy.recommendation.thresholds.min_evidence_coverage"]}
    if meta_cov is not None and meta_cov < th["min_metadata_coverage"]:
        return {"recommendation": "证据不足，无法推荐",
                "reasons": [f"元数据补全率 {meta_cov}% 低于阈值 {th['min_metadata_coverage']}%"],
                "trace": ["policy.recommendation.thresholds.min_metadata_coverage"]}

    missing = [k for k in ("vuln.critical", "vuln.high", "secrets.confirmed")
               if features.get(k) is None]
    if missing or meta_cov is None:
        return {"recommendation": "证据不足，无法推荐",
                "reasons": ["缺少关键证据：" + ", ".join(missing + (["subject.metadata_coverage"] if meta_cov is None else []))],
                "trace": missing + (["subject.metadata_coverage"] if meta_cov is None else [])}

    for dim, name in (("technical_security", "技术安全"), ("legal_compliance", "合法合规"),
                      ("supply_chain", "供应链管理")):
        s = dims[dim]["score"]
        if s is None or dims[dim].get("unknown_rules"):
            cautions.append(f"{name}维度存在未判定项，需补充证据")
        if s is not None and s < th["min_dimension_score"]:
            cautions.append(f"{name}维度得分 {s} 低于 {th['min_dimension_score']}")
        if dims[dim]["fail_rules"]:
            cautions.append(f"{name}维度未通过规则：{', '.join(dims[dim]['fail_rules'])}")
    conflicts = features.get("license.conflicts") or 0
    if conflicts:
        cautions.append(f"许可证场景冲突 {conflicts} 项（需人工确认）")
    if cautions:
        return {"recommendation": "有条件推荐", "reasons": cautions,
                "trace": ["dimension scores", "license.conflicts", "policy thresholds"]}
    return {"recommendation": "推荐使用",
            "reasons": ["未发现超出阈值的高危公告匹配记录/凭据泄漏；三维度规则全部 PASS 且覆盖率达标"],
            "trace": ["all rules PASS"]}
