# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
# 报告渲染冒烟：构造与 s09 同构的 payload，验证 write_html/write_json 不抛异常
import sys, io, json
from pathlib import Path

sys.path.insert(0, ".")
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from pipeline import compliance
import yaml
from pipeline.models import Subject, MetaValue, ToolRun, now_iso
from pipeline.reporting import write_html, write_json

cfg = yaml.safe_load(open("config/rules.yaml", encoding="utf-8"))

# 构造脏特征 + 真实引擎输出
feats = compliance.Features("pkg:github/mochajs/mocha@v10.2.0")
feats.set("subject.kind", "software")
feats.set("vuln.critical", 1)
feats.set("vuln.high", 2)
feats.set("license.files_present", 1)
feats.set("supply.direct_count", 21)
sa = compliance.evaluate_rules({"pkg:github/mochajs/mocha@v10.2.0": feats},
                               "pkg:github/mochajs/mocha@v10.2.0", cfg)["pkg:github/mochajs/mocha@v10.2.0"]
scores = compliance.score_subject(sa, cfg.get("dimension_weights"))
rec = compliance.recommend(feats, scores, cfg["policy"])

sw = Subject(kind="software", name="mocha", version="v10.2.0",
             purl="pkg:github/mochajs/mocha@v10.2.0", ecosystem="github",
             repo_url="https://github.com/mochajs/mocha",
             commit_sha="202e9b8b4d1b6611c96d95d631c49d631d88c827",
             declared_version_basis="annotated-tag", source_dir="cache/src")
sw.metadata = {"license": MetaValue("MIT", "github-api", now_iso(), "high"),
               "code_profile": MetaValue("78537 行代码 / 11 种语言", "cloc", now_iso(), "high")}

comp = Subject(kind="component", name="debug", version="4.3.4",
               purl="pkg:npm/debug@4.3.4", ecosystem="npm",
               declared_version_basis="exact-pin(package-lock.json)", dep_type="runtime")
comp.metadata = {"declared_license": MetaValue("MIT", "npm-registry", now_iso(), "medium")}

findings = [
    {"subject_key": "pkg:npm/debug@4.3.4", "dimension": "technical_security",
     "finding_type": "vulnerability", "identifier": "GHSA-xxxx-yyyy", "title": "ReDoS in debug",
     "tool": "dep-scan", "tool_version": "7.0.x", "severity": "high", "confidence": "medium",
     "rationale": "VDB 匹配", "evidence_path": "raw/dep-scan/depscan-bom.json",
     "evidence_locator": None, "needs_review": False, "aliases": ["CVE-2024-9999"],
     "extra": {"fix_version": "4.3.5", "kev": False, "tools": ["dep-scan", "ort-advise"]}},
    {"subject_key": "pkg:github/mochajs/mocha@v10.2.0", "dimension": "technical_security",
     "finding_type": "secret", "identifier": "generic-api-key", "title": "疑似敏感信息",
     "tool": "gitleaks", "tool_version": "8.30.1", "severity": "high", "confidence": "low",
     "rationale": "规则命中", "evidence_path": "raw/gitleaks/gitleaks.json",
     "evidence_locator": "test/file.js:12", "needs_review": True, "aliases": [],
     "extra": {"secret_redacted": "***"}},
]
tool_runs = [ToolRun(tool="dep-scan", version="7.0.x", status="ok", findings_count=1).to_dict(),
             ToolRun(tool="ort-advise", version="102.0.0", status="empty",
                     error="advisor-result.json 未生成").to_dict()]
comp_rows = [{**comp.to_dict(), "risk": {"level": "high"}}]

payload = {
    "software": sw.to_dict(),
    "components": comp_rows,
    "tool_runs": tool_runs,
    "top_findings": findings,
    "priorities": [
        {"priority": 1, "severity": "critical", "title": "[debug] GHSA test",
         "action": "升级至 4.3.5", "trace": "raw/dep-scan/"}],
    "assessment": scores,
    "recommendation": rec,
    "limitations": ["深度扫描未执行", "SAST 未接入"],
    "uncovered": ["T-SAST-HIGH: 证据不足"],
    "run_info": {"policy_name": "demo-default", "generated_at": now_iso(), "run_id": "smoke"},
    "dedup": {"raw": 3, "merged": 1},
}
out_dir = Path(r"E:\Temp\opencode\runs\report-smoke")
out_dir.mkdir(parents=True, exist_ok=True)
pj = write_json(payload, out_dir / "report.json")
ph = write_html(payload, out_dir / "report.html")
html = ph.read_text(encoding="utf-8")
# 断言用不变量而非硬编码字符串：
# - 推荐结论应以 pill 形式出现在 HTML（无论引擎判出哪一档）
# - severity 经 sev_pill .upper() 渲染，查大写
# - JSON 往返键集合与 payload 一致
rec_val = rec.get("recommendation", "")
jdoc = json.loads(pj.read_text(encoding="utf-8"))
checks = {
    "html_size": len(html),
    "has_recommendation": bool(rec_val) and rec_val in html,
    "has_severity": "CRITICAL" in html,
    "has_component": "debug" in html,
    "has_toolrun_empty": "empty" in html,
    "has_limitations": "深度扫描未执行" in html,
    "json_roundtrip": set(jdoc.keys()) == set(payload.keys()),
    "has_overall_score": f"综合得分：{scores['overall_score']:.1f}" in html,
}
print("REPORT_SMOKE:", checks, "| recommendation =", rec_val)
assert all(v for k, v in checks.items() if k != "html_size"), checks
print("REPORT_SMOKE_OK")
