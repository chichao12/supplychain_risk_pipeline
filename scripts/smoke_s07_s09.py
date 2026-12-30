# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
# 本地冒烟：s07(归一化去重) → s08(合规判定) → s09(报告) 真实代码链路
# 场景 A：带 3 条原始发现（含 1 组跨工具重复）+ 真实 mocha 直接依赖（读 package-lock 取真版本）
# 场景 B：--skip-scan 占位产物链路（全证据缺失 → 应优雅产出"证据不足"报告而非崩溃）
import io
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, ".")
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from pipeline.models import Subject, MetaValue, now_iso
from pipeline.orchestrator import Orchestrator
from pipeline.state import RunState
from pipeline.manifests import read_package_json

BASE = Path(r"E:\Temp\opencode\runs")
RUN_A = BASE / "smoke-mocha"
RUN_B = BASE / "smoke-skipscan"

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"[{'OK ' if cond else 'FAIL'}] {name}" + (f" | {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


# ---------- 场景 A ----------
st_a = RunState(RUN_A, inputs={
    "repo_url": "https://github.com/mochajs/mocha",
    "owner": "mochajs", "repo": "mocha", "version": "v10.2.0"})
st_a.data["run_id"] = st_a.data.get("run_id") or "smoke-mocha"
orch = Orchestrator(st_a)
sw = orch._read_subject("software.json")
src = Path(sw.source_dir)
assert src.exists(), f"源码缺失: {src}"

comps = {}
pkg = read_package_json(src)
lock = json.loads((src / "package-lock.json").read_text(encoding="utf-8"))
pkgs = lock.get("packages") or {}
for name, rng in pkg["runtime"].items():
    ver = (pkgs.get(f"node_modules/{name}") or {}).get("version") or "unknown"
    s = Subject(kind="component", name=name, version=ver,
                purl=f"pkg:npm/{name}@{ver}", ecosystem="npm",
                dep_type="runtime", declared_version=str(rng),
                declared_version_basis="exact-pin(package-lock.json)")
    comps[s.key] = s
for k in list(comps):  # 仅 2 个组件给声明许可证，其余留空验证 UNKNOWN 路径
    if comps[k].name in ("debug", "diff"):
        comps[k].metadata["declared_license"] = MetaValue(
            "MIT", "smoke-fixture", now_iso(), "high")

norm = st_a.paths.normalized
orch._dump_subjects(comps, "components.json")
direct_keys = list(comps)
(norm / "component_summary.json").write_text(json.dumps({
    "direct": direct_keys, "direct_count": len(direct_keys),
    "transitive_count": 0, "total": len(comps),
    "registry_enriched": {"ok": 2, "failed": 0},
    "sampled_for_deep_scan": direct_keys[:5],
}, ensure_ascii=False), encoding="utf-8")

debug_key = next(k for k in comps if "/debug@" in k)
sw_key = sw.key
findings = [
    {"subject_key": debug_key, "dimension": "technical_security",
     "finding_type": "vulnerability", "identifier": "GHSA-test-0001",
     "title": "ReDoS (smoke fixture)", "tool": "dep-scan", "tool_version": "7",
     "severity": "high", "confidence": "medium", "rationale": "VDB 匹配",
     "evidence_path": "raw/dep-scan/x.json", "aliases": ["CVE-2024-9999"],
     "extra": {"fix_version": "4.3.5", "kev": False}},
    {"subject_key": debug_key, "dimension": "technical_security",
     "finding_type": "vulnerability", "identifier": "GHSA-test-0001",
     "title": "ReDoS (smoke fixture)", "tool": "ort-advise", "tool_version": "102",
     "severity": "high", "confidence": "medium", "rationale": "OSV 咨询",
     "evidence_path": "raw/ort-advise/advisor-result.json",
     "aliases": ["CVE-2024-9999"], "extra": {}},
    {"subject_key": sw_key, "dimension": "technical_security",
     "finding_type": "secret", "identifier": "generic-api-key",
     "title": "疑似敏感信息 (smoke fixture)", "tool": "gitleaks", "tool_version": "8",
     "severity": "low", "confidence": "low", "rationale": "规则命中",
     "evidence_path": "raw/gitleaks/g.json", "aliases": [], "extra": {}},
]
(norm / "findings_raw.json").write_text(
    json.dumps(findings, ensure_ascii=False), encoding="utf-8")
(norm / "tool_runs.json").write_text(
    json.dumps([{"tool": "dep-scan", "version": "7", "status": "ok"}],
               ensure_ascii=False), encoding="utf-8")

orch.s07_normalize()
fd = json.loads((norm / "findings.json").read_text(encoding="utf-8"))
check("A: 跨工具去重 3->2", len(fd["findings"]) == 2 and fd["dedup_removed"] == 1,
      f"raw=3 merged={fd['dedup_removed']}")
merged = next(f for f in fd["findings"] if f["identifier"] == "GHSA-test-0001")
check("A: 合并保留跨工具证据", sorted(merged["extra"]["tools"]) == ["dep-scan", "ort-advise"]
      and merged["extra"].get("cross_tool_confirmed") is True)

orch.s08_compliance()
c8 = json.loads((norm / "compliance.json").read_text(encoding="utf-8"))
check("A: 软件被评估", sw_key in c8["assessments"])
check("A: 全部直接组件都被评估（修复点2）",
      len(c8["assessments"]) == 1 + len(direct_keys),
      f"assessed={len(c8['assessments'])} direct={len(direct_keys)}")
no_lic = [k for k in direct_keys if comps[k].name not in ("debug", "diff")]
unknown_ldecl = sum(
    1 for k in no_lic
    for r in c8["assessments"][k]["results"] if r["rule_id"] == "L-DECL-EXISTS")
check("A: 无许可证元数据组件 L-DECL-EXISTS=UNKNOWN（未扫描不判 PASS）",
      unknown_ldecl == len(no_lic),
      f"unknown={unknown_ldecl}/{len(no_lic)}")
l_pass = sum(1 for k in direct_keys if comps[k].name in ("debug", "diff")
             for r in c8["assessments"][k]["results"]
             if r["rule_id"] == "L-DECL-EXISTS" and r["status"] == "PASS")
check("A: 有声明许可证组件 L-DECL-EXISTS=PASS", l_pass == 2, f"pass={l_pass}")
rec_a = c8["recommendation"]
check("A: 推荐含 trace/reasons", bool(rec_a.get("trace")) or bool(rec_a.get("reasons")))

paths = orch.s09_report()
html = Path(paths[1]).read_text(encoding="utf-8")
check("A: 报告文件产出", Path(paths[0]).exists() and Path(paths[1]).exists())
check("A: HTML 含推荐结论", rec_a["recommendation"] in html)
check("A: HTML 含组件行", "debug" in html)
check("A: HTML 含漏洞优先级", "GHSA-test-0001" in html)

# ---------- 场景 B：--skip-scan 占位链路 ----------
shutil.rmtree(RUN_B, ignore_errors=True)
st_b = RunState(RUN_B, inputs={"repo_url": "x", "owner": "x", "repo": "x",
                               "version": "x"})
st_b.data["run_id"] = "smoke-skipscan"
orch_b = Orchestrator(st_b, skip_scan=True)
nb = st_b.paths.normalized
shutil.copy(RUN_A / "normalized" / "software.json", nb / "software.json")
(nb / "components.json").write_text("{}", encoding="utf-8")
(nb / "component_summary.json").write_text(json.dumps(
    {"direct": [], "direct_count": 0, "transitive_count": 0, "total": 0},
    ensure_ascii=False), encoding="utf-8")
orch_b._write_empty_scan_outputs()  # run() 循环在 skip 分支调用的正是这个

orch_b.s07_normalize(); orch_b.s08_compliance()
paths_b = orch_b.s09_report()
c8b = json.loads((nb / "compliance.json").read_text(encoding="utf-8"))
rec_b = c8b["recommendation"]
check("B: skip-scan 链路不崩溃并产出报告", Path(paths_b[1]).exists())
check("B: 推荐为证据不足档", rec_b["recommendation"] == "证据不足，无法推荐",
      rec_b["recommendation"])
html_b = Path(paths_b[1]).read_text(encoding="utf-8")
check("B: HTML 渲染证据不足结论", rec_b["recommendation"] in html_b)

print("=" * 50)
print("SMOKE_S07_S09_OK" if not FAILURES else f"FAILED: {FAILURES}")
sys.exit(0 if not FAILURES else 1)
