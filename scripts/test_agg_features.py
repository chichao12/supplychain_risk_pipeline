# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
#!/usr/bin/env python3
"""软件级漏洞/泄密聚合逻辑断言（缺陷修复回归）。

场景：
1. dep-scan ok + 组件 23C/180H + gitleaks ok 无泄密 → 软件主体聚合 23/180、
   secrets.confirmed=0、无 vuln.kev（VDB 无 KEV 元数据 → UNKNOWN 语义）
2. dep-scan failed → 软件主体无 vuln 块（未扫描不落 0 → 规则 UNKNOWN）
3. KEV 真实命中才聚合
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline.models import Finding, Subject
from pipeline.state import RunState
from pipeline.orchestrator import Orchestrator

SW_KEY = "pkg:github/mochajs/mocha@v10.2.0"


def mk_finding(subj: str, ftype: str, sev: str = "high", ident: str = "CVE-X",
               kev: bool = False) -> Finding:
    extra = {"kev": True} if kev else {}
    return Finding(subject_key=subj, dimension="technical_security",
                   finding_type=ftype, identifier=ident, title=ident,
                   tool="dep-scan", tool_version="7", severity=sev, extra=extra)


def build(tool_runs: list[dict], findings: list[Finding]) -> dict:
    d = Path(tempfile.mkdtemp())
    st = RunState(d, {"x": 1})
    st.data["tool_runs_scan"] = tool_runs
    orch = Orchestrator.__new__(Orchestrator)
    orch.st = st
    sw = Subject(purl=SW_KEY, version="v10.2.0", name="mocha")
    return orch._build_features(findings, sw)


def vulns_of(out: dict, key: str) -> dict:
    f = out.get(key)
    return {k: f.get(k) for k in ("vuln.critical", "vuln.high", "vuln.kev",
                                  "secrets.confirmed") if f is not None and f.get(k) is not None}


comp = "pkg:npm/picomatch@2.3.1"

# 场景 1：dep-scan ok，23C/180H 分散在组件，gitleaks ok 无泄密
findings = [mk_finding(comp, "vulnerability", "critical") for _ in range(23)] + \
           [mk_finding(comp, "vulnerability", "high") for _ in range(180)]
out = build([{"tool": "docker:ghcr.io/owasp-dep-scan/depscan:latest", "status": "ok"},
             {"tool": "docker:zricethezav/gitleaks:latest", "status": "ok"}], findings)
sw_f = vulns_of(out, SW_KEY)
assert sw_f.get("vuln.critical") == 23, sw_f
assert sw_f.get("vuln.high") == 180, sw_f
assert sw_f.get("secrets.confirmed") == 0, sw_f
assert "vuln.kev" not in sw_f, sw_f
print("scene1 OK: aggregate 23C/180H, secrets=0, kev unset")

# 场景 2：dep-scan failed → 软件主体不落 vuln 特征（即使组件上有发现也不算软件级证据）
out = build([{"tool": "docker:ghcr.io/owasp-dep-scan/depscan:latest", "status": "failed"},
             {"tool": "docker:zricethezav/gitleaks:latest", "status": "ok"}], findings)
sw_f = vulns_of(out, SW_KEY)
assert "vuln.critical" not in sw_f and "vuln.high" not in sw_f, sw_f
assert sw_f.get("secrets.confirmed") == 0  # gitleaks ok 仍给泄密证据
print("scene2 OK: dep-scan failed -> no sw-level vuln features")

# 场景 3：KEV 真实命中 → 聚合计数
findings3 = findings + [mk_finding(comp, "vulnerability", "critical",
                                   "CVE-KEV-1", kev=True)]
out = build([{"tool": "docker:ghcr.io/owasp-dep-scan/depscan:latest", "status": "ok"}],
            findings3)
sw_f = vulns_of(out, SW_KEY)
assert sw_f.get("vuln.kev") == 1, sw_f
print("scene3 OK: kev aggregated only on real evidence")

print("AGGREGATE_FIX_OK")
