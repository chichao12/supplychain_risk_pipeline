# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
# mini-test: depscan v7 解析器（基于 2026-12-30 probe19 实测 schema 的真实样本）
import sys
sys.path.insert(0, ".")

from pipeline.adapters.depscan import _parse_finding, _ghsa_aliases

REAL = {  # probe19 实测样本（picomatch / CVE-2026-33672）
    "id": "dsf1:dbd300a4ab099b7e8ae737ddb34fc4c62378a08632ea011dc82d9eb24ddb3385",
    "category": "vulnerability",
    "rule": "CVE-2026-33672",
    "title": "CVE-2026-33672 affects pkg:npm/picomatch@2.3.1",
    "severity": "medium",
    "coverage": {"state": "assessed"},
    "producer": {"name": "dep-scan", "version": "7.0.0"},
    "cwes": [1321],
    "components": ["pkg:npm/picomatch@2.3.1"],
    "matched_by": "pkg:npm/picomatch@2.3.1",
    "purl_prefixes": ["pkg:npm/picomatch"],
    "match_via": ["direct"],
    "exploitability": {"axes": {"presence": "likely", "reach": "not_assessed",
                                "exposure": "not_assessed", "barrier": "not_assessed"},
                       "grade": "moderate", "rule": "assessed",
                       "sources": {"presence": ["vdb", "cdxgen"]}},
    "fix": {"fixed_versions": ["2.3.2"],
            "recommendation": "Upgrade npm/picomatch from 2.3.1 to 2.3.2."},
    "references": [
        {"url": "https://github.com/micromatch/picomatch/security/advisories/GHSA-3v7f-55p6-f55p", "type": "advisory"},
        {"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-33672", "type": "advisory"},
    ],
    "properties": [{"name": "depscan:prioritized", "value": "false"},
                   {"name": "depscan:insights", "value": "Direct dependency"}],
    "component_handles": ["cmp-a78d62fa1b7f"],
}

FAILURES = []


def check(name, cond, detail=""):
    print(f"[{'OK ' if cond else 'FAIL'}] {name}" + (f" | {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


p2k = {"pkg:npm/picomatch@2.3.1": "pkg:npm/picomatch@2.3.1"}

# 1. 真实样本：purl 映射、identifier=rule、fix、GHSA 别名、kev=None
out = _parse_finding(REAL, "raw/dep-scan/depscan.findings.json", None, p2k, "7.0.0")
check("1 条组件 → 1 条 Finding", len(out) == 1, f"got {len(out)}")
f0 = out[0]
check("identifier=rule", f0.identifier == "CVE-2026-33672")
check("subject_key 经 purl2key 映射", f0.subject_key == "pkg:npm/picomatch@2.3.1", f0.subject_key)
check("severity=medium", f0.severity == "medium", f0.severity)
check("fix_version 提取", f0.extra["fix_version"] == "2.3.2", str(f0.extra["fix_version"]))
check("GHSA 别名提取", f0.aliases == ["GHSA-3V7F-55P6-F55P"], str(f0.aliases))
check("kev 缺证据 = None（非 False）", f0.extra["kev"] is None)
check("insights 透传", f0.extra["insights"] == "Direct dependency")
check("match_via 透传", f0.extra["match_via"] == ["direct"])

# 2. 多组件 finding → 拆多条（purls 均在映射表中）
p2k_multi = {"pkg:npm/a@1.0.0": "k-a", "pkg:npm/b@2.0.0": "k-b"}
multi = dict(REAL, components=["pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0"],
             matched_by="pkg:npm/a@1.0.0")
out2 = _parse_finding(multi, "x", None, p2k_multi, "7.0.0")
check("多组件 → 2 条", len(out2) == 2, f"got {len(out2)}")
check("多组件各自 key", sorted(f.subject_key for f in out2) == ["k-a", "k-b"])

# 3. purl 不在 purl2key → 回退用原始 purl 当 key（可追溯）
out3 = _parse_finding(REAL, "x", None, {}, "7.0.0")
check("未映射 purl 回退原始 purl", len(out3) == 1 and out3[0].subject_key == "pkg:npm/picomatch@2.3.1",
      out3[0].subject_key if out3 else "none")

# 4. GHSA 规则 + 无 references
ghsa_item = {"rule": "GHSA-xxxx-yyyy-zzzz", "id": "dsf1:z", "severity": "high",
             "components": ["pkg:npm/q@0.1"], "title": "GHSA affects pkg:npm/q@0.1"}
out4 = _parse_finding(ghsa_item, "x", None, {}, "7")
check("GHSA-only 条目可解析", len(out4) == 1 and out4[0].identifier == "GHSA-xxxx-yyyy-zzzz")
check("无 fix → None", out4[0].extra["fix_version"] is None)

# 5. 非法输入
check("非 dict → []", _parse_finding("junk", "x", None, {}, "7") == [])
check("无 rule/id → []", _parse_finding({"severity": "high"}, "x", None, {}, "7") == [])

# 6. _ghsa_aliases 直接验证
check("别名提取正则", _ghsa_aliases(REAL) == ["GHSA-3V7F-55P6-F55P"])

print("=" * 50)
print("DEPSCAN_PARSE_OK" if not FAILURES else f"FAILED: {FAILURES}")
sys.exit(0 if not FAILURES else 1)
