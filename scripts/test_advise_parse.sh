#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import sys, json
sys.path.insert(0, "/opt/scrp/app")
from pipeline.adapters.ort_advise import OrtAdviseAdapter, _max_severity, _ghsa_aliases

arp = "/opt/scrp/runs/e2e-poetry/raw/ort-analyzer.software/analyzer-result.json"
ad = OrtAdviseAdapter(arp)
id2purl = ad._id2purl()
print("id2purl:", len(id2purl), "deepdiff ->", id2purl.get("PyPI::deepdiff:6.6.1"))

d = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-advise.software/advisor-result.json"))
results = d["advisor"]["results"]
n, keys = 0, set()
for pkg_id, runs in results.items():
    for r in (runs if isinstance(runs, list) else []):
        for v in (r.get("vulnerabilities") or []):
            n += 1
            purl = id2purl.get(pkg_id)
            keys.add(purl)
print("可解析漏洞:", n, "映射到组件:", len(keys))
print("deepdiff 首条: sev =", _max_severity(results["PyPI::deepdiff:6.6.1"][0]["vulnerabilities"][0]),
      "aliases =", _ghsa_aliases(results["PyPI::deepdiff:6.6.1"][0]["vulnerabilities"][0]))

# 模拟 s07 交集去重：dep-scan 的 deepdiff CVE 与 ORT 的 GHSA/PYSEC 是否可合并
import re
fr = json.load(open("/opt/scrp/runs/e2e-poetry/normalized/findings_raw.json"))
dep_dd = [f for f in fr if f.get("tool") == "dep-scan" and "deepdiff" in f.get("subject_key", "")]
print("dep-scan deepdiff 记录:", [(f["identifier"], f.get("aliases")) for f in dep_dd])
EOF
