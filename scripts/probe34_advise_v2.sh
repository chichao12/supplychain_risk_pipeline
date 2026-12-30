#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
d = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-advise.software/advisor-result.json"))
results = d["advisor"]["results"]
k0 = "PyPI::deepdiff:6.6.1"
runs = results[k0]
print("deepdiff 的 AdvisorRun 数:", len(runs))
r0 = runs[0]
print("  keys:", list(r0.keys()))
print("  advisor:", r0.get("advisor"))
res = r0.get("result") or {}
print("  result keys:", list(res.keys()) if isinstance(res, dict) else type(res).__name__)
vulns = (res.get("vulnerabilities")) or []
print("  deepdiff vulnerabilities:", len(vulns))
for v in vulns:
    print("   ", json.dumps(v, ensure_ascii=False)[:300])
# 全局统计
total, ids = 0, set()
for k, rl in results.items():
    for r in rl:
        vs = ((r.get("result") or {}).get("vulnerabilities")) or []
        total += len(vs)
        for v in vs:
            if isinstance(v, dict):
                ids.add((v.get("package") or {}).get("id"))
print("全部 vulnerabilities 合计:", total, "涉及包:", sorted(x for x in ids if x))
# analyzer 包结构
ar = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-analyzer.software/analyzer-result.json"))
print("analyzer-result top keys:", list(ar.keys()))
an = ar.get("analyzer") or {}
print("analyzer keys:", list(an.keys()))
pkgs = (an.get("result") or {}).get("packages") or []
id2purl = {p["id"]: p.get("purl") for p in pkgs if isinstance(p, dict) and p.get("id")}
print("analyzer packages:", len(pkgs), "样例:", list(id2purl.items())[:3])
print("advise ids 可映射:", sum(1 for i in ids if i in id2purl), "/", len(ids))
for i in sorted(x for x in ids if x):
    print("  ", i, "->", id2purl.get(i))
EOF
