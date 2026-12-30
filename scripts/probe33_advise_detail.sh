#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
d = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-advise.software/advisor-result.json"))
adv = d["advisor"]
results = adv["results"]
keys = list(results)
print("results 键样例:", keys[:4], "...共", len(keys))
k0 = keys[0]
r0 = results[k0]
print("results['%s'] 类型:" % k0, type(r0).__name__)
if isinstance(r0, dict):
    print("  keys:", list(r0.keys()))
    for kk in ("advisor", "start_time"):
        if kk in r0:
            print(f"  {kk}:", r0[kk])
    res = r0.get("result") or {}
    print("  result keys:", list(res.keys()) if isinstance(res, dict) else type(res).__name__)
    vulns = res.get("vulnerabilities") if isinstance(res, dict) else None
    if vulns is not None:
        print("  vulnerabilities len:", len(vulns))
        if vulns:
            print("  首条:", json.dumps(vulns[0], ensure_ascii=False)[:500])
# 全局统计：所有 result 下 vulnerabilities 总数与涉及包 id
total, ids = 0, set()
for k, r in results.items():
    if not isinstance(r, dict):
        continue
    vs = ((r.get("result") or {}).get("vulnerabilities")) or []
    total += len(vs)
    for v in vs:
        if isinstance(v, dict):
            ids.add((v.get("package") or {}).get("id"))
print("全部 AdvisorRun vulnerabilities 合计:", total)
print("涉及 package ids:", sorted(x for x in ids if x))
ar = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-analyzer.software/analyzer-result.json"))
pkgs = ar.get("packages") or []
id2purl = {p["id"]: p.get("purl") for p in pkgs if isinstance(p, dict) and p.get("id")}
print("analyzer packages:", len(pkgs), "样例:", list(id2purl.items())[:3])
print("advise ids 可映射:", sum(1 for i in ids if i in id2purl), "/", len(ids))
for i in sorted(x for x in ids if x):
    print("  ", i, "->", id2purl.get(i))
EOF
