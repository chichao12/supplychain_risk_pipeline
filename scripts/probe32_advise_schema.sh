#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
d = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-advise.software/advisor-result.json"))
print("top keys:", list(d.keys()))
adv = d.get("advisor") or {}
print("advisor keys:", list(adv.keys()) if isinstance(adv, dict) else type(adv).__name__)
res = adv.get("result") if isinstance(adv, dict) else None
if isinstance(res, dict):
    print("advisor.result keys:", list(res.keys()))
    vulns = res.get("vulnerabilities")
    print("vulnerabilities 类型:", type(vulns).__name__,
          "len:", len(vulns) if isinstance(vulns, (list, dict)) else "-")
    if isinstance(vulns, dict):
        k0 = list(vulns)[:2]
        print("  dict 样例 keys:", k0)
        v0 = vulns[k0[0]] if k0 else None
        print("  首元素类型:", type(v0).__name__, "len:", len(v0) if isinstance(v0, (list, dict)) else "-")
        if isinstance(v0, list) and v0:
            print("  首条:", json.dumps(v0[0], ensure_ascii=False)[:400])
    elif isinstance(vulns, list) and vulns:
        print("  首条:", json.dumps(vulns[0], ensure_ascii=False)[:400])
# 也许是 projects/packages 结构
pkgs = adv.get("packages") if isinstance(adv, dict) else None
if isinstance(pkgs, list):
    print("advisor.packages:", len(pkgs))
    for p in pkgs[:2]:
        if isinstance(p, dict):
            print("  pkg keys:", list(p.keys())[:12], "| id:", p.get("id"))
            vls = p.get("vulnerabilities") or []
            print("    vulnerabilities:", len(vls), (json.dumps(vls[0], ensure_ascii=False)[:250] if vls else ""))
EOF
