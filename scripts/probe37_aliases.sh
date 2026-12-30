#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
d = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-advise.software/advisor-result.json"))
results = d["advisor"]["results"]
shown_pys = shown_ghsa = False
for pkg_id, runs in results.items():
    for r in runs:
        for v in (r.get("vulnerabilities") or []):
            vid = str(v.get("id", ""))
            if vid.startswith("PYS") and not shown_pys:
                print("PYS 完整字段:", sorted(v.keys()))
                print("  aliases:", v.get("aliases"), "| package:", v.get("package"))
                print("  完整:", json.dumps(v, ensure_ascii=False)[:800])
                shown_pys = True
            if vid.startswith("GHS") and not shown_ghsa:
                print("GHSA 完整字段:", sorted(v.keys()))
                print("  aliases:", v.get("aliases"))
                shown_ghsa = True
    if shown_pys and shown_ghsa:
        break
# 统计全部记录的 aliases
n_alias = sum(1 for pkg_id, runs in results.items() for r in runs
              for v in (r.get("vulnerabilities") or []) if v.get("aliases"))
print("含 aliases 字段的记录:", n_alias, "/ 141")
EOF
