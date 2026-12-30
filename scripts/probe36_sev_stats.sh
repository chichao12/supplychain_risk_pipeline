#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
from collections import Counter
d = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-advise.software/advisor-result.json"))
results = d["advisor"]["results"]
sev_sys, sev_vals, id_prefix, has_pkg = Counter(), Counter(), Counter(), Counter()
for pkg_id, runs in results.items():
    for r in runs:
        for v in (r.get("vulnerabilities") or []):
            id_prefix[str(v.get("id", ""))[:3]] += 1
            has_pkg["package" in v] += 1
            for ref in (v.get("references") or []):
                sev_sys[str(ref.get("scoring_system"))] += 1
                sev_vals[str(ref.get("severity"))] += 1
print("id 前缀分布:", dict(id_prefix))
print("含 package 字段:", dict(has_pkg))
print("scoring_system 分布:", dict(sev_sys))
print("severity 值分布:", dict(sev_vals.most_common(12)))
EOF
