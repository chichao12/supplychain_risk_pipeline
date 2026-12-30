#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
d = json.load(open("/opt/scrp/runs/e2e-poetry/raw/ort-advise.software/advisor-result.json"))
results = d["advisor"]["results"]
total, ids, sample = 0, set(), []
for pkg_id, runs in results.items():
    for r in runs:
        vs = r.get("vulnerabilities") or []
        total += len(vs)
        for v in vs:
            if isinstance(v, dict):
                ids.add((v.get("package") or {}).get("id") or pkg_id)
                if len(sample) < 2:
                    sample.append(v)
print("vulnerabilities 总数:", total)
print("涉及包:", sorted(x for x in ids if x))
for v in sample:
    print("字段:", json.dumps(v, ensure_ascii=False)[:700])
    print("---")
EOF
