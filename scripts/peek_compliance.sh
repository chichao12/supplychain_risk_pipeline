#!/usr/bin/env bash
# compliance.json 结构速览
set -u
python3 - <<'EOF'
import json
cj = json.load(open("/opt/scrp/runs/e2e-mocha/normalized/compliance.json"))
print("top keys:", sorted(cj.keys()))
for k in sorted(cj.keys()):
    v = cj[k]
    t = type(v).__name__
    n = len(v) if isinstance(v, (list, dict)) else v
    print(f"  {k}: {t} = {str(n)[:120]}")
EOF
