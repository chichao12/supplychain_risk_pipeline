#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
run = "/opt/scrp/runs/e2e-mocha"
cj = json.load(open(f"{run}/normalized/components.json"))
print("components.json 类型:", type(cj).__name__, "len:", len(cj))
keys = list(cj)[:5] if isinstance(cj, dict) else [c.get("key") or c.get("purl") for c in cj[:5]]
print("样例:", keys)
cs = json.load(open(f"{run}/normalized/component_summary.json"))
d = cs.get("direct")
print("direct 类型:", type(d).__name__, "len:", len(d), "样例:", list(d)[:3] if isinstance(d, dict) else d[:3])
EOF
