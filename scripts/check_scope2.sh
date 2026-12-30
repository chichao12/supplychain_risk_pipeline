#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
run = "/opt/scrp/runs/e2e-mocha"
cs = json.load(open(f"{run}/normalized/component_summary.json"))
direct = cs.get("direct") or {}
print("direct 样例 keys:", list(direct)[:5])
print("registry_enriched:", len(cs.get("registry_enriched") or []))
fj = json.load(open(f"{run}/normalized/features.json"))
comps = [k for k in fj if "github/mochajs" not in k]
print("features 组件数:", len(comps), "| 样例:", comps[:3])
print("sampled_for_deep_scan:", len(cs.get("sampled_for_deep_scan") or []))
EOF
