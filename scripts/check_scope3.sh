#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
run = "/opt/scrp/runs/e2e-mocha"
cs = json.load(open(f"{run}/normalized/component_summary.json"))
direct = cs.get("direct") or {}
print("direct 前5 keys:", list(direct)[:5])
cj = json.load(open(f"{run}/normalized/compliance.json"))
comp = [k for k in cj["assessments"] if "github/mochajs" not in k]
print("assessed 组件前5:", comp[:5])
fj = json.load(open(f"{run}/normalized/features.json"))
fcomp = [k for k in fj if "github/mochajs" not in k]
print("features 组件数:", len(fcomp), "前3:", fcomp[:3])
print("direct ∩ assessed:", len(set(direct) & set(comp)))
print("features ∩ assessed:", len(set(fcomp) & set(comp)))
print("direct ∩ features:", len(set(direct) & set(fcomp)))
EOF
