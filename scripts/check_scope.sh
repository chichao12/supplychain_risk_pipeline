#!/usr/bin/env bash
# 口径核对：BOM 组件 1709 vs 评估主体 374
set -u
python3 - <<'EOF'
import json
from collections import Counter
run = "/opt/scrp/runs/e2e-mocha"
cs = json.load(open(f"{run}/normalized/component_summary.json"))
print("component_summary keys:", sorted(cs.keys()) if isinstance(cs, dict) else type(cs).__name__)
direct = cs.get("direct") or {}
transitive = cs.get("transitive") or {}
print(f"direct={len(direct)} transitive={len(transitive)} total={len(direct)+len(transitive)}")
cj = json.load(open(f"{run}/normalized/compliance.json"))
kinds = Counter()
for k in cj["assessments"]:
    kinds["software" if "github/mochajs" in k else "component"] += 1
print("assessed:", dict(kinds), "total:", len(cj["assessments"]))
# 评估主体是否全部来自 direct？
assessed_comp = {k for k in cj["assessments"] if "github/mochajs" not in k}
direct_keys = set(direct) if isinstance(direct, dict) else set()
print("assessed 组件在 direct 中:", len(assessed_comp & direct_keys),
      "| 不在:", len(assessed_comp - direct_keys))
EOF
