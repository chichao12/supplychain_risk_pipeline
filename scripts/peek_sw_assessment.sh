#!/usr/bin/env bash
# 软件主体评估明细：规则状态、特征值、分数
set -u
python3 - <<'EOF'
import json
from collections import Counter
cj = json.load(open("/opt/scrp/runs/e2e-mocha/normalized/compliance.json"))
# 找软件主体 key
sw_key = None
for k in cj["assessments"]:
    if k.startswith("pkg:github/mochajs"):
        sw_key = k
        break
sw_key = sw_key or list(cj["assessments"])[0]
print("sw_key:", sw_key)
a = cj["assessments"][sw_key]
print("assessment 类型:", type(a).__name__, "| keys:", sorted(a.keys()) if isinstance(a, dict) else len(a))
rules = a.get("rules") if isinstance(a, dict) else None
if rules:
    print("规则数:", len(rules))
    print("状态分布:", dict(Counter(r.get("status") for r in rules)))
    for r in rules:
        print(f"- {r.get('rule_id')} [{r.get('status')}] w={r.get('weight')}: {str(r.get('rationale'))[:110]}")
s = cj["scores"].get(sw_key)
print("=== scores ===")
print(json.dumps(s, ensure_ascii=False, indent=1)[:1500])
# 特征
fj = json.load(open("/opt/scrp/runs/e2e-mocha/normalized/features.json"))
print("=== features[sw] ===")
swf = fj.get(sw_key) or {}
print(json.dumps(swf, ensure_ascii=False, indent=1)[:800])
EOF
