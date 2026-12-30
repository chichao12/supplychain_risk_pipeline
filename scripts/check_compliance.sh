#!/usr/bin/env bash
# 合规深查：软件级规则逐条状态 + 证据覆盖率 + 推荐依据（解释"证据不足"的构成）
set -u
RUN=${1:-/opt/scrp/runs/e2e-mocha}
python3 - "$RUN" <<'EOF'
import json, sys
from collections import Counter
run = sys.argv[1]
cj = json.load(open(f"{run}/normalized/compliance.json"))
print("recommendation 块:", json.dumps(cj.get("recommendation"), ensure_ascii=False, indent=1))
rules = cj.get("software_rules") or cj.get("rules") or {}
if isinstance(rules, dict):
    rules = list(rules.values())
print("=== 软件级规则状态分布:", dict(Counter(r.get("status") for r in rules)))
print("=== UNKNOWN 规则明细（前 12） ===")
for r in rules:
    if r.get("status") == "UNKNOWN":
        print(f"- {r.get('rule_id')}: {str(r.get('rationale'))[:130]}")
print("=== FAIL 规则明细（前 12） ===")
for r in rules:
    if r.get("status") == "FAIL":
        print(f"- {r.get('rule_id')}: {str(r.get('rationale'))[:130]}")
# 证据覆盖率（若报告里有）
for key in ("coverage", "evidence_coverage", "summary"):
    if key in cj:
        print(f"=== {key} ===")
        print(json.dumps(cj[key], ensure_ascii=False, indent=1)[:800])
# 组件级分布
ca = cj.get("component_assessments") or {}
if isinstance(ca, dict):
    st = Counter()
    for v in ca.values():
        if isinstance(v, list):
            st.update(r.get("status") for r in v)
        elif isinstance(v, dict):
            st[v.get("status")] += 1
    print("=== 组件级规则状态分布:", dict(st))
EOF
