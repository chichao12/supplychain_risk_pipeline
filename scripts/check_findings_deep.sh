#!/usr/bin/env bash
# 全量字段样本 + kev/别名线索 + rule 前缀分布
set -u
python3 - <<'EOF'
import json
from collections import Counter
p = "/opt/scrp/probe/dep-scan-mocha/depscan.findings.json"
items = json.loads(open(p, encoding="utf-8").read())["findings"]
print("total:", len(items))
print("rule 前缀分布:", dict(Counter(str(i.get("rule","")).split("-")[0] for i in items)))
print("category 分布:", dict(Counter(str(i.get("category")) for i in items)))
print("match_via 分布:", dict(Counter(str(i.get("match_via")) for i in items)))
# 找一条带 exploitability/properties 的完整样本
print("=== 完整样本 1 条 ===")
print(json.dumps(items[0], ensure_ascii=False, indent=1)[:3000])
# kev 线索：全量扫描所有键值里的 kev 字样
kev_hits = 0
for i in items:
    s = json.dumps(i).lower()
    if "kev" in s:
        kev_hits += 1
print("含 'kev' 字样的 finding 数:", kev_hits, "/", len(items))
# exploitability.axes 全值分布
axes_keys = Counter()
for i in items:
    ax = (i.get("exploitability") or {}).get("axes") or {}
    for k in ax:
        axes_keys[k] += 1
print("exploitability.axes 键分布:", dict(axes_keys))
# properties name 分布
pn = Counter()
for i in items:
    for pr in i.get("properties") or []:
        pn[pr.get("name")] += 1
print("properties.name 分布:", dict(pn))
# GHSA 引用线索
ghsa = sum(1 for i in items if "GHSA" in json.dumps(i))
print("含 GHSA 字样的 finding 数:", ghsa)
EOF
