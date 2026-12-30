#!/usr/bin/env bash
# 深查 depscan.findings.json 条目字段 vs 适配器解析假设
set -u
python3 - <<'EOF'
import json
p = "/opt/scrp/probe/dep-scan-mocha/depscan.findings.json"
data = json.loads(open(p, encoding="utf-8").read())
items = data.get("findings") or []
print("findings 数:", len(items))
EXPECT = ("id", "cve_id", "osv_id", "purl", "package", "version", "severity",
          "cvss_score", "fix_version", "fix_versions", "kev", "cisa_kev",
          "aliases", "related_ids", "short_description", "summary",
          "description", "related_urls")
it = items[0]
print("item[0] 全部键:", sorted(it.keys()))
print("--- 期望字段命中 ---")
for k in EXPECT:
    if k in it:
        print(f"HIT  {k} = {str(it[k])[:110]}")
miss = [k for k in EXPECT if k not in it]
print("MISS:", miss)
print("--- severity 分布 ---")
from collections import Counter
print(dict(Counter(str(i.get("severity")) for i in items)))
print("--- 抽样 2 条（截断） ---")
for i in items[:2]:
    print(json.dumps({k: str(v)[:60] for k, v in i.items()}, ensure_ascii=False, indent=1)[:1200])
EOF
