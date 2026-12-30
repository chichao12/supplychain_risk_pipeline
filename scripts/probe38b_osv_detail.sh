#!/usr/bin/env bash
# probe38b: OSV 漏洞记录详情 schema（用真实命中样本）+ querybatch 批量规模上限
set -u
echo "=== 1) guava 31.1-jre 详情记录全结构 ==="
curl -s -X POST https://api.osv.dev/v1/query -H 'Content-Type: application/json' -d '{"package":{"purl":"pkg:maven/com.google.guava/guava@31.1-jre"}}' > /tmp/osv_g.json
python3 - <<'EOF'
import json
d = json.load(open('/tmp/osv_g.json'))
vs = d.get('vulns') or []
print('count:', len(vs))
v = vs[0]
print('=== 记录顶层键:', sorted(v.keys()))
print('id:', v.get('id'), '| published:', v.get('published'), '| modified:', v.get('modified'))
print('aliases:', v.get('aliases'))
print('summary:', str(v.get('summary'))[:80])
print('severity:', json.dumps(v.get('severity'))[:200])
print('database_specific:', json.dumps((v.get('database_specific') or {}))[:200])
for a in (v.get('affected') or [])[:1]:
    print('affected[0] keys:', sorted(a.keys()))
    print('  package ecosystem/purl:', (a.get('package') or {}).get('ecosystem'), (a.get('package') or {}).get('purl'))
    for r in (a.get('ranges') or []):
        print('  range:', r.get('type'), 'events:', r.get('events'), 'repo:', r.get('repo'))
    print('  versions:', (a.get('versions') or [])[:3])
    ecosys = a.get('ecosystem_specific')
    print('  ecosystem_specific:', json.dumps(ecosys)[:150] if ecosys else None)
print('references count:', len(v.get('references') or []))
print('references[0]:', json.dumps((v.get('references') or [None])[0])[:150])
EOF

echo
echo "=== 2) querybatch 规模上限试金石 ==="
python3 - > /tmp/osv_big.json <<'EOF'
import json
# 模拟 mocha 1709 组件规模（重复填充到 1800 个查询）
q = {"package": {"purl": "pkg:npm/debug@3.2.7"}}
payload = {"queries": [dict(q) for _ in range(1800)]}
json.dump(payload, open('/tmp/osv_big_req.json', 'w'))
print("req bytes:", len(json.dumps(payload)))
EOF
wc -c /tmp/osv_big_req.json
code=$(curl -s -o /tmp/osv_big_resp.json -w '%{http_code}' -X POST https://api.osv.dev/v1/querybatch -H 'Content-Type: application/json' --data-binary @/tmp/osv_big_req.json)
echo "1800-query batch: HTTP=$code"
python3 -c "import json; d=json.load(open('/tmp/osv_big_resp.json')); r=d.get('results') or []; print('results:', len(r), '| first:', json.dumps(r[0])[:80] if r else None)" 2>/dev/null || head -c 200 /tmp/osv_big_resp.json

echo
echo "=== 3) 1000 / 1001 边界（若 1800 失败） ==="
for n in 500 1000 1500; do
  python3 -c "import json; json.dump({'queries':[{'package':{'purl':'pkg:npm/debug@3.2.7'}} for _ in range($n)]}, open('/tmp/osv_n.json','w'))"
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST https://api.osv.dev/v1/querybatch -H 'Content-Type: application/json' --data-binary @/tmp/osv_n.json)
  echo "$n queries: HTTP=$code"
done
