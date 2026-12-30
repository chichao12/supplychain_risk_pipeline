#!/usr/bin/env bash
# probe38: OSV API 直连 schema 定案（querybatch 批量 + query 全量详情 + 三生态验证）
set -u
echo "=== 1) /v1/querybatch 批量（gson 8 purl）==="
curl -s -X POST https://api.osv.dev/v1/querybatch -H 'Content-Type: application/json' -d '{"queries":[{"package":{"purl":"pkg:maven/com.google.code.gson/gson@2.10.1"}},{"package":{"purl":"pkg:maven/junit/junit@4.13.2"}},{"package":{"purl":"pkg:maven/com.google.guava/guava@31.1-jre"}},{"package":{"purl":"pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.14.1"}},{"package":{"purl":"pkg:maven/com.google.protobuf/protobuf-java@4.0.0-rc-2"}},{"package":{"purl":"pkg:maven/com.google.code.caliper/caliper@1.0-beta-3"}},{"package":{"purl":"pkg:maven/javax.annotation/jsr250-api@1.0"}},{"package":{"purl":"pkg:maven/com.google.truth/truth@1.1.3"}}]}' > /tmp/osv_batch.json
python3 - <<'EOF'
import json
d = json.load(open('/tmp/osv_batch.json'))
res = d.get('results') or []
print('results:', len(res))
for i, r in enumerate(res):
    ids = [v.get('id') for v in (r.get('vulns') or [])]
    print(f'  [{i}] {len(ids)} vulns: {ids[:6]}')
EOF

echo
echo "=== 2) /v1/query 单组件全量详情（junit 4.13.2）==="
curl -s -X POST https://api.osv.dev/v1/query -H 'Content-Type: application/json' -d '{"package":{"purl":"pkg:maven/junit/junit@4.13.2"}}' > /tmp/osv_junit.json
python3 - <<'EOF'
import json
d = json.load(open('/tmp/osv_junit.json'))
vs = d.get('vulns') or []
print('vuln count:', len(vs))
if vs:
    v = vs[0]
    print('keys:', sorted(v.keys()))
    print('id:', v.get('id'), '| aliases:', v.get('aliases'))
    print('severity:', v.get('severity'))
    print('database_specific.severity:', (v.get('database_specific') or {}).get('severity'))
    a = (v.get('affected') or [{}])[0]
    for r in (a.get('ranges') or []):
        print('range type:', r.get('type'), '| events:', r.get('events'))
    print('fixed versions (affected[0]):', a.get('versions', [])[:3])
EOF

echo
echo "=== 3) PyPI purl（jinja2 3.1.2，应命中 CVE-2024-22195 等）==="
curl -s -X POST https://api.osv.dev/v1/query -H 'Content-Type: application/json' -d '{"package":{"purl":"pkg:pypi/jinja2@3.1.2"}}' | python3 -c "import json,sys; d=json.load(sys.stdin); vs=d.get('vulns') or []; print('count:', len(vs)); print([v['id'] for v in vs][:8])"

echo
echo "=== 4) npm purl（minimist 1.2.0，应命中 CVE-2020-7598 等）==="
curl -s -X POST https://api.osv.dev/v1/query -H 'Content-Type: application/json' -d '{"package":{"purl":"pkg:npm/minimist@1.2.0"}}' | python3 -c "import json,sys; d=json.load(sys.stdin); vs=d.get('vulns') or []; print('count:', len(vs)); print([v['id'] for v in vs][:8])"

echo
echo "=== 5) 批量速率试金石：连发 3 次 querybatch 间隔 0s ==="
for i in 1 2 3; do
  code=$(curl -s -o /tmp/osv_r$i.json -w '%{http_code}' -X POST https://api.osv.dev/v1/querybatch -H 'Content-Type: application/json' -d '{"queries":[{"package":{"purl":"pkg:npm/debug@3.2.7"}}]}')
  echo "try$i http=$code"
done
