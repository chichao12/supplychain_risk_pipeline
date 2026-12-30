#!/usr/bin/env bash
# probe41: npm registry 元数据（provenance/attestations）+ downloads API
set -u
echo "=== 1) registry.npmjs.org 单版本 dist 字段（got@12.1.0，provenance 已知样本）==="
curl -s https://registry.npmjs.org/got/12.1.0 > /tmp/got.json
python3 - <<'EOF'
import json
d = json.load(open('/tmp/got.json'))
dist = d.get('dist') or {}
print('dist keys:', sorted(dist.keys()))
print('attestations:', json.dumps(dist.get('attestations'))[:200])
print('signatures:', json.dumps(dist.get('signatures'))[:200])
EOF

echo
echo "=== 2) mocha 直接依赖抽样：attestations 存在率 ==="
for p in glob yargs diff debug; do
  curl -s "https://registry.npmjs.org/$p" > /tmp/p.json
  python3 - <<'EOF'
import json
d = json.load(open('/tmp/p.json'))
v = (d.get('dist-tags') or {}).get('latest')
latest = (d.get('versions') or {}).get(v) or {}
att = (latest.get('dist') or {}).get('attestations')
print(f"  latest {v} attestations={'YES url=' + att.get('url','')[:40] if att else 'no'}")
EOF
done

echo
echo "=== 3) npm downloads API（last-week 点查）==="
curl -s https://api.npmjs.org/downloads/point/last-week/debug; echo
curl -s https://api.npmjs.org/downloads/point/last-week/@mochajs/mocha; echo

echo
echo "=== 4) 不存在包的行为 ==="
curl -s -o /dev/null -w 'registry HTTP=%{http_code} ' https://registry.npmjs.org/nonexistent-pkg-xyz999/1.0.0
curl -s -o /dev/null -w 'downloads HTTP=%{http_code}\n' https://api.npmjs.org/downloads/point/last-week/nonexistent-pkg-xyz999
