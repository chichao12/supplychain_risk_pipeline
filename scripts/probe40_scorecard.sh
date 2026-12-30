#!/usr/bin/env bash
# probe40: OpenSSF Scorecard API schema（免容器、免认证）
set -u
echo "=== Scorecard API（gson / mocha / poetry）==="
for repo in github.com/google/gson github.com/mochajs/mocha github.com/python-poetry/poetry; do
  echo "--- $repo"
  curl -s "https://api.securityscorecards.dev/projects/$repo" > /tmp/sc.json
  python3 - <<'EOF'
import json
try:
    d = json.load(open('/tmp/sc.json'))
except Exception as e:
    print('PARSE FAIL:', e); raise SystemExit
print('overall_score:', d.get('overall_score'), '| score:', d.get('score'), '| date:', d.get('date'))
checks = d.get('checks') or []
print('checks:', len(checks), '| sample keys:', sorted(checks[0].keys()) if checks else None)
low = [(c.get('name'), c.get('score')) for c in checks if isinstance(c.get('score'), int) and c.get('score') < 5]
print('low-score checks:', low)
EOF
done
echo
echo "=== 不存在仓库的行为 ==="
curl -s -o /dev/null -w 'HTTP=%{http_code}\n' "https://api.securityscorecards.dev/projects/github.com/nonexistent/orgxyz123"
