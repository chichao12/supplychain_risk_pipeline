#!/usr/bin/env bash
# probe14: gitleaks + cloc 快速实测（前台，低资源）
set -u
P=/opt/scrp/probe
WS=/opt/scrp/workspace
mkdir -p $P/gitleaks $P/cloc

echo "=== [A] gitleaks dir-scan mocha ==="
docker run --rm --memory=500m --memory-swap=500m --cpus=1 --pids-limit=128 \
  -v $WS/mocha:/src:ro -v $P/gitleaks:/out \
  zricethezav/gitleaks:latest dir /src --no-banner \
  --report-format json --report-path /out/mocha.json --exit-code 0 \
  --max-target-megabytes 2048 \
  > /opt/scrp/logs/gitleaks-mocha.log 2>&1
echo "gitleaks_mocha_exit=$?"
echo "findings=$(python3 -c "import json;print(len(json.load(open('$P/gitleaks/mocha.json'))))" 2>/dev/null || echo 'parse-failed')"

echo "=== [B] cloc mocha (native) ==="
cloc --json --quiet --out $P/cloc/mocha.json $WS/mocha 2>/dev/null
echo "cloc_mocha_exit=$?"
python3 - <<'EOF'
import json
d = json.load(open('/opt/scrp/probe/cloc/mocha.json'))
d.pop('header', None)
tot = d.pop('SUM', {})
print('languages:', len(d), '| SUM:', {k: tot.get(k) for k in ('files','code','comments','blank')})
EOF

echo "=== [C] memory check ==="
free -m | head -2
