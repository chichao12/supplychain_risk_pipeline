#!/usr/bin/env bash
# 诊断：mocha E2E s06 各工具实际执行情况与发现数量
set -u
RUN=/opt/scrp/runs/e2e-mocha
echo "=== s06 日志 ==="
cat "$RUN/logs/s06_scan.log" 2>/dev/null || echo NO_S06_LOG
echo "=== tool_runs.json（工具执行记录） ==="
python3 - <<'EOF'
import json
d = json.load(open("/opt/scrp/runs/e2e-mocha/normalized/tool_runs.json"))
for t in d:
    print(f"{t.get('tool')} v{t.get('version')} status={t.get('status')} err={str(t.get('error'))[:150]}")
EOF
echo "=== findings_raw.json 按工具/类型统计 ==="
python3 - <<'EOF'
import json
from collections import Counter
d = json.load(open("/opt/scrp/runs/e2e-mocha/normalized/findings_raw.json"))
print("total:", len(d))
print("by tool:", dict(Counter(f["tool"] for f in d)))
print("by type:", dict(Counter(f["finding_type"] for f in d)))
EOF
echo "=== raw 目录 ==="
ls -la "$RUN/raw/" 2>/dev/null
ls -la "$RUN/raw/dep-scan.bom/" 2>/dev/null | head -12
echo "=== cdxgen BOM 组件数 ==="
python3 -c "
import json
b = json.load(open('$RUN/raw/cdxgen.bom/bom.json'))
print('bom components:', len(b.get('components') or []))"
echo "=== components.json（s05 产物）规模 ==="
python3 -c "
import json
c = json.load(open('$RUN/normalized/components.json'))
print('components.json keys:', len(c))"
