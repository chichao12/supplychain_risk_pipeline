#!/usr/bin/env bash
set -u
echo "=== 服务器 ort_advise.py 是否含新代码 ==="
grep -c "_id2purl" /opt/scrp/app/pipeline/adapters/ort_advise.py || echo "OLD_CODE"
echo "=== pyc 时间戳 vs py ==="
ls -la --time-style=+%H:%M:%S /opt/scrp/app/pipeline/adapters/__pycache__/ 2>/dev/null | grep -i advise
ls -la --time-style=+%H:%M:%S /opt/scrp/app/pipeline/adapters/ort_advise.py
echo "=== 七跑 tool_runs ==="
python3 - <<'EOF'
import json
run = "/opt/scrp/runs/e2e-poetry"
st = json.load(open(f"{run}/state.json"))
for tr in (st.get("tool_runs") or []):
    print(" ", tr.get("tool"), tr.get("status"),
          "findings=", tr.get("findings_count"), "err=", str(tr.get("error"))[:120])
fr = json.load(open(f"{run}/normalized/findings_raw.json"))
from collections import Counter
print("findings_raw by tool:", dict(Counter(f.get("tool") for f in fr)))
EOF
echo "=== advisor-result.json 产物 ==="
ls -la --time-style=+%m-%d_%H:%M:%S /opt/scrp/runs/e2e-poetry/raw/ort-advise.software/ 2>/dev/null
echo "=== s06 日志尾部 ==="
grep -E "ort-advise|advise" /opt/scrp/logs/e2e-poetry-resume.log | tail -8
