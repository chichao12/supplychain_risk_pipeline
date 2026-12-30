#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json, datetime, os
run = "/opt/scrp/runs/e2e-poetry"
st = json.load(open(f"{run}/state.json"))
for name, sd in st["stages"].items():
    print(f"{name}: status={sd.get('status')} started={sd.get('started_at')} finished={sd.get('finished_at')}")
def ts(p):
    try:
        return datetime.datetime.fromtimestamp(os.path.getmtime(p)).isoformat()
    except OSError as e:
        return str(e)
print("ort_advise.py mtime:", ts("/opt/scrp/app/pipeline/adapters/ort_advise.py"))
print("advisor-result mtime:", ts(f"{run}/raw/ort-advise.software/advisor-result.json"))
print("findings_raw mtime:", ts(f"{run}/normalized/findings_raw.json"))
EOF
echo "=== logs 目录 ==="
ls -la --time-style=+%H:%M:%S /opt/scrp/logs/ | grep poetry
