#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
st = json.load(open('/opt/scrp/runs/e2e-maven/state.json'))
# 遍历找 cdxgen 的 tool run 记录（raw_output）
def walk(o, path=""):
    if isinstance(o, dict):
        if 'tool' in o and 'cdxgen' in str(o.get('tool','')):
            print(f"--- {path} tool={o.get('tool')} status={o.get('status')} exit={o.get('exit_code')}")
            ro = (o.get('raw_output') or '')
            print(ro[-2500:] if ro else "(no raw_output)")
            print()
        for k, v in o.items():
            walk(v, f"{path}.{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, f"{path}[{i}]")
walk(st)
EOF