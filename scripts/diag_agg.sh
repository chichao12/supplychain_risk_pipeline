#!/usr/bin/env bash
# 诊断：为什么聚合没生效——state 里的 tool_runs_scan、features.json 的软件 vuln 块
set -u
python3 - <<'EOF'
import json
st = json.load(open("/opt/scrp/runs/e2e-mocha/state.json"))
tr = st.get("tool_runs_scan") or []
print("=== state.tool_runs_scan ===")
for t in tr:
    print(f"  {t.get('tool')!r} status={t.get('status')!r} version={t.get('version')!r}")
if not tr:
    print("  EMPTY/MISSING -> 聚合条件不满足的直接原因")

fj = json.load(open("/opt/scrp/runs/e2e-mocha/normalized/features.json"))
sw = fj.get("pkg:github/mochajs/mocha@v10.2.0") or {}
print("=== features.json[sw] keys ===", sorted(sw.keys()))
for k in ("vuln.critical", "vuln.high", "vuln.kev", "secrets.confirmed"):
    print(f"  {k} =", sw.get(k))

# s07 日志尾部
print("=== s07 log tail ===")
try:
    lines = open("/opt/scrp/runs/e2e-mocha/logs/s07_normalize.log").read().strip().splitlines()
    for l in lines[-6:]:
        print(" ", l)
except FileNotFoundError:
    print("  NO LOG")
EOF
