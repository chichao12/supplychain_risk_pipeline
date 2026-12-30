#!/usr/bin/env bash
set -u
echo "=== deps_summary.json 的 tools 键与 analyzer_result_path ==="
python3 - <<'EOF'
import json
run = "/opt/scrp/runs/e2e-poetry"
s = json.load(open(f"{run}/normalized/deps_summary.json"))
for name, t in (s.get("tools") or {}).items():
    print(" ", name, "-> analyzer_result_path =", t.get("analyzer_result_path"))
EOF
echo "=== 七跑 s06 日志（resume log 中 s06 段） ==="
grep -E "s06_scan|扫描完成" /opt/scrp/logs/e2e-poetry-resume.log | tail -10
echo "=== tool_runs_scan 七跑 ==="
python3 - <<'EOF'
import json
st = json.load(open("/opt/scrp/runs/e2e-poetry/state.json"))
for tr in (st.get("tool_runs_scan") or []):
    print(" ", tr.get("tool"), tr.get("status"), "findings=", tr.get("findings_count"))
EOF
