#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
d = json.load(open("/opt/scrp/runs/e2e-mocha/report/report.json"))
comps = d["components"]
print("components 段:", len(comps), "行")
print("样例:", [c["key"] for c in comps[:3]])
print("带 risk 标注:", sum(1 for c in comps if c.get("risk", {}).get("level", "none") != "none"))
h = open("/opt/scrp/runs/e2e-mocha/report/report.html").read()
print("report.html 大小:", len(h))
EOF
