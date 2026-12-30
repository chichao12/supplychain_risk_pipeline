#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
st = json.load(open("/opt/scrp/runs/e2e-mocha/state.json"))
bad = {k: v["status"] for k, v in st["stages"].items() if v["status"] != "done"}
print("mocha 非done阶段:", bad or "无（全 done）")
import os
for f in ("report.html", "report.json"):
    p = f"/opt/scrp/runs/e2e-mocha/report/{f}"
    print(f, os.path.getsize(p), "bytes")
EOF
