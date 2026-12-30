#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
run = "/opt/scrp/runs/e2e-poetry"
fn = json.load(open(f"{run}/normalized/findings.json"))
for f in fn["findings"]:
    if f["identifier"] == "CVE-2024-53899":
        print("CVE-2024-53899:", json.dumps({
            "severity": f["severity"],
            "severity_variance": f.get("extra", {}).get("severity_variance"),
            "tools": f.get("extra", {}).get("tools"),
            "cross_tool_confirmed": f.get("extra", {}).get("cross_tool_confirmed"),
        }, ensure_ascii=False))
# 汇总所有 severity_variance
n_var = sum(1 for f in fn["findings"] if f.get("extra", {}).get("severity_variance"))
print("含 severity_variance 的合并主体:", n_var)
EOF
