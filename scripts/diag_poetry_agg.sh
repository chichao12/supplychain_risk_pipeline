#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
from collections import Counter
run = "/opt/scrp/runs/e2e-poetry"
fn = json.load(open(f"{run}/normalized/findings.json"))
fs = fn["findings"]
print("去重后严重度分布:", dict(Counter(f["severity"] for f in fs)))
crit = [f for f in fs if f["severity"] == "critical"]
print("--- critical 明细 ---")
for f in crit:
    print(" ", f["identifier"], "@", f["subject_key"],
          "tools=", f.get("extra", {}).get("tools"), "fix=", f.get("extra", {}).get("fix_version"))
hi = [f for f in fs if f["severity"] == "high"]
print("--- high 按 tool 构成 ---")
def prim_tool(f):
    t = f.get("extra", {}).get("tools") or [f["tool"]]
    return "+".join(t)
print(" ", dict(Counter(prim_tool(f) for f in hi)))
print("--- high 中的 ORT 独立发现（dep-scan 未报） ---")
for f in hi:
    t = f.get("extra", {}).get("tools") or [f["tool"]]
    if t == ["ort-advise"]:
        print(" ", f["identifier"], "@", f["subject_key"], f.get("aliases", [])[:2])
# 软件级 subject 是否含 poetry 自身
sw_hi = [f for f in fs if "poetry" in f["subject_key"].lower()
         and f["severity"] in ("critical", "high")]
print("--- poetry 自身/直接相关的 C/H ---")
for f in sw_hi[:10]:
    print(" ", f["severity"], f["identifier"], "@", f["subject_key"])
EOF
