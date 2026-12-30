#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
run = "/opt/scrp/runs/e2e-poetry"
st = json.load(open(f"{run}/state.json"))

print("=== tool_runs（identify + scan） ===")
for tr in (st.get("tool_runs") or []) + (st.get("tool_runs_scan") or []):
    print(f"  {tr.get('tool')!r} status={tr.get('status')!r}")

print("=== findings_raw 按 tool 分布 ===")
fr = json.load(open(f"{run}/normalized/findings_raw.json"))
from collections import Counter
c = Counter(f.get("tool") for f in fr)
print(" ", dict(c))
ft = Counter((f.get("tool"), f.get("finding_type")) for f in fr)
print("  tool×type:", dict(ft))

print("=== 去重后 findings 按 tool ===")
fn = json.load(open(f"{run}/normalized/findings.json"))
print("  total:", len(fn["findings"]), "dedup_removed:", fn.get("dedup_removed"))

print("=== advise 原始产物 ===")
import os
for root, dirs, files in os.walk(f"{run}/raw"):
    for f in files:
        if "advisor" in f or "analyzer-result" in f:
            p = os.path.join(root, f)
            print(f"  {p} ({os.path.getsize(p)} bytes)")

print("=== component_summary 口径 ===")
cs = json.load(open(f"{run}/normalized/component_summary.json"))
print("  direct:", cs.get("direct_count"), "transitive:", cs.get("transitive_count"),
      "total:", cs.get("total"))

print("=== 软件级评估摘要 ===")
cj = json.load(open(f"{run}/normalized/compliance.json"))
sw = [k for k in cj["assessments"] if "poetry" in k]
rec = cj.get("recommendation") or {}
print("  recommendation:", rec.get("recommendation"))
print("  reasons:", rec.get("reasons"))
scores = (cj.get("scores") or {}).get(sw[0], {}) if sw else {}
for dim, d in (scores.get("dimensions") or {}).items():
    print(f"  {dim}: score={d.get('score')} coverage={d.get('coverage')} "
          f"fail={d.get('counts',{}).get('fail')} unknown={d.get('counts',{}).get('unknown')}")
EOF
