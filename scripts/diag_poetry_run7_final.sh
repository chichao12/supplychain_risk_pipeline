#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json, os, datetime
run = "/opt/scrp/runs/e2e-poetry"

# 0) 产物新鲜度：advisor-result/findings_raw 必须晚于本次启动
for p in (f"{run}/raw/ort-advise.software/advisor-result.json",
          f"{run}/normalized/findings_raw.json",
          f"{run}/report/report.json"):
    print(os.path.basename(p), "mtime:",
          datetime.datetime.fromtimestamp(os.path.getmtime(p)).strftime("%H:%M:%S"),
          os.path.getsize(p), "bytes")

# 1) findings_raw 按 tool
fr = json.load(open(f"{run}/normalized/findings_raw.json"))
from collections import Counter
c = Counter(f.get("tool") for f in fr)
print("findings_raw by tool:", dict(c))

# 2) 去重结果
fn = json.load(open(f"{run}/normalized/findings.json"))
print("dedup_removed:", fn.get("dedup_removed"), "| 去重后:", len(fn["findings"]))
cross = [f for f in fn["findings"]
         if f.get("extra", {}).get("cross_tool_confirmed")]
print("cross_tool_confirmed 合并主体:", len(cross))
for f in cross[:8]:
    print("  ", f["identifier"], "@", f["subject_key"],
          "sev=", f["severity"], "tools=", f.get("extra", {}).get("tools"),
          "aliases=", f.get("aliases", [])[:3])

# 3) 软件级聚合回归（期望 critical=1 high=18 不变）
feats = json.load(open(f"{run}/normalized/features.json"))
sw = [k for k in feats if "poetry" in k][0]
fv = feats[sw].get("vuln") or {}
print("软件级 vuln 特征:", {k: v for k, v in fv.items() if v not in (None, 0)})

# 4) 推荐结论
cj = json.load(open(f"{run}/normalized/compliance.json"))
rec = cj.get("recommendation") or {}
print("recommendation:", rec.get("recommendation"))
print("reasons:", rec.get("reasons"))
EOF
