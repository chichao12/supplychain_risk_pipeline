#!/usr/bin/env python3
"""优化版 E2E 验收核查：逐 run 抽查 B2/B3/B4/B5/B6/A1/A2 落地证据。"""
import json
import sys
from pathlib import Path

run = Path(sys.argv[1])
norm = run / "normalized"
st = json.loads((run / "state.json").read_text(encoding="utf-8"))
rep_dir = run / "report"
print(f"== {run.name} ==")

# 1) maven 合并 BOM
merged = norm / "bom.maven.merged.json"
print("bom.maven.merged.json:", "OK" if merged.exists() else "MISSING")
if merged.exists():
    b = json.loads(merged.read_text(encoding="utf-8"))
    print("  merged components:", len(b.get("components") or []))

# 2) tool_runs 里的 maven-resolver 伪 ToolRun
tr_names = [(t.get("tool"), t.get("status")) for t in (st.get("tool_runs") or [])]
print("tool_runs:", tr_names)
mv = [t for t in (st.get("tool_runs") or []) if t.get("tool") == "maven-resolver"]
if mv:
    print("  maven-resolver stats:", json.dumps(mv[0].get("stats") or {}, ensure_ascii=False)[:200])

# 3) report.json 证据质量段
rj = rep_dir / "report.json"
if rj.exists():
    rep = json.loads(rj.read_text(encoding="utf-8"))
    eq = rep.get("evidence_quality") or {}
    print("evidence_quality keys:", sorted(eq.keys()))
    for k in ("vdb_age_days", "vdb_is_current", "vdb_cve_count",
              "openssf_scorecard", "scorecard_low_checks"):
        v = eq.get(k)
        if isinstance(v, dict):
            print(f"  {k}: value={v.get('value')!r} source={v.get('source')!r} "
                  f"conf={v.get('confidence')!r} miss={v.get('missing_reason')!r}")
    # HTML 是否渲染证据质量表
    html = rep_dir / "report.html"
    if html.exists():
        h = html.read_text(encoding="utf-8", errors="replace")
        print("html 证据质量段:", "渲染" if "证据质量" in h else "未渲染")

# 4) 软件元数据关键键
sw = json.loads((norm / "software.json").read_text(encoding="utf-8")) \
    if (norm / "software.json").exists() else {}
md = (sw.get("metadata") if isinstance(sw, dict) else None) or {}
keys = [k for k in md if any(t in k for t in
        ("vdb_", "scorecard", "npm_downloads", "npm_attestations"))]
for k in sorted(keys):
    v = md[k]
    val = v.get("value") if isinstance(v, dict) else v
    print(f"  meta {k} = {str(val)[:80]}")

# 5) 组件元数据抽查（npm downloads / attestations / maven license）
comps_p = norm / "components.json"
if comps_p.exists():
    comps = json.loads(comps_p.read_text(encoding="utf-8"))
    items = comps.values() if isinstance(comps, dict) else comps
    n_down = n_att = n_lic = 0
    for c in items:
        m = c.get("metadata") or {}
        if "npm_downloads_weekly" in m:
            n_down += 1
        if "npm_attestations" in m and (m["npm_attestations"].get("value") or ""):
            n_att += 1
        if m.get("declared_license", {}).get("value"):
            n_lic += 1
    print(f"components: {len(comps)} | "
          f"npm_downloads={n_down} | npm_attestations(有值)={n_att} | license(有值)={n_lic}")

# 6) 评估主体口径核查（features ∪ direct 兜底 == assessments）
feats = json.loads((norm / "features.json").read_text(encoding="utf-8")) \
    if (norm / "features.json").exists() else {}
cs_p = norm / "component_summary.json"
cs = json.loads(cs_p.read_text(encoding="utf-8")) if cs_p.exists() else {}
direct = set(cs.get("direct") or [])
missing_direct = sorted(direct - set(feats))          # s08 兜底补空特征的直接组件
comp_p = norm / "compliance.json"
n_assessed = 0
if comp_p.exists():
    n_assessed = len(json.loads(comp_p.read_text(encoding="utf-8"))
                     .get("assessments") or {})
print(f"口径: features={len(feats)} direct={len(direct)} "
      f"(direct 缺特征→兜底 {len(missing_direct)}) "
      f"assessments={n_assessed} "
      f"预期={len(feats) + len(missing_direct)}")
