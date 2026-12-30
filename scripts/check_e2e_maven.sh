#!/usr/bin/env bash
# E2E maven 结果全面核验（防假绿）
set -u
RUN=/opt/scrp/runs/e2e-maven
echo "=== log/代码 mtime 对照（新跑后产物必须晚于代码部署） ==="
stat -c '%y %n' /opt/scrp/logs/e2e-maven.log /opt/scrp/logs/e2e-maven.out /opt/scrp/logs/e2e-maven.done \
  /opt/scrp/app/pipeline/manifests.py /opt/scrp/app/pipeline/orchestrator.py \
  /opt/scrp/app/pipeline/adapters/cdxgen.py 2>/dev/null
echo
echo "=== log 大小与首尾 ==="
wc -l /opt/scrp/logs/e2e-maven.log
head -5 /opt/scrp/logs/e2e-maven.log
echo "...(tail)..."
tail -12 /opt/scrp/logs/e2e-maven.log
echo
echo "=== stages ==="
python3 - <<EOF
import json, pathlib
run = pathlib.Path("$RUN")
st = json.loads((run / "state.json").read_text(encoding="utf-8"))
for name in ("s01_identify","s02_software_metadata","s03_fetch_sources","s04_dependencies",
             "s05_components","s06_scan","s07_normalize","s08_compliance","s09_report"):
    s = st["stages"].get(name) or {}
    print(f"{name}: {s.get('status')} err={s.get('error')}")
norm = run / "normalized"
fj = norm / "findings.json"
if fj.exists():
    d = json.loads(fj.read_text(encoding="utf-8"))
    fs = d.get("findings") or []
    print(f"findings: total={len(fs)} dedup_removed={d.get('dedup_removed')}")
    sev = {}
    for f in fs:
        sev[f.get('severity')] = sev.get(f.get('severity'),0)+1
    print("severity:", sev)
cj = norm / "compliance.json"
if cj.exists():
    d = json.loads(cj.read_text(encoding="utf-8"))
    rec = d.get("recommendation") or {}
    print("recommendation:", rec.get("recommendation"))
    print("assessed subjects:", len(d.get("assessments") or {}))
rep = run / "report"
print("report files:", sorted(p.name for p in rep.glob("*")) if rep.exists() else "MISSING")
# s05 registry 补全核实（正确位置：components.json）
c = norm / "components.json"
if c.exists():
    comps = json.loads(c.read_text(encoding="utf-8"))
    maven = [x for x in comps.values() if str(x.get('purl','')).startswith('pkg:maven/')]
    ok = sum(1 for x in maven if 'maven_last_published' in (x.get('metadata') or {}))
    err = sum(1 for x in maven if 'registry_enrich_error' in (x.get('metadata') or {}))
    print(f"components.json total={len(comps)} maven={len(maven)} maven_registry_ok={ok} maven_registry_err={err}")
    for x in maven[:4]:
        m = x.get('metadata') or {}
        pub = m.get('maven_last_published') or {}
        print(f"  {x.get('name')}@{x.get('version')} published={pub.get('value') if isinstance(pub,dict) else pub}")
# 摘要文件
s = norm / "deps_summary.json"
if s.exists():
    print("deps_summary:", json.dumps(json.loads(s.read_text(encoding='utf-8')))[:300])
EOF
echo
echo "=== run 目录树（1 层） ==="
ls "$RUN"; ls "$RUN/tool_raw" 2>/dev/null