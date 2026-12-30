#!/usr/bin/env bash
# E2E #3: gson gson-parent-2.10.1（Maven 路径：s01-s03 GitHub → s04 cdxgen -t maven →
#          s05 Maven Central 补全 → s06 dep-scan+gitleaks+cloc → s07-s09 报告）
# 前置：dep-scan VDB 已在数据盘就绪；重型容器空闲；匿名 GitHub 限额充足
# 边界：不执行 mvn/gradle；cdxgen 静态解析 pom.xml（拉取父 POM 等元数据）
set -u
cd /opt/scrp/app
export PIPELINE_VDB_DIR=/mnt/volume_DATA/scrp/vdb
export PIPELINE_VDB_FLAVOR=app-only
# 可选凭证：/opt/scrp/app/.env（已 gitignore，勿入库；无此文件则按匿名限额）
set -a; [ -f .env ] && . ./.env; set +a
RUN=/opt/scrp/runs/e2e-maven
rm -rf "$RUN"
# 外层兜底超时 90min（各工具内部另有独立超时）
timeout 5400 python3 -m pipeline assess \
  --repo https://github.com/google/gson \
  --version gson-parent-2.10.1 \
  --out /opt/scrp/runs \
  --run-id e2e-maven 2>&1 | tee /opt/scrp/logs/e2e-maven.log
E2E_RC=${PIPESTATUS[0]}
echo "E2E_EXIT=$E2E_RC"

python3 - "$RUN" <<'EOF'
import json, sys, pathlib
run = pathlib.Path(sys.argv[1])
st = json.loads((run / "state.json").read_text(encoding="utf-8"))
print("=== stages ===")
for name in ("s01_identify", "s02_software_metadata", "s03_fetch_sources",
             "s04_dependencies", "s05_components", "s06_scan",
             "s07_normalize", "s08_compliance", "s09_report"):
    s = st["stages"].get(name) or {}
    print(f"{name}: {s.get('status')} err={s.get('error')}")
norm = run / "normalized"
fj = norm / "findings.json"
if fj.exists():
    d = json.loads(fj.read_text(encoding="utf-8"))
    fs = d.get("findings") or []
    print(f"findings: total={len(fs)} dedup_removed={d.get('dedup_removed')}")
    for f in fs[:8]:
        print(f"  [{f.get('severity')}] {f.get('identifier')} @ {f.get('subject_key','')[:50]}"
              f" tools={f.get('extra',{}).get('tools')}")
cj = norm / "compliance.json"
if cj.exists():
    d = json.loads(cj.read_text(encoding="utf-8"))
    rec = d.get("recommendation") or {}
    print("recommendation:", rec.get("recommendation"))
    print("assessed subjects:", len(d.get("assessments") or {}))
rep = run / "report"
print("report files:", sorted(p.name for p in rep.glob("*")) if rep.exists() else "MISSING")
# Maven 专项检查：组件来源与生态
cm = norm / "components_maven.json"
if cm.exists():
    comps = json.loads(cm.read_text(encoding="utf-8"))
    print(f"components_maven: {len(comps)} 条")
    mv = [c for c in comps.values() if str(c.get('purl','')).startswith('pkg:maven/')]
    print(f"  purl=maven: {len(mv)}")
    for c in list(comps.values())[:5]:
        m = c.get('metadata') or {}
        reg = m.get('maven_last_published') or m.get('registry_enrich_error') or {}
        print(f"  {c.get('name')}@{c.get('version')} registry={bool(reg)}")
EOF

# A4 假绿防线：产物必须比应用代码新，否则置 95（watcher 据此报警）
if bash /opt/scrp/app/scripts/assert_fresh_run.sh "$RUN" /opt/scrp/app "e2e-maven"; then
  :
else
  echo "A4_ASSERT_FAILED: 见上方 A4_FAIL 输出"
  E2E_RC=95
fi

echo "$E2E_RC" > /opt/scrp/logs/e2e-maven.done
echo "MARKER_WRITTEN=$E2E_RC"
