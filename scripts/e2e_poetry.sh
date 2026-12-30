#!/usr/bin/env bash
# E2E #2: poetry 1.7.1（Python 路径：s04 ORT analyze(~2m15s)+report BOM →
#         s06 dep-scan(ORT BOM) + ORT advise(OSV 第二漏洞源,跨工具去重演示) + gitleaks + cloc → s07-s09）
# 前置：mocha E2E 已完成（重型容器不并发，总内存 3.9G）
set -u
cd /opt/scrp/app
export PIPELINE_VDB_DIR=/mnt/volume_DATA/scrp/vdb
export PIPELINE_VDB_FLAVOR=app-only
# 可选凭证：/opt/scrp/app/.env（已 gitignore，勿入库；无此文件则按匿名限额）
set -a; [ -f .env ] && . ./.env; set +a
RUN=/opt/scrp/runs/e2e-poetry
rm -rf "$RUN"
timeout 7200 python3 -m pipeline assess \
  --repo https://github.com/python-poetry/poetry \
  --version 1.7.1 \
  --out /opt/scrp/runs \
  --run-id e2e-poetry 2>&1 | tee /opt/scrp/logs/e2e-poetry.log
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
EOF

# A4 假绿防线：产物必须比应用代码新，否则置 95（watcher 据此报警）
if bash /opt/scrp/app/scripts/assert_fresh_run.sh "$RUN" /opt/scrp/app "e2e-poetry"; then
  :
else
  echo "A4_ASSERT_FAILED: 见上方 A4_FAIL 输出"
  E2E_RC=95
fi

echo "$E2E_RC" > /opt/scrp/logs/e2e-poetry.done
echo "MARKER_WRITTEN=$E2E_RC"
