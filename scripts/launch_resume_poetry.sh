#!/usr/bin/env bash
# poetry E2E 四跑启动器：重置 s04-s09 为 pending（s01-s03 done 复用），nohup 续跑
set -u
cd /opt/scrp/app
python3 -c "import pipeline.orchestrator, pipeline.adapters; print('PREFLIGHT_OK')" || { echo PREFLIGHT_FAIL; exit 1; }
pgrep -f "python3 -m pipeline" && { echo "已有 pipeline 进程在跑"; exit 1; }
python3 - /opt/scrp/runs/e2e-poetry <<'EOF'
import json, sys, pathlib
p = pathlib.Path(sys.argv[1]) / "state.json"
st = json.loads(p.read_text(encoding="utf-8"))
for name in ("s04_dependencies", "s05_components", "s06_scan",
             "s07_normalize", "s08_compliance", "s09_report"):
    sd = st["stages"].setdefault(name, {})
    sd["status"] = "pending"
    sd["error"] = None
p.write_text(json.dumps(st, ensure_ascii=False, indent=2), encoding="utf-8")
print("reset s04-s09 ok")
EOF
rm -f /opt/scrp/logs/e2e-poetry.done
cd /opt/scrp
nohup bash /opt/scrp/resume_e2e_poetry.sh > /opt/scrp/logs/e2e-poetry.out 2>&1 &
echo "LAUNCHED_PID=$!"
