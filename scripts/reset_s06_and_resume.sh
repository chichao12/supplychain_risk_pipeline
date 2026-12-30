#!/usr/bin/env bash
# 重置 e2e-mocha 的 s06-s09 为 pending（保结构：只改 status/error，其余键保留），
# 清理 dep-scan 残留，然后 nohup 续跑
set -u
RUN=/opt/scrp/runs/e2e-mocha
python3 - "$RUN" <<'EOF'
import json, sys, pathlib
p = pathlib.Path(sys.argv[1]) / "state.json"
st = json.loads(p.read_text(encoding="utf-8"))
for name in ("s06_scan", "s07_normalize", "s08_compliance", "s09_report"):
    sd = st["stages"].setdefault(name, {})
    sd["status"] = "pending"
    sd["error"] = None
    sd.setdefault("outputs", [])
    sd.setdefault("log", None)
p.write_text(json.dumps(st, ensure_ascii=False, indent=2), encoding="utf-8")
print("reset ok:", {k: v.get("status") for k, v in st["stages"].items()})
EOF
rm -rf "$RUN/raw/dep-scan.bom"
cd /opt/scrp/app
python3 -c "import pipeline.models, pipeline.adapters.depscan, pipeline.state; print('PREFLIGHT_OK')" || { echo PREFLIGHT_FAIL; exit 1; }
rm -f /opt/scrp/logs/e2e-mocha.done
cd /opt/scrp
nohup bash /opt/scrp/resume_e2e_mocha.sh > /opt/scrp/logs/e2e-mocha.out 2>&1 &
echo "LAUNCHED_PID=$!"
