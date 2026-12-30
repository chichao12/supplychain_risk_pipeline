#!/usr/bin/env bash
# 通用重置+续跑：重置指定阶段为 pending（保结构），nohup 续跑
# 用法: bash reset_and_resume.sh <run_dir> <runner_script> <stage...>
# 示例: bash reset_and_resume.sh /opt/scrp/runs/e2e-mocha resume_e2e_mocha.sh s08_compliance s09_report
# 缺陷 #21 教训：runner 脚本与 done/out 路径必须随 run 参数化，
# 写死单一 run 会导致其他 run 的"续跑"实为空转 + watcher 回放旧结果。
set -u
RUN=$1; SCRIPT=$2; shift 2
NAME=$(basename "$RUN")
python3 - "$RUN" "$@" <<'EOF'
import json, sys, pathlib
run = sys.argv[1]
stages = sys.argv[2:]
p = pathlib.Path(run) / "state.json"
st = json.loads(p.read_text(encoding="utf-8"))
for name in stages:
    sd = st["stages"].setdefault(name, {})
    sd["status"] = "pending"
    sd["error"] = None
    sd.setdefault("outputs", [])
    sd.setdefault("log", None)
p.write_text(json.dumps(st, ensure_ascii=False, indent=2), encoding="utf-8")
print("reset ok:", {k: v.get("status") for k, v in st["stages"].items()})
EOF
cd /opt/scrp/app
python3 -c "import pipeline.orchestrator; print('PREFLIGHT_OK')" || { echo PREFLIGHT_FAIL; exit 1; }
rm -f "/opt/scrp/logs/${NAME}.done"
cd /opt/scrp
nohup bash "/opt/scrp/${SCRIPT}" > "/opt/scrp/logs/${NAME}.out" 2>&1 &
echo "LAUNCHED_PID=$! RUN=${NAME} SCRIPT=${SCRIPT}"
