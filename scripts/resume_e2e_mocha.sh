#!/usr/bin/env bash
# E2E mocha 断点续跑 runner：s01-s03 已 done，从 s04 (cdxgen) 继续，兼验证断点续跑
# 由 launch_resume_mocha.sh 以 nohup 方式拉起
set -u
cd /opt/scrp/app
export PIPELINE_VDB_DIR=/mnt/volume_DATA/scrp/vdb
export PIPELINE_VDB_FLAVOR=app-only
RUN=/opt/scrp/runs/e2e-mocha
timeout 5400 python3 -m pipeline resume --run-dir "$RUN" 2>&1 | tee /opt/scrp/logs/e2e-mocha-resume.log
E2E_RC=${PIPESTATUS[0]}
echo "E2E_EXIT=$E2E_RC"
python3 /opt/scrp/e2e_summary.py "$RUN"
echo "$E2E_RC" > /opt/scrp/logs/e2e-mocha.done
echo "MARKER_WRITTEN=$E2E_RC"
