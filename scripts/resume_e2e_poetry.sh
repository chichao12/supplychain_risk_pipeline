#!/usr/bin/env bash
# E2E poetry 断点续跑 runner：s01-s03 已 done（源码在 cache/src），从 s04 继续
set -u
cd /opt/scrp/app
export PIPELINE_VDB_DIR=/mnt/volume_DATA/scrp/vdb
export PIPELINE_VDB_FLAVOR=app-only
RUN=/opt/scrp/runs/e2e-poetry
timeout 5400 python3 -m pipeline resume --run-dir "$RUN" 2>&1 | tee /opt/scrp/logs/e2e-poetry-resume.log
E2E_RC=${PIPESTATUS[0]}
echo "E2E_EXIT=$E2E_RC"
python3 /opt/scrp/e2e_summary.py "$RUN"
echo "$E2E_RC" > /opt/scrp/logs/e2e-poetry.done
echo "MARKER_WRITTEN=$E2E_RC"
