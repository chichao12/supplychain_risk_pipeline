#!/usr/bin/env bash
# E2E mocha 续跑启动器：preflight 后 nohup 拉起 resume_e2e_mocha.sh
set -u
cd /opt/scrp/app
python3 -c "import pipeline.state, pipeline.adapters.depscan; print('PREFLIGHT_OK')" || { echo PREFLIGHT_FAIL; exit 1; }
RUN=/opt/scrp/runs/e2e-mocha
[ -f "$RUN/state.json" ] || { echo NO_STATE; exit 1; }
python3 -c "import json; st=json.load(open('$RUN/state.json')); print('stage status:', {k: v.get('status') for k, v in st['stages'].items()})"
rm -f /opt/scrp/logs/e2e-mocha.done
cd /opt/scrp
nohup bash /opt/scrp/resume_e2e_mocha.sh > /opt/scrp/logs/e2e-mocha.out 2>&1 &
echo "LAUNCHED_PID=$!"
