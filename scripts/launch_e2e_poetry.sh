#!/usr/bin/env bash
# E2E poetry 启动器：preflight 后 nohup 拉起 e2e_poetry.sh（从零全新 run）
# 前置：mocha E2E 已完成（重型容器不并发，服务器总内存 3.9G）
set -u
cd /opt/scrp/app
python3 -c "import pipeline.orchestrator; print('PREFLIGHT_OK')" || { echo PREFLIGHT_FAIL; exit 1; }
if [ -f /opt/scrp/logs/e2e-mocha.done ]; then
  echo "mocha done marker: $(cat /opt/scrp/logs/e2e-mocha.done)"
else
  echo "WARN: mocha 未完成（继续启动亦可，注意容器并发内存）"
fi
pgrep -f "python3 -m pipeline" && { echo "已有 pipeline 进程在跑，先等待"; exit 1; }
rm -f /opt/scrp/logs/e2e-poetry.done
cd /opt/scrp
nohup bash /opt/scrp/e2e_poetry.sh > /opt/scrp/logs/e2e-poetry.out 2>&1 &
echo "LAUNCHED_PID=$!"
