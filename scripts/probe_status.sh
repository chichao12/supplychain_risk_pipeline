#!/usr/bin/env bash
# probe_status: 一次性查看所有后台任务状态与关键产物
set -u
P=/opt/scrp/probe
echo "=== docker ==="
docker ps --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null || true
echo
echo "=== markers ==="
for m in $P/dep-scan-mocha/done.marker $P/ort-scan/done.marker; do
  if [ -f "$m" ]; then echo "DONE $(basename $(dirname $m)): exit=$(cat $m)"; else echo "RUNNING/NOT-STARTED $(basename $(dirname $m))"; fi
done
echo
echo "=== outputs ==="
ls -la $P/ort-advise $P/ort-report $P/dep-scan-mocha $P/gitleaks $P/cloc 2>/dev/null | grep -v '^total' || true
echo
echo "=== memory ==="
free -m | head -2
