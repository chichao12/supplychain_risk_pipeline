#!/usr/bin/env bash
# probe10 v2: ORT advise + report（前台，全部带 docker 硬限制）
set -u
P=/opt/scrp/probe
LIM="--memory=1500m --memory-swap=1500m --cpus=1.5 --pids-limit=256"
mkdir -p $P/ort-advise $P/ort-report

echo "=== [A] ORT advise (OSV) on poetry ==="
docker run --rm --user root $LIM -e JAVA_TOOL_OPTIONS="-Xmx1200m" \
  -v $P/ort-poetry:/in:ro -v $P/ort-advise:/out \
  ghcr.io/oss-review-toolkit/ort:latest \
  advise -i /in/analyzer-result.json -o /out -f JSON --advisors OSV \
  > /opt/scrp/logs/advise-poetry.log 2>&1
echo "advise_exit=$?"
tail -5 /opt/scrp/logs/advise-poetry.log

echo "=== [C] ORT report CycloneDX on poetry ==="
docker run --rm --user root $LIM -e JAVA_TOOL_OPTIONS="-Xmx1200m" \
  -v $P/ort-poetry:/in:ro -v $P/ort-report:/out \
  ghcr.io/oss-review-toolkit/ort:latest \
  report -i /in/analyzer-result.json -o /out -f CycloneDX \
  > /opt/scrp/logs/report-poetry.log 2>&1
echo "report_exit=$?"
tail -5 /opt/scrp/logs/report-poetry.log

echo "=== outputs ==="
ls -la $P/ort-advise $P/ort-report 2>/dev/null
free -m | head -2
