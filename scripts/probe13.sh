#!/usr/bin/env bash
# probe13: ORT scan (ScanCode) on poetry（服务器端后台 + 完成标记 + 硬限制）
set -u
P=/opt/scrp/probe
M=$P/ort-scan
LIM="--memory=1800m --memory-swap=1800m --cpus=1.5 --pids-limit=256"
mkdir -p $M /opt/scrp/logs
rm -f $M/done.marker

nohup bash -c "
docker run --rm --user root $LIM -e JAVA_TOOL_OPTIONS=\"-Xmx1100m\" \
  -v $P/ort-poetry:/in:ro -v $M:/out \
  ghcr.io/oss-review-toolkit/ort:latest \
  scan -i /in/analyzer-result.json -o /out -f JSON \
  > /opt/scrp/logs/scan-poetry.log 2>&1
echo \$? > $M/done.marker
echo \"$(date -u +%FT%TZ) ort-scan finished\" >> /opt/scrp/logs/scan-poetry.log
" > /dev/null 2>&1 &
echo "ort-scan launched bg pid=$!"
