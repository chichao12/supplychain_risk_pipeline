#!/usr/bin/env bash
# probe11: 清理遗留容器 + 确认产物仍在 + 检查 docker 健康
set -u
OUT=/opt/scrp/probe11.log
{
echo "=== $(date -u +%FT%TZ) docker ps -a ==="
docker ps -a --format '{{.ID}} {{.Names}} {{.Image}} {{.Status}}'
echo
echo "=== running container stats (if any) ==="
docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' 2>/dev/null || true
echo
echo "=== kill leftover ort scan containers ==="
# 杀掉所有还在跑的 ort 镜像容器（遗留的 scan 任务）
IDS=$(docker ps --format '{{.ID}} {{.Image}}' | grep -E 'oss-review-toolkit' | awk '{print $1}')
if [ -n "$IDS" ]; then
  for id in $IDS; do
    echo "killing $id"
    docker kill "$id" || true
  done
else
  echo "no running ort containers"
fi
echo
echo "=== memory after cleanup ==="
free -m
echo
echo "=== probe artifacts check ==="
for f in /opt/scrp/probe/ort-poetry/analyzer-result.json \
         /opt/scrp/probe/cdxgen-mocha/bom.json \
         /opt/scrp/probe/ort-cfg/poetry.ort.yml \
         /opt/scrp/probe/ort-cfg/mocha.ort.yml; do
  if [ -f "$f" ]; then echo "OK  $f ($(du -h "$f" | cut -f1))"; else echo "MISSING  $f"; fi
done
echo
echo "=== workspace check ==="
ls -d /opt/scrp/workspace/poetry /opt/scrp/workspace/mocha 2>/dev/null || echo "workspace missing"
echo
echo "=== disk ==="
df -h / | tail -1
} > "$OUT" 2>&1
tail -60 "$OUT"
