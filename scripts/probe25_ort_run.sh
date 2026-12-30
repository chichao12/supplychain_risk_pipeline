#!/usr/bin/env bash
# probe25: ORT 102 真跑 analyze（poetry 源码），完整输出落文件诊断
set -u
SRC=/opt/scrp/runs/e2e-poetry/src
RAW=/opt/scrp/probe/ort102-run
rm -rf "$RAW"; mkdir -p "$RAW"; chmod 777 "$RAW"
cp /opt/scrp/probe/ort102-cfg/config.yml "$RAW/config.yml"
echo "=== 运行中（~2-4 分钟） ==="
docker run --rm --memory 1500m --memory-swap 1800m --cpus 2 --pids-limit 256 \
  -v "$SRC":/in:ro -v "$RAW":/out -v "$RAW":/cfg \
  ghcr.io/oss-review-toolkit/ort:latest \
  -c /cfg/config.yml analyze -i /in -o /out -f JSON \
  > "$RAW/stdout.log" 2> "$RAW/stderr.log"
echo "EXIT=$?"
echo "=== stdout 尾部 ==="
tail -25 "$RAW/stdout.log"
echo "=== 产物 ==="
ls -la "$RAW" | grep -v stdout | grep -v stderr
