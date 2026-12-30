#!/usr/bin/env bash
# probe25b: ORT 102 真跑 analyze（正确的 cache/src 路径）
set -u
SRC=/opt/scrp/runs/e2e-poetry/cache/src
RAW=/opt/scrp/probe/ort102-run
rm -rf "$RAW"; mkdir -p "$RAW"; chmod 777 "$RAW"
cp /opt/scrp/probe/ort102-cfg/config.yml "$RAW/config.yml"
echo "=== src 定义文件 ==="
ls "$SRC/poetry.lock" "$SRC/pyproject.toml" 2>&1
echo "=== 运行中 ==="
docker run --rm --memory 1500m --memory-swap 1800m --cpus 2 --pids-limit 256 \
  -v "$SRC":/in:ro -v "$RAW":/out -v "$RAW":/cfg \
  ghcr.io/oss-review-toolkit/ort:latest \
  -c /cfg/config.yml analyze -i /in -o /out -f JSON \
  > "$RAW/stdout.log" 2> "$RAW/stderr.log"
echo "EXIT=$?"
echo "=== stdout 尾部 ==="
tail -20 "$RAW/stdout.log"
echo "=== stderr 尾部 ==="
tail -10 "$RAW/stderr.log"
