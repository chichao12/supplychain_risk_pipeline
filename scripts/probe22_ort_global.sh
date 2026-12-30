#!/usr/bin/env bash
set -u
echo "=== ort 顶层 help ==="
docker run --rm --memory 1500m ghcr.io/oss-review-toolkit/ort:latest --help 2>&1 | grep -vE "^WARNING|native access" | head -40
echo "=== 容器内默认配置目录 ==="
docker run --rm --entrypoint sh ghcr.io/oss-review-toolkit/ort:latest -c 'ls -la /home/ort/.ort/config/ 2>/dev/null; ls /home/ort/.ort/ 2>/dev/null' 2>&1 | grep -vE "^WARNING|native access"
