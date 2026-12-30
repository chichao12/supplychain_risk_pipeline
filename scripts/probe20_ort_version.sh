#!/usr/bin/env bash
# ORT 镜像现状探针：版本 + analyze CLI 选项
set -u
echo "=== ORT 镜像 digest ==="
docker images --digests ghcr.io/oss-review-toolkit/ort:latest --format '{{.ID}} {{.Digest}} {{.CreatedAt}}'
echo "=== ORT 版本 ==="
docker run --rm --memory 1500m ghcr.io/oss-review-toolkit/ort:latest --version 2>&1 | tail -3
echo "=== analyze CLI 选项（找 analyzer 相关） ==="
docker run --rm --memory 1500m ghcr.io/oss-review-toolkit/ort:latest analyze --help 2>&1 | grep -iE "analyzer|package-manager|configuration" | head -20
