#!/usr/bin/env bash
# 探查 dep-scan v7 的免 VDB 运行模式（在线 OSV / 轻量 VDB）
set -u
LIM="--memory=1500m --memory-swap=1800m --cpus=1 --pids-limit=128"
IMG=ghcr.io/owasp-dep-scan/depscan:latest
echo "=== scan --help (vdb/osv/offline 相关) ==="
docker run --rm $LIM $IMG depscan scan --help 2>&1 | grep -iE "osv|vdb|offline|online|remote" 
echo "=== vdb 子命令帮助 ==="
docker run --rm $LIM $IMG depscan vdb --help 2>&1 | head -40
echo "=== 相关环境变量 ==="
docker run --rm $LIM --entrypoint sh $IMG -c 'env | grep -iE "vdb|osv"' 2>&1 | head -20
