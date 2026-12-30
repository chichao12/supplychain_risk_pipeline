#!/usr/bin/env bash
set -u
SRC=/opt/scrp/runs/e2e-poetry/src
echo "=== src 根目录 ==="
ls -la "$SRC" 2>/dev/null | head -20 || echo "SRC_MISSING"
echo "=== 定义文件检查 ==="
ls "$SRC/poetry.lock" "$SRC/pyproject.toml" 2>&1
echo "=== analyzer-result.json ==="
cat /opt/scrp/probe/ort102-run/analyzer-result.json
