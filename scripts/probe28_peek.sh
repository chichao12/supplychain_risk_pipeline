#!/usr/bin/env bash
set -u
LOG=/opt/scrp/probe/ort102-excl/stdout.log
echo "=== ERROR 行 ==="
grep -E "ERROR|failed to resolve" "$LOG" | head -10
echo "=== Excluded 相关 ==="
grep -iE "exclud" "$LOG" | head -10
