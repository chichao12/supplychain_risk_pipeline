#!/usr/bin/env bash
# 诊断：数据盘占用 + dep-scan 空跑原因
set -u
echo "=== data disk top-level usage ==="
du -sh /mnt/volume_DATA/scrp/* 2>/dev/null | sort -rh | head -10
echo "=== data disk other dirs (non-scrp) ==="
du -sh /mnt/volume_DATA/* 2>/dev/null | sort -rh | head -10
echo "=== vdb contents ==="
ls -la /mnt/volume_DATA/scrp/vdb/ | head -15
echo "=== probe12.sh (what command was run) ==="
cat /opt/scrp/probe12.sh 2>/dev/null || ls /opt/scrp/*.sh
echo "=== depscan log: first 15 lines (command echo) ==="
head -15 /opt/scrp/logs/depscan-mocha.log 2>/dev/null
echo "=== depscan log: Reports/output lines ==="
grep -inE "report|output|\.json|error|warn" /opt/scrp/logs/depscan-mocha.log 2>/dev/null | head -20
echo "=== probe15.sh (latest probe?) ==="
ls -la /opt/scrp/probe*.sh 2>/dev/null
