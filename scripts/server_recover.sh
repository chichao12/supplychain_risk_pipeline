#!/usr/bin/env bash
# 服务器恢复后一键执行：状态检查 + 代码重同步(由本地 scp 完成) 后运行本脚本
# 用法: scp scripts/server_recover.sh cve-lab:/opt/scrp/ && ssh cve-lab 'bash /opt/scrp/server_recover.sh'
set -u
echo "=== host status ==="
uptime
free -m | head -2
df -h / /mnt/volume_DATA 2>/dev/null | tail -3

echo "=== leftover containers ==="
docker ps -a --format '{{.Names}} {{.Status}} {{.Image}}'

echo "=== dep-scan state ==="
ls -la /opt/scrp/probe/dep-scan-mocha/ 2>/dev/null
cat /opt/scrp/probe/dep-scan-mocha/done.marker 2>/dev/null || echo "NO_MARKER"
tail -8 /opt/scrp/logs/depscan-mocha.log 2>/dev/null
echo "--- vdb size on data disk ---"
du -sh /mnt/volume_DATA/scrp/vdb 2>/dev/null

echo "=== verify resynced files (fresh timestamps expected) ==="
ls -l --time-style=+%F_%T /opt/scrp/app/pipeline/compliance.py /opt/scrp/app/pipeline/models.py \
  /opt/scrp/app/pipeline/gh.py /opt/scrp/app/pipeline/adapters/ort_analyzer.py \
  /opt/scrp/app/pipeline/adapters/depscan.py /opt/scrp/app/config/rules.yaml

echo "=== import check after resync ==="
cd /opt/scrp/app && python3 - <<'EOF'
import pipeline.cli, pipeline.orchestrator, pipeline.compliance, pipeline.models
import pipeline.adapters.depscan, pipeline.adapters.ort_analyzer
print("RESYNC_IMPORT_OK")
EOF
