#!/usr/bin/env bash
# E2E maven 启动器：preflight 校验后 nohup 启动（服务器断连不杀流水线）
set -u
cd /opt/scrp/app
echo "=== preflight: pipeline import (maven path) ==="
python3 -c "from pipeline.adapters.cdxgen import CdxgenAdapter
from pipeline.manifests import read_pom_xml, detect_ecosystems
from pipeline.gh import MavenCentralClient
from pipeline.orchestrator import Orchestrator
CdxgenAdapter(target='maven')
print('PREFLIGHT_IMPORT_OK')" || { echo PREFLIGHT_FAIL; exit 1; }
echo "=== VDB ==="
ls -la /mnt/volume_DATA/scrp/vdb/data.vdb7 2>/dev/null || { echo VDB_MISSING; exit 1; }
echo "=== 相关 docker 镜像 ==="
docker images --format '{{.Repository}}:{{.Tag}}' | grep -iE 'depscan|gitleaks|cloc|ort' || true
echo "=== launch (nohup) ==="
rm -f /opt/scrp/logs/e2e-maven.done
cd /opt/scrp
nohup bash /opt/scrp/e2e_maven.sh > /opt/scrp/logs/e2e-maven.out 2>&1 &
echo "LAUNCHED_PID=$!"
