#!/usr/bin/env bash
# deploy_verify: 服务器端部署校验（依赖安装 + 全模块导入 + CLI 冒烟）
set -u
echo "=== requirements.txt ==="
cat /opt/scrp/app/requirements.txt
echo "=== pip install ==="
pip3 install -q -r /opt/scrp/app/requirements.txt 2>&1 | tail -2 || \
  pip3 install -q --user -r /opt/scrp/app/requirements.txt 2>&1 | tail -2
echo "=== import check ==="
cd /opt/scrp/app
python3 - <<'EOF'
import pipeline.cli
import pipeline.orchestrator
import pipeline.adapters
import pipeline.reporting
import pipeline.compliance
import pipeline.gh
import pipeline.state
import pipeline.models
import pipeline.manifests
import pipeline.staticdeps
print("IMPORT_OK")
EOF
echo "=== cli smoke (help) ==="
python3 -m pipeline assess --help 2>&1 | head -8
echo "=== py version ==="
python3 --version
