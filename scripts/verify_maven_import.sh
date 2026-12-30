#!/usr/bin/env bash
# 验证 maven 代码在服务器上可导入 + 关键行为
set -u
cd /opt/scrp/app
python3 - <<'EOF'
from pipeline.manifests import read_pom_xml, detect_ecosystems, detect_unsupported
from pipeline.adapters.cdxgen import CdxgenAdapter, _TARGETS
from pipeline.gh import MavenCentralClient, NpmClient, PyPIClient
from pipeline.orchestrator import Orchestrator
CdxgenAdapter(target='maven'); CdxgenAdapter(target='npm')
try:
    CdxgenAdapter(target='gradle')
    print('ERR: gradle target should be rejected')
except ValueError:
    pass
print('MAVEN_IMPORT_OK targets:', sorted(_TARGETS))
EOF
