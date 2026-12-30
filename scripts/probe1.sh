#!/usr/bin/env bash
# 底座工具能力探测（真实运行，记录输出）
set -u
echo "=== [1] dep-scan image inspection ==="
docker inspect ghcr.io/owasp-dep-scan/depscan:latest \
  --format 'ENTRYPOINT={{json .Config.Entrypoint}} CMD={{json .Config.Cmd}}'
docker run --rm --entrypoint bash ghcr.io/owasp-dep-scan/depscan:latest \
  -c 'ls /usr/local/bin | head -30; echo ---; which depscan vdb osv-scanner cdxgen 2>/dev/null; echo ---; depscan --version 2>&1 | head -5'

echo "=== [2] ORT version ==="
docker run --rm ghcr.io/oss-review-toolkit/ort:latest --version 2>&1 | tail -2
