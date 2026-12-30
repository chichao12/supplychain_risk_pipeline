#!/usr/bin/env bash
# probe42: 当前镜像 digest（A1 锁定基线）+ VDB 目录实况（A2 新鲜度）+ vulnerability-db 最新 release
set -u
echo "=== 1) 使用中镜像的 RepoDigests ==="
for img in ghcr.io/owasp-dep-scan/depscan:latest ghcr.io/oss-review-toolkit/ort:latest zricethezav/gitleaks:latest; do
  d=$(docker image inspect --format '{{index .RepoDigests 0}}' "$img" 2>/dev/null || echo "NOT_PULLED")
  created=$(docker image inspect --format '{{.Created}}' "$img" 2>/dev/null || echo "-")
  echo "$img -> $d (created=$created)"
done

echo
echo "=== 2) VDB 目录实况 ==="
ls -la /mnt/volume_DATA/scrp/vdb/ 2>/dev/null
stat -c '%y %n' /mnt/volume_DATA/scrp/vdb/data.vdb7 2>/dev/null

echo
echo "=== 3) AppThreat/vulnerability-db 最新 release（当前数据前沿）==="
curl -s https://api.github.com/repos/AppThreat/vulnerability-db/releases/latest | python3 -c "import json,sys; d=json.load(sys.stdin); print('tag:', d.get('tag_name'), '| published:', d.get('published_at'))"

echo
echo "=== 4) VDB 内部元数据尝试（depscan 容器只读检查 VDB 版本表）==="
docker run --rm -v /mnt/volume_DATA/scrp/vdb:/vdb:ro --entrypoint /bin/sh ghcr.io/owasp-dep-scan/depscan:latest -c 'ls -la /vdb/ 2>/dev/null | head -8' 2>&1 | tail -6
