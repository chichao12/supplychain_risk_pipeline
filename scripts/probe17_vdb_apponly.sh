#!/usr/bin/env bash
# probe17 v2: 下载 app-only VDB（正确旗标 --flavor）+ 尺寸确认
set -u
VDB=/mnt/volume_DATA/scrp/vdb
LIM="--memory=2000m --memory-swap=3000m --cpus=1.5 --pids-limit=512"
IMG=ghcr.io/owasp-dep-scan/depscan:latest
mkdir -p $VDB && chmod 777 $VDB
echo "=== download app-only ==="
docker run --rm $LIM -v $VDB:/home/owasp/.local/share/vdb \
  $IMG depscan vdb download --flavor app-only 2>&1 | tail -15
echo "=== vdb info (after) ==="
docker run --rm $LIM -v $VDB:/home/owasp/.local/share/vdb $IMG depscan vdb info 2>&1 | head -25
echo "=== size ==="
du -sh $VDB/* $VDB/.incoming-* 2>/dev/null
df -h /mnt/volume_DATA | tail -1
