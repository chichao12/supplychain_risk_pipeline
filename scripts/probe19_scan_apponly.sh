#!/usr/bin/env bash
# probe19: app-only VDB 就绪后的 dep-scan 独立扫描（mocha BOM）——验证输出结构供适配器核对
set -u
P=/opt/scrp/probe
M=$P/dep-scan-mocha
VDB=/mnt/volume_DATA/scrp/vdb
LIM="--memory=2000m --memory-swap=3000m --cpus=1.5 --pids-limit=512"
IMG=ghcr.io/owasp-dep-scan/depscan:latest
mkdir -p $M && chmod 777 $M $VDB
rm -f $M/depscan-*.json $M/done.marker $M/scan.log
echo "=== scan start $(date -u +%FT%TZ) ==="
docker run --rm $LIM \
  -v $P/cdxgen-mocha:/in:ro -v $M:/out -v $VDB:/home/owasp/.local/share/vdb \
  $IMG depscan scan /in/bom.json --target-kind bom --no-banner --format json \
  --vdb-flavor app-only -o /out > $M/scan.log 2>&1
RC=$?
echo $RC > $M/done.marker
echo "=== exit=$RC $(date -u +%FT%TZ) ==="
tail -6 $M/scan.log
echo "=== outputs ==="
ls -la $M/
echo "=== disk ==="
df -h /mnt/volume_DATA | tail -1
