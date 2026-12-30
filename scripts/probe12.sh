#!/usr/bin/env bash
# probe12 v2: dep-scan v7 扫描 cdxgen mocha BOM（后台 + VDB 持久化到数据盘）
set -u
P=/opt/scrp/probe
M=$P/dep-scan-mocha
VDB=/mnt/volume_DATA/scrp/vdb
LIM="--memory=2000m --memory-swap=3000m --cpus=1.5 --pids-limit=512"
mkdir -p $M /opt/scrp/logs $VDB
chmod 777 $VDB   # 容器内 owasp 用户(uid 1000)需要写权限
rm -f $M/done.marker

nohup bash -c "
docker run --rm $LIM \
  -v $P/cdxgen-mocha:/in:ro -v $M:/out -v $VDB:/home/owasp/.local/share/vdb \
  ghcr.io/owasp-dep-scan/depscan:latest \
  depscan scan /in/bom.json --target-kind bom --no-banner --format json -o /out \
  > /opt/scrp/logs/depscan-mocha.log 2>&1
echo \$? > $M/done.marker
echo \"$(date -u +%FT%TZ) depscan finished\" >> /opt/scrp/logs/depscan-mocha.log
" > /dev/null 2>&1 &
echo "depscan launched bg pid=$! (vdb persisted at $VDB)"
