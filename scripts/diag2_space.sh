#!/usr/bin/env bash
# 诊断：dep-scan 失败原因 + 磁盘占用全景（为 VDB 找新家）
set -u
echo "=== scan.log (dep-scan 实际报错) ==="
cat /opt/scrp/probe/dep-scan-mocha/scan.log 2>/dev/null
echo "=== vdb staging 残留 ==="
du -sh /mnt/volume_DATA/scrp/vdb/.incoming-* 2>/dev/null
du -sh /mnt/volume_DATA/scrp/vdb/.incoming-*/* 2>/dev/null | sort -rh | head -12
echo "=== 磁盘 ==="
df -h / /mnt/volume_DATA | tail -2
echo "=== docker 空间占用 ==="
docker system df 2>/dev/null
echo "=== /opt/scrp 各目录 ==="
du -xsh /opt/scrp/* 2>/dev/null | sort -rh
echo "=== root 盘主要占用方 ==="
du -xsh /var/lib/docker /opt /root /home /var/log /usr /tmp /srv 2>/dev/null | sort -rh
