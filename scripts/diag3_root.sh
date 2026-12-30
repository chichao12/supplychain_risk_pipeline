#!/usr/bin/env bash
# 清数据盘 staging（失败残留，安全）+ 深挖 root 盘可清理空间
set -u
echo "=== cleanup data-disk staging ==="
rm -rf /mnt/volume_DATA/scrp/vdb/.incoming-vdb-*
df -h /mnt/volume_DATA | tail -1

echo "=== docker real root ==="
docker info 2>/dev/null | grep -iE "root dir|storage driver"
echo "=== /var/lib breakdown ==="
du -xsh /var/lib/* 2>/dev/null | sort -rh | head -10
echo "=== /root breakdown ==="
du -xsh /root/* /root/.[!.]* 2>/dev/null | sort -rh | head -15
echo "=== /snap /boot ==="
du -xsh /snap /boot 2>/dev/null
echo "=== /tmp breakdown (739M) ==="
du -xsh /tmp/* 2>/dev/null | sort -rh | head -8
