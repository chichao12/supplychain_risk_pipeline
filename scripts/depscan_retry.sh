#!/usr/bin/env bash
# 清理 dep-scan 失败暂存 + 修输出目录权限 + 重跑 probe12
set -u
echo "=== before ==="
df -h /mnt/volume_DATA | tail -1
du -sh /mnt/volume_DATA/scrp/vdb 2>/dev/null

# 1) 清掉 ENOSPC 失败留下的暂存目录（非成功 VDB，安全删除）
rm -rf /mnt/volume_DATA/scrp/vdb/.incoming-vdb-*

# 2) 输出目录给容器内 uid 1000 写权限（上次漏了这一步 → manifest 写入 Permission denied）
chmod 777 /opt/scrp/probe/dep-scan-mocha

echo "=== after cleanup ==="
df -h /mnt/volume_DATA | tail -1

# 3) 重跑（probe12 内部会 rm marker、nohup 后台执行）
bash /opt/scrp/probe12.sh
sleep 5
echo "=== launched; log head ==="
head -5 /opt/scrp/logs/depscan-mocha.log
