#!/usr/bin/env bash
# probe15: 磁盘满恢复 + 找出增长来源
set -u
echo "=== remove broken container ==="
docker rm -f 5c3bd2991756a16441e70d379961fb694f59957637fdf833fd7e636c11a58d5c 2>&1 || true
docker ps -a 2>&1 | head -5
echo
echo "=== root usage by top-level dir (excluding mounts) ==="
du -x -d1 -h / 2>/dev/null | sort -rh | head -12
echo
echo "=== /var top ==="
du -x -d1 -h /var 2>/dev/null | sort -rh | head -8
echo
echo "=== docker info data-root ==="
docker info 2>/dev/null | grep -E 'Docker Root Dir|Storage Driver' || true
echo
echo "=== overlay2 size if exists ==="
du -sh /var/lib/docker/overlay2 2>/dev/null || echo "no overlay2 dir on /"
echo
echo "=== journal usage ==="
journalctl --disk-usage 2>/dev/null || true
echo
echo "=== /mnt volume ==="
df -h /mnt/* 2>/dev/null
ls /mnt/volume_DATA/ 2>/dev/null | head
