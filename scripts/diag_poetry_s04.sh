#!/usr/bin/env bash
set -u
RUN=/opt/scrp/runs/e2e-poetry
echo "=== s04 日志尾部 ==="
tail -30 "$RUN/logs/s04_dependencies.log" 2>/dev/null || echo NO_LOG
echo "=== 最近退出的 ort 容器 ==="
docker ps -a --filter "ancestor=ghcr.io/oss-review-toolkit/ort:latest" --format '{{.ID}} {{.Status}}' | head -3
CID=$(docker ps -a --filter "ancestor=ghcr.io/oss-review-toolkit/ort:latest" --format '{{.ID}}' | head -1)
[ -n "$CID" ] && docker inspect "$CID" --format 'ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}}'
echo "=== 内核 OOM 记录（近 10 条） ==="
dmesg 2>/dev/null | grep -iE "oom|killed process" | tail -10 || journalctl -k --since "30 min ago" 2>/dev/null | grep -iE "oom|killed" | tail -10 || echo NO_DMESG_ACCESS
echo "=== 内存现状 ==="
free -m | head -2
