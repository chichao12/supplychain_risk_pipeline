#!/usr/bin/env bash
# probe24: ScanCode.io 可用性验证（仅验证，不接入流水线）
# 轻量路径：pip download 验证 PyPI 可得 + 镜像清单大小（不拉镜像，避免与 E2E 抢盘）
set -u
echo "=== PyPI 最新版 ==="
python3 -m pip index versions scancodeio 2>/dev/null | head -3 || \
  python3 -m pip download --no-deps -d /tmp/scio scancodeio 2>&1 | grep -E "Saved|Downloading|error" | head -3
echo "=== Docker 镜像 manifest（不下载） ==="
docker manifest inspect ghcr.io/aboutcode-org/scancode.io:latest 2>/dev/null | \
  python3 -c "import json,sys; d=json.load(sys.stdin); print('arch:', [m['platform']['architecture'] for m in d.get('manifests',[])])" || echo "manifest 检查失败（镜像名或网络）"
echo "=== CLI 无容器可用的 scancode 工具链 ==="
which scancode 2>/dev/null && scancode --version 2>/dev/null | head -1 || echo "scancode CLI 未安装（预期，仅记录）"
