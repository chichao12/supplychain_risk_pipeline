#!/usr/bin/env bash
# 部署代码到 cve-lab 服务器（本地开发 -> 服务器执行）
set -e
cd "$(dirname "$0")"
rsync -az --delete \
  --exclude 'runs/' --exclude '__pycache__/' --exclude '*.pyc' --exclude '.git/' \
  ./ cve-lab:/opt/scrp/app/
ssh cve-lab 'cd /opt/scrp/app && pip3 install -q -r requirements.txt 2>/dev/null || pip3 install -q --user -r requirements.txt'
echo "deployed to cve-lab:/opt/scrp/app"
