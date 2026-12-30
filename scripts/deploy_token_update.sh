#!/usr/bin/env bash
# 部署 .env 加载改动 + 验证 token 生效（在服务器执行）
# 用法: bash deploy_token_update.sh <真实volume_id>（脚本本身只含 volume_DATA 占位）
set -eu
NEW_VOL=${1:?usage: deploy_token_update.sh <volume_id>}
cd /opt/scrp/app
tar xzf /tmp/scrp-e2e-update.tgz
sed -i "s|volume_DATA|${NEW_VOL}|g" scripts/e2e_maven.sh scripts/e2e_mocha.sh scripts/e2e_poetry.sh
chmod +x scripts/e2e_maven.sh scripts/e2e_mocha.sh scripts/e2e_poetry.sh scripts/check_token.sh
echo "--- volume_DATA residue (expect 0 each) ---"
grep -c volume_DATA scripts/e2e_maven.sh scripts/e2e_mocha.sh scripts/e2e_poetry.sh || true
echo "--- .env load lines ---"
grep -n "set -a; \[ -f .env \]" scripts/e2e_maven.sh scripts/e2e_mocha.sh scripts/e2e_poetry.sh
echo "--- token effect check ---"
bash scripts/check_token.sh
