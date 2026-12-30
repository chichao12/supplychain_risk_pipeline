#!/usr/bin/env bash
# 核查 .env 中 GITHUB_TOKEN 是否生效（只看限额，绝不打印 token 本身）
cd /opt/scrp/app || exit 1
set -a; [ -f .env ] && . ./.env; set +a
python3 - <<'EOF'
import os, requests
tok = os.environ.get("GITHUB_TOKEN")
print("token loaded:", bool(tok), "(prefix:", (tok or "")[:12] + "...)" if tok else "n/a)")
h = {"Authorization": f"token {tok}"} if tok else {}
r = requests.get("https://api.github.com/rate_limit", headers=h, timeout=30)
core = r.json()["resources"]["core"]
print("GitHub core limit:", core["limit"], "remaining:", core["remaining"])
EOF
