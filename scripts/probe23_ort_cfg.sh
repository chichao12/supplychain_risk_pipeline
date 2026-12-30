#!/usr/bin/env bash
# probe23: ORT 102 全局配置格式验证（--dry-run 秒级，不真跑分析）
set -u
SRC=/opt/scrp/runs/e2e-poetry/src
RAW=/opt/scrp/probe/ort102-cfg
rm -rf "$RAW"; mkdir -p "$RAW"; chmod 777 "$RAW"
cat > "$RAW/config.yml" <<'EOF'
ort:
  analyzer:
    enabled_package_managers: [Poetry]
    allow_dynamic_versions: false
    skip_excluded: true
EOF
chmod 644 "$RAW/config.yml"
echo "=== dry-run with global -c config ==="
docker run --rm --memory 1500m \
  -v "$SRC":/in:ro -v "$RAW":/cfg \
  ghcr.io/oss-review-toolkit/ort:latest \
  -c /cfg/config.yml analyze -i /in --dry-run 2>&1 | grep -vE "^WARNING|native access" | tail -15
