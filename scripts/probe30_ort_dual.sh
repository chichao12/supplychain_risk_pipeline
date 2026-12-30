#!/usr/bin/env bash
# probe30: ORT 102 双配置验证（全局 -c + repository excludes）
set -u
SRC=/opt/scrp/runs/e2e-poetry/cache/src
RAW=/opt/scrp/probe/ort102-dual
rm -rf "$RAW"; mkdir -p "$RAW"; chmod 777 "$RAW"
cat > "$RAW/global.yml" <<'EOF'
ort:
  analyzer:
    enabled_package_managers: [Poetry]
    allow_dynamic_versions: false
    skip_excluded: true
EOF
cat > "$RAW/repo.yml" <<'EOF'
---
excludes:
  paths:
    - pattern: "tests/**"
      reason: "TEST_OF"
    - pattern: "examples/**"
      reason: "EXAMPLE_OF"
EOF
docker run --rm --memory 1500m --memory-swap 1800m --cpus 2 --pids-limit 256 \
  -v "$SRC":/in:ro -v "$RAW":/out -v "$RAW":/cfg \
  ghcr.io/oss-review-toolkit/ort:latest \
  -c /cfg/global.yml analyze -i /in -o /out -f JSON \
  --repository-configuration-file /cfg/repo.yml \
  > "$RAW/stdout.log" 2> "$RAW/stderr.log"
echo "EXIT=$?"
grep -E "Found .* project|Unresolved issues|took" "$RAW/stdout.log" | tail -4
grep -c "tests/fixtures" "$RAW/stdout.log" | xargs echo "fixtures 错误行数:"
ls -la "$RAW/analyzer-result.json" 2>/dev/null || echo NO_RESULT
