#!/usr/bin/env bash
# probe27: ORT 102 配置含 excludes 验证（tests/** 排除后应 exit=0）
set -u
SRC=/opt/scrp/runs/e2e-poetry/cache/src
RAW=/opt/scrp/probe/ort102-excl
rm -rf "$RAW"; mkdir -p "$RAW"; chmod 777 "$RAW"
cat > "$RAW/config.yml" <<'EOF'
ort:
  analyzer:
    enabled_package_managers: [Poetry]
    allow_dynamic_versions: false
    skip_excluded: true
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
  -c /cfg/config.yml analyze -i /in -o /out -f JSON \
  > "$RAW/stdout.log" 2> "$RAW/stderr.log"
echo "EXIT=$?"
grep -E "Found .* project|Unresolved issues|took" "$RAW/stdout.log" | tail -5
ls -la "$RAW/analyzer-result.json" 2>/dev/null || echo NO_RESULT
