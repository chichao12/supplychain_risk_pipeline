#!/usr/bin/env bash
set -u
WS=/opt/scrp/workspace
P=/opt/scrp/probe
mkdir -p $P/ort-cfg $P/ort-mocha $P/ort-poetry
chmod -R 777 $P/ort-mocha $P/ort-poetry

cat > $P/ort-cfg/mocha.ort.yml <<'EOF'
analyzer:
  enabled_package_managers: [NPM]
  disabled_package_managers: [GitHubAction, PIP]
  allow_dynamic_versions: true
  skip_excluded: true
excludes:
  paths:
    - pattern: "test/**"
      reason: TEST_OF
      comment: 测试夹具中的附属 package.json 不属于发布组件
EOF

cat > $P/ort-cfg/poetry.ort.yml <<'EOF'
analyzer:
  enabled_package_managers: [Poetry]
  disabled_package_managers: [GitHubAction, PIP, Pipenv, SpdxDocumentFile, Unmanaged]
  allow_dynamic_versions: true
  skip_excluded: true
excludes:
  paths:
    - pattern: "tests/**"
      reason: TEST_OF
      comment: 测试夹具不参与依赖评估
EOF

echo "=== [A] ORT analyze mocha ==="
time docker run --rm --user root -e JAVA_TOOL_OPTIONS="-Xmx1500m" \
  -v $WS:/ws:ro -v $P:/cfg:ro -v $P/ort-mocha:/out \
  ghcr.io/oss-review-toolkit/ort:latest \
  analyze -i /ws/mocha -o /out -f JSON \
  --repository-configuration-file /cfg/ort-cfg/mocha.ort.yml 2>&1 \
  | grep -viE "^(\||/|\\\\|WARNING|Picked|Hoplite|Environment|HOME|JAVA|ANDROID|Looking)" | tail -12

echo "=== [B] ORT analyze poetry ==="
time docker run --rm --user root -e JAVA_TOOL_OPTIONS="-Xmx1500m" \
  -v $WS:/ws:ro -v $P:/cfg:ro -v $P/ort-poetry:/out \
  ghcr.io/oss-review-toolkit/ort:latest \
  analyze -i /ws/poetry -o /out -f JSON \
  --repository-configuration-file /cfg/ort-cfg/poetry.ort.yml 2>&1 \
  | grep -viE "^(\||/|\\\\|WARNING|Picked|Hoplite|Environment|HOME|JAVA|ANDROID|Looking)" | tail -12

ls -la $P/ort-mocha $P/ort-poetry | head -12
