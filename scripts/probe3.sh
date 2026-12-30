#!/usr/bin/env bash
set -u
WS=/opt/scrp/workspace
P=/opt/scrp/probe
mkdir -p $P/ort-mocha $P/ort-poetry $P/depscan-mocha
cd $P

echo "=== [A] ORT analyze mocha (NPM, package-lock.json) ==="
time docker run --rm -e JAVA_TOOL_OPTIONS="-Xmx1500m" \
  -v $WS:/ws:ro -v $P/ort-mocha:/out \
  ghcr.io/oss-review-toolkit/ort:latest \
  analyze -i /ws/mocha -o /out --package-type NPM -f JSON 2>&1 | tail -15

echo "=== [B] ORT analyze poetry (Poetry, poetry.lock) ==="
time docker run --rm -e JAVA_TOOL_OPTIONS="-Xmx1500m" \
  -v $WS:/ws:ro -v $P/ort-poetry:/out \
  ghcr.io/oss-review-toolkit/ort:latest \
  analyze -i /ws/poetry -o /out --package-type Poetry -f JSON 2>&1 | tail -15

ls -la $P/ort-mocha $P/ort-poetry
