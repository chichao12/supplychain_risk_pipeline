#!/usr/bin/env bash
set -u
WS=/opt/scrp/workspace
P=/opt/scrp/probe
echo "=== mocha dry-run ==="
docker run --rm -e JAVA_TOOL_OPTIONS="-Xmx1500m" -v $WS:/ws:ro \
  ghcr.io/oss-review-toolkit/ort:latest analyze -i /ws/mocha --dry-run 2>&1 | grep -vE "^(WARNING|\||/|\\\\)" | tail -12
echo "=== poetry dry-run ==="
docker run --rm -e JAVA_TOOL_OPTIONS="-Xmx1500m" -v $WS:/ws:ro \
  ghcr.io/oss-review-toolkit/ort:latest analyze -i /ws/poetry --dry-run 2>&1 | grep -vE "^(WARNING|\||/|\\\\)" | tail -12
