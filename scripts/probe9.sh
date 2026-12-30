#!/usr/bin/env bash
set -u
WS=/opt/scrp/workspace
P=/opt/scrp/probe
mkdir -p $P/cdxgen-mocha $P/cdxgen-poetry
chmod -R 777 $P/cdxgen-mocha $P/cdxgen-poetry

echo "=== cdxgen 版本 ==="
docker run --rm --entrypoint cdxgen ghcr.io/owasp-dep-scan/depscan:latest --version 2>&1 | head -3

echo "=== cdxgen 静态解析 mocha（只读源码挂载）==="
time docker run --rm -v $WS:/ws:ro -v $P/cdxgen-mocha:/out \
  --entrypoint cdxgen ghcr.io/owasp-dep-scan/depscan:latest \
  /ws/mocha -o /out/bom.json -t npm --no-banner 2>&1 | tail -8
ls -la $P/cdxgen-mocha/

echo "=== cdxgen 静态解析 poetry（python 生态）==="
time docker run --rm -v $WS:/ws:ro -v $P/cdxgen-poetry:/out \
  --entrypoint cdxgen ghcr.io/owasp-dep-scan/depscan:latest \
  /ws/poetry -o /out/bom.json -t python --no-banner 2>&1 | tail -8
ls -la $P/cdxgen-poetry/
