#!/usr/bin/env bash
echo "=== depscan v7 help ==="
docker run --rm --entrypoint bash ghcr.io/owasp-dep-scan/depscan:latest -c 'depscan scan --help 2>&1 | head -60'
echo
echo "=== ort analyze help (关键参数) ==="
docker run --rm ghcr.io/oss-review-toolkit/ort:latest analyze --help 2>&1 | grep -E "^  -|Usage" | head -30
