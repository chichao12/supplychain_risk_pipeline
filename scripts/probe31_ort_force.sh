#!/usr/bin/env bash
set -u
docker run --rm --memory 800m ghcr.io/oss-review-toolkit/ort:latest analyze --help 2>&1 | grep -vE "^WARNING|native access" | grep -iE "force|overwrite" || echo "NO_FORCE_FLAG_IN_ANALYZE"
