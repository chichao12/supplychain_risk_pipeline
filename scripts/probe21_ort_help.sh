#!/usr/bin/env bash
set -u
docker run --rm --memory 1500m ghcr.io/oss-review-toolkit/ort:latest analyze --help 2>&1 | grep -vE "^WARNING|native access" | head -60
