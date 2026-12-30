#!/usr/bin/env bash
set -u
RAW=/opt/scrp/probe/ort102-excl
docker run --rm --memory 800m \
  -v "$RAW":/cfg \
  --entrypoint sh ghcr.io/oss-review-toolkit/ort:latest \
  -c "ort -c /cfg/config.yml config 2>&1" | grep -vE "^WARNING|native access|Picked up" | head -40
