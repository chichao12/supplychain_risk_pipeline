#!/usr/bin/env bash
docker run --rm ghcr.io/oss-review-toolkit/ort:latest analyze --help > /opt/scrp/probe/ort-analyze-help.txt 2>&1
head -80 /opt/scrp/probe/ort-analyze-help.txt
