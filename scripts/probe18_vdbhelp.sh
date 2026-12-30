#!/usr/bin/env bash
set -u
LIM="--memory=1500m --memory-swap=1800m --cpus=1 --pids-limit=128"
IMG=ghcr.io/owasp-dep-scan/depscan:latest
docker run --rm $LIM $IMG depscan vdb download --help 2>&1 | head -50
