#!/usr/bin/env bash
P=/opt/scrp/probe
echo "=== mocha issues ==="
jq '.analyzer.result.issues' $P/ort-mocha/analyzer-result.json | head -40
echo "=== mocha dependency_graphs ==="
jq '.analyzer.result.dependency_graphs' $P/ort-mocha/analyzer-result.json | head -20
