#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
comps = json.loads(open('/opt/scrp/runs/e2e-maven/normalized/components.json').read())
for k, c in comps.items():
    md = c.get('metadata') or {}
    e = md.get('_error')
    pub = md.get('maven_last_published')
    if e:
        print(f"{c['name']}@{c['version']} -> ERROR src={e.get('source')} reason={e.get('missing_reason')}")
    elif pub:
        print(f"{c['name']}@{c['version']} -> OK published={pub.get('value')}")
EOF
echo "=== 镜像内 mvn/gradle 检查（重试，加超时）==="
timeout 60 docker run --rm --network none --entrypoint /bin/sh ghcr.io/owasp-dep-scan/depscan:latest -c 'command -v mvn || echo NO_MVN; command -v gradle || echo NO_GRADLE' 2>&1 | tail -4