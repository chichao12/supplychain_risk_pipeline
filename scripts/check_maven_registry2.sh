#!/usr/bin/env bash
set -u
python3 - <<'EOF'
import json
comps = json.loads(open('/opt/scrp/runs/e2e-maven/normalized/components.json').read())
for k, c in comps.items():
    md = c.get('metadata') or {}
    pub = md.get('maven_last_published')
    err = md.get('_error')
    if pub:
        v = pub.get('value') if isinstance(pub, dict) else pub
        print(f"OK   {c['name']}@{c['version']} published={v}")
    elif err:
        print(f"ERR  {c['name']}@{c['version']} src={err.get('source')} reason={err.get('missing_reason')}")
    else:
        print(f"ODD  {c['name']}@{c['version']} md_keys={sorted(md.keys())}")
EOF