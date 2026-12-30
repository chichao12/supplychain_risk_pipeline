#!/usr/bin/env bash
# 追查三件事：run 内部日志完整性 / solrsearch 直查 / dep_type 分类 / 镜像内是否有 mvn
set -u
RUN=/opt/scrp/runs/e2e-maven
echo "=== run/logs 阶段日志（stdout 静默是否正常）==="
ls -la "$RUN/logs/" 2>/dev/null | head -15
echo
echo "=== components.json 的 dep_type 与 metadata 键（pom 分类是否生效）==="
python3 - <<EOF
import json, pathlib
norm = pathlib.Path("$RUN/normalized")
comps = json.loads((norm/"components.json").read_text(encoding="utf-8"))
for k, c in list(comps.items()):
    md = c.get('metadata') or {}
    keys = sorted(md.keys())
    print(f"{c.get('name')}@{c.get('version')} dep_type={c.get('dep_type')} md_keys={keys}")
EOF
echo
echo "=== solrsearch 直查 gson 2.10.1（复现客户端 URL）==="
curl -s "https://search.maven.org/solrsearch/select?q=g:com.google.code.gson+AND+a:gson+AND+v:2.10.1&rows=1&wt=json" | head -c 400; echo
echo "--- 对照：protobuf-java 4.0.0-rc-2 ---"
curl -s "https://search.maven.org/solrsearch/select?q=g:com.google.protobuf+AND+a:protobuf-java+AND+v:4.0.0-rc-2&rows=1&wt=json" | head -c 300; echo
echo
echo "=== depscan 镜像内是否有 mvn/gradle（执行安全验证）==="
docker run --rm --network none --entrypoint sh ghcr.io/owasp-dep-scan/depscan:latest -c 'which mvn gradle 2>/dev/null; echo "mvn/gradle lookup rc=$?"' 2>&1 | tail -3