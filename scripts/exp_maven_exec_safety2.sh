#!/usr/bin/env bash
# cdxgen maven 执行安全决定性实验（3 配置）
# A: 宽松+有mvn   B: E2E同款限制+有mvn   C: E2E同款限制+遮蔽mvn/gradle
set -u
SRC=/opt/scrp/runs/e2e-maven/cache/src
EXP=/opt/scrp/probe/maven-exec-exp
rm -rf "$EXP"; mkdir -p "$EXP/A" "$EXP/B" "$EXP/C"
IMG=ghcr.io/owasp-dep-scan/depscan:latest

E2E_LIMITS=(--memory=1500m --memory-swap=1500m --cpus=1.5 --pids-limit=256
  --security-opt no-new-privileges --cap-drop=ALL
  --tmpfs /tmp:rw,noexec,nosuid,size=268435456 --read-only)

echo "=== A: 宽松 + mvn 在位 ==="
docker run --rm -u root --entrypoint cdxgen \
  -v "$SRC":/src:ro -v "$EXP/A":/out -e HOME=/tmp "$IMG" \
  /src -o /out/bom.json -t maven --no-banner > "$EXP/A.log" 2>&1
echo "A rc=$?"

echo "=== B: E2E 限制 + mvn 在位 ==="
docker run --rm -u root --entrypoint cdxgen "${E2E_LIMITS[@]}" \
  -v "$SRC":/src:ro -v "$EXP/B":/out -e HOME=/tmp "$IMG" \
  /src -o /out/bom.json -t maven --no-banner > "$EXP/B.log" 2>&1
echo "B rc=$?"

echo "=== C: E2E 限制 + mvn/gradle 遮蔽（tmpfs 空 ro 覆盖）==="
docker run --rm -u root --entrypoint cdxgen "${E2E_LIMITS[@]}" \
  --tmpfs /opt/maven:ro --tmpfs /opt/gradle:ro \
  -v "$SRC":/src:ro -v "$EXP/C":/out -e HOME=/tmp "$IMG" \
  /src -o /out/bom.json -t maven --no-banner > "$EXP/C.log" 2>&1
echo "C rc=$?"

python3 - <<'EOF'
import json
def comps(p):
    try:
        d = json.load(open(p))
        return sorted(f"{c.get('name')}@{c.get('version')}" for c in d.get('components') or [])
    except Exception as e:
        return [f"MISSING"]
base = "/opt/scrp/probe/maven-exec-exp"
res = {}
for tag in ("A", "B", "C"):
    res[tag] = comps(f"{base}/{tag}/bom.json")
    print(f"{tag}: {len(res[tag])} comps")
e2e = comps("/opt/scrp/runs/e2e-maven/raw/cdxgen.software/bom.json")
print(f"E2E: {len(e2e)} comps")
for tag in ("A", "B", "C"):
    same = "SAME" if res[tag] == e2e else "DIFF"
    print(f"E2E vs {tag}: {same}")
if res["B"] != res["C"]:
    print("B-only:", sorted(set(res["B"]) - set(res["C"]))[:12])
    print("C-only:", sorted(set(res["C"]) - set(res["B"]))[:12])
EOF
echo "=== C 日志（无 mvn 时 cdxgen 行为）==="
tail -8 "$EXP/C.log"