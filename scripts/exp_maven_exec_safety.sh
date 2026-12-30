#!/usr/bin/env bash
# cdxgen maven 模式执行安全实验：mvn 存在 vs PATH 无 mvn，比较 BOM
set -u
SRC=$(python3 -c "import json; print(json.load(open('/opt/scrp/runs/e2e-maven/normalized/software.json'))['source_dir'])")
echo "SRC=$SRC"
EXP=/opt/scrp/probe/maven-exec-exp
rm -rf "$EXP"; mkdir -p "$EXP/with_mvn" "$EXP/no_mvn" "$EXP/mvn_jail"

echo "=== 实验 A：原镜像（含 mvn）跑 cdxgen -t maven ==="
docker run --rm --entrypoint cdxgen \
  -v "$SRC":/src:ro -v "$EXP/with_mvn":/out \
  -e HOME=/tmp ghcr.io/owasp-dep-scan/depscan:latest \
  /src -o /out/bom.json -t maven --no-banner > "$EXP/with_mvn.log" 2>&1
echo "A rc=$? bom=$(stat -c%s "$EXP/with_mvn/bom.json" 2>/dev/null)"

echo "=== 实验 B：jail 目录放假 mvn（记录调用即失败）→ 检测任何 mvn 执行尝试 ==="
# 直接方案：PATH 里前置一个哨兵目录。cdxgen 用绝对路径 /opt/maven/.../mvn 的话 PATH 无效，
# 所以同时把真 mvn 改名（镜像层不可变 → 用 mount 覆盖：tmpfs 挂到 /opt/maven）
docker run --rm --entrypoint cdxgen \
  -v "$SRC":/src:ro -v "$EXP/no_mvn":/out \
  --tmpfs /opt/maven:ro --tmpfs /opt/gradle:ro \
  -e HOME=/tmp ghcr.io/owasp-dep-scan/depscan:latest \
  /src -o /out/bom.json -t maven --no-banner > "$EXP/no_mvn.log" 2>&1
echo "B rc=$? bom=$(stat -c%s "$EXP/no_mvn/bom.json" 2>/dev/null)"

echo "=== BOM 组件对照 ==="
python3 - <<EOF
import json
def comps(p):
    try:
        d = json.load(open(p))
        return sorted(f"{c.get('name')}@{c.get('version')}" for c in d.get('components') or [])
    except Exception as e:
        return [f"PARSE_FAIL:{e}"]
a = comps("$EXP/with_mvn/bom.json")
b = comps("$EXP/no_mvn/bom.json")
print(f"A(with mvn): {len(a)} comps")
print(f"B(no mvn):   {len(b)} comps")
print("IDENTICAL" if a == b else "DIFFERENT")
if a != b:
    print("only-in-A:", sorted(set(a)-set(b))[:10])
    print("only-in-B:", sorted(set(b)-set(a))[:10])
# 与 E2E 产物对照
e = comps("/opt/scrp/runs/e2e-maven/raw/cdxgen.software/bom.json")
print(f"E2E bom:     {len(e)} comps")
print("E2E==A" if e == a else "E2E!=A")
EOF
echo "=== A 日志里有无 mvn 迹象 ==="
grep -iE 'mvn|maven.*(tree|exec)|dependency:tree' "$EXP/with_mvn.log" | head -5
echo "=== with_mvn 目录有无 .m2 / 树输出文件 ==="
ls -la "$EXP/with_mvn/"