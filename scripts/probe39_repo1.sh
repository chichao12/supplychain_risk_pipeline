#!/usr/bin/env bash
# probe39: repo1.maven.org 元数据直查 schema（HEAD Last-Modified = 发布日期 / POM licenses / 传递依赖原始形态）
set -u
echo "=== 1) HEAD 请求拿发布日期（junit 4.13.2 / protobuf-java 4.0.0-rc-2）==="
for path in junit/junit/4.13.2/junit-4.13.2.pom com/google/protobuf/protobuf-java/4.0.0-rc-2/protobuf-java-4.0.0-rc-2.pom; do
  echo "--- $path"
  curl -sI "https://repo1.maven.org/maven2/$path" | grep -iE '^HTTP|last-modified|content-length'
done

echo
echo "=== 2) gson-parent 2.10.1 POM：parent / dependencyManagement / licenses ==="
curl -s https://repo1.maven.org/maven2/com/google/code/gson/gson-parent/2.10.1/gson-parent-2.10.1.pom > /tmp/gp.pom
python3 - <<'EOF'
import re
t = open('/tmp/gp.pom').read()
m = re.search(r'<parent>(.*?)</parent>', t, re.S)
print('parent block:', (m.group(1).strip()[:120] + '...') if m else None)
print('has dependencyManagement:', '<dependencyManagement>' in t)
lics = re.findall(r'<license>\s*<name>(.*?)</name>', t, re.S)
print('licenses:', lics)
props = re.findall(r'<(\w[\w.-]*)\.version>(.*?)</\1\.version>', t)
print('version properties:', props[:5])
EOF

echo
echo "=== 3) junit 4.13.2 POM：依赖声明原始形态（transitive: hamcrest-core）==="
curl -s https://repo1.maven.org/maven2/junit/junit/4.13.2/junit-4.13.2.pom > /tmp/j.pom
python3 - <<'EOF'
import re
t = open('/tmp/j.pom').read()
deps = re.findall(r'<dependency>(.*?)</dependency>', t, re.S)
print('dep count:', len(deps))
for d in deps[:6]:
    g = re.search(r'<groupId>(.*?)</groupId>', d)
    a = re.search(r'<artifactId>(.*?)</artifactId>', d)
    v = re.search(r'<version>(.*?)</version>', d)
    sc = re.search(r'<scope>(.*?)</scope>', d)
    print(f'  {g.group(1) if g else "?"}:{a.group(1) if a else "?"}:{v.group(1) if v else "(none)"} scope={sc.group(1) if sc else "compile(default)"}')
EOF

echo
echo "=== 4) guava 31.1-jre：dependencyManagement/BOM import 现场样本 ==="
curl -s https://repo1.maven.org/maven2/com/google/guava/guava/31.1-jre/guava-31.1-jre.pom > /tmp/g.pom
python3 - <<'EOF'
import re
t = open('/tmp/g.pom').read()
print('has dependencyManagement:', '<dependencyManagement>' in t)
print('has scope=import:', 'import</scope>' in t)
m = re.search(r'<scope>import</scope>\s*<type>pom</type>\s*<groupId>(.*?)</groupId>\s*<artifactId>(.*?)</artifactId>', t, re.S)
print('import BOM:', m.groups() if m else None)
lics = re.findall(r'<license>\s*<name>(.*?)</name>', t, re.S)
print('licenses:', lics)
EOF

echo
echo "=== 5) 目录列表形态（artifact 级，列出全部版本+日期）==="
curl -s "https://repo1.maven.org/maven2/junit/junit/" | grep -oE '<a href="[0-9][^"]*/"[^>]*>[^<]*</a>[ 0-9:-]*' | head -8

echo
echo "=== 6) 不存在版本的行为（404 检测）==="
curl -s -o /dev/null -w 'HTTP=%{http_code}\n' https://repo1.maven.org/maven2/junit/junit/9.9.9/junit-9.9.9.pom
