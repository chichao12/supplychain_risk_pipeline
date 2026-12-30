# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
# 本地冒烟：s01-s03 真实执行（GitHub API + git clone），不依赖 docker
import sys, io, json
from pathlib import Path

sys.path.insert(0, ".")
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from pipeline.orchestrator import Orchestrator, parse_repo_url
from pipeline.state import RunState

RUN_DIR = Path(r"E:\Temp\opencode\runs\smoke-mocha")
RUN_DIR.mkdir(parents=True, exist_ok=True)
st = RunState(RUN_DIR, inputs={
    "repo_url": "https://github.com/mochajs/mocha",
    "owner": "mochajs", "repo": "mocha", "version": "v10.2.0",
})
orch = Orchestrator(st)

owner, name = parse_repo_url("https://github.com/mochajs/mocha")
print("parse_repo_url:", owner, name)

r = orch.s01_identify()
sw = orch._read_subject("software.json")
print("s01 OK:", sw.purl, "->", sw.commit_sha[:12], "| basis:", sw.declared_version_basis)
assert sw.commit_sha == "202e9b8b4d1b6611c96d95d631c49d631d88c827", "commit 不符!"

orch.s02_software_metadata()
sw = orch._read_subject("software.json")
unknown = [k for k, v in sw.metadata.items() if v.value is None]
print(f"s02 OK: {len(sw.metadata)} 字段, Unknown={len(unknown)} {unknown}")
for k in ("license", "archived", "pushed_at", "security_policy", "releases_1y", "contributors"):
    v = sw.metadata.get(k)
    print(f"  {k} = {v.value if v is None or not isinstance(v.value, (list, dict)) else type(v.value).__name__} [{v.confidence}] src={v.source}")

orch.s03_fetch_sources()
sw = orch._read_subject("software.json")
src = Path(sw.source_dir)
print("s03 OK:", src, "| poetry.lock:", (src/'poetry.lock').exists(), "| package-lock.json:", (src/'package-lock.json').exists())

from pipeline.manifests import detect_ecosystems, read_package_json, read_poetry_lock
eco = detect_ecosystems(src)
pj = read_package_json(src)
pl = read_poetry_lock(src)
print("ecosystems:", eco, "| pkg.json deps:", {k: len(v) for k, v in pj.items()}, "| poetry.lock pins:", len(pl))
print("SMOKE_ALL_OK")
