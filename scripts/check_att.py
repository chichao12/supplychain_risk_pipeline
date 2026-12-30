#!/usr/bin/env python3
"""抽查 npm 元数据 MetaValue 语义（B5/B6：来源与缺失原因）。"""
import json
import sys

comps = json.load(open("/opt/scrp/runs/e2e-mocha/normalized/components.json",
                       encoding="utf-8"))
shown_att = shown_dl = 0
for key, c in comps.items():
    m = c.get("metadata") or {}
    att = m.get("npm_attestations")
    if att and shown_att < 2:
        print("ATTESTATION", key.rsplit("/", 1)[-1], "→",
              json.dumps({k: att.get(k) for k in
                          ("value", "confidence", "missing_reason")},
                         ensure_ascii=False))
        shown_att += 1
    dl = m.get("npm_downloads_weekly")
    if dl and shown_dl < 2:
        print("DOWNLOADS  ", key.rsplit("/", 1)[-1], "→",
              json.dumps({k: dl.get(k) for k in
                          ("value", "confidence", "missing_reason")},
                         ensure_ascii=False))
        shown_dl += 1
    if shown_att >= 2 and shown_dl >= 2:
        break
