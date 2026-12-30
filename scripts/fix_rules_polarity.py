# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
# 一次性迁移：rules.yaml 违规态条件 -> 健康态条件（PASS ⇔ 条件为真）
import io

P = "config/rules.yaml"
FIXES = [
    ('condition: "vuln.critical >= 1"', 'condition: "vuln.critical == 0"'),
    ('condition: "vuln.high > policy.recommendation.thresholds.high_vulns_max"',
     'condition: "vuln.high <= policy.recommendation.thresholds.high_vulns_max"'),
    ('condition: "vuln.kev >= 1"', 'condition: "vuln.kev == 0"'),
    ('condition: "secrets.confirmed >= 1"', 'condition: "secrets.confirmed == 0"'),
    ('condition: "sast.high >= 3"', 'condition: "sast.high < 3"'),
    ('condition: "sast.critical >= 1"', 'condition: "sast.critical == 0"'),
    ('condition: "misconfig.high >= 1"', 'condition: "misconfig.high == 0"'),
]
s = io.open(P, encoding="utf-8").read()
n = 0
for old, new in FIXES:
    if old in s:
        s = s.replace(old, new)
        n += 1
    else:
        print("NOT FOUND:", old)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print(f"replaced {n}/{len(FIXES)}")
