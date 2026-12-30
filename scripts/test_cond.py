# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 chichao_12
# mini-test: 复合运算符分词（哨兵保护）回归
import sys
sys.path.insert(0, ".")
from pipeline.compliance import _evaluate_condition
from pipeline.compliance import Features
import yaml

cfg = yaml.safe_load(open("config/rules.yaml", encoding="utf-8"))
feats = Features("sw")
feats.set("vuln.high", 2)

cases = [
    # (条件, 期望)
    ("vuln.high <= policy.recommendation.thresholds.high_vulns_max", True),
    ("vuln.high < 3", True),
    ("vuln.high >= 3", False),
    ("vuln.high == 2", True),
    ("vuln.high != 2", False),
    ("vuln.high == 0", False),
]
ok = True
for cond, expect in cases:
    got = _evaluate_condition(cond, feats, cfg["policy"])
    status = "OK " if got == expect else "FAIL"
    ok &= got == expect
    print(f"[{status}] {cond!r} -> {got}")
print("COND_TEST_OK" if ok else "COND_TEST_FAILED")
sys.exit(0 if ok else 1)
