#!/usr/bin/env bash
cd /tmp/ort-docs
git sparse-checkout set model/src 2>/dev/null
grep -rn "enabled-package-managers\|enabled_package_managers" model/src --include="*.yml" --include="*.kt" | head -8
echo ===
grep -rn "NamingStrategy\|SNAKE_CASE\|KEBAB" model/src/main/kotlin/utils/configExtension.kt model/src/main/kotlin/*.kt 2>/dev/null | head -5
