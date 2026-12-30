# Third-Party Notices

This repository (supply-chain-risk-pipeline) is licensed under the
Apache License 2.0 (see `LICENSE`). It **contains only original
orchestration code**. The open-source security tools it orchestrates are
pulled from their **official container images at runtime** and executed in
isolated containers — their source code is not vendored, copied, linked, or
redistributed by this repository.

## 1. Tools invoked at runtime (as container images)

| Tool | Role in pipeline | License | Upstream | Invocation |
|---|---|---|---|---|
| cdxgen | Static SBOM generation (npm `package-lock.json`, maven `pom.xml`) | Apache-2.0 | https://github.com/CycloneDX/cdxgen | official image, static parsing, no package-manager execution |
| OSS Review Toolkit (ORT) | Python (Poetry) dependency analysis; analyzer-result → CycloneDX BOM. The ORT OSV advisor is **retired** from the pipeline (replaced by direct OSV API queries); adapter code kept but not wired | Apache-2.0 | https://github.com/oss-review-toolkit/ort | official image |
| OWASP dep-scan (v7) | Vulnerability + license scanning of the BOM | MIT | https://github.com/owasp-dep-scan/dep-scan | official image |
| AppThreat vulnerability-db | Vulnerability database backing dep-scan | MIT | https://github.com/AppThreat/vulnerability-db | downloaded into a persistent volume |
| gitleaks | Secret scanning | MIT | https://github.com/gitleaks/gitleaks | official image, MIT CLI binary (not the separately-licensed GitHub Action) |
| cloc | Code profile (language/LOC statistics) | GPL-2.0-or-later | https://github.com/AlDanial/cloc | official image, isolated container, file-based output only |

### GPL note (cloc)

cloc is licensed under the GNU GPL v2 or later. This project invokes cloc
inside its own isolated container and consumes its output as a data file
("arm's-length" / mere aggregation). cloc's code is never copied into this
repository, statically or dynamically linked into it, or combined into a
single distributed work with it. The GPL therefore does not extend to this
project's code. If you redistribute a combined container image that bundles
cloc, the GPL's distribution conditions apply to **that image** — provide
the license text and corresponding source (satisfied by pointing at the
upstream repository).

### Trademarks

OWASP, ORT / OSS Review Toolkit (Linux Foundation), CycloneDX, AppThreat,
gitleaks, and cloc are trademarks of their respective owners. This project
is independent and is not affiliated with, endorsed by, or sponsored by any
of them.

## 2. Runtime Python dependencies (installed from requirements.txt, not vendored)

| Package | License |
|---|---|
| requests | Apache-2.0 |
| PyYAML | MIT |
| packaging | Apache-2.0 OR BSD-2-Clause |
| tomli (Python < 3.11) | MIT |

## 3. Data sources embedded in assessment reports

Assessment reports contain advisory/license metadata aggregated by the tools
above from these upstream data sources:

| Source | License / terms |
|---|---|
| OSV (osv.dev, queried directly via API) | CC-BY-4.0 |
| GitHub Security Advisories (GHSA) | CC-BY-4.0 |
| NVD (nvd.nist.gov) | Public domain (U.S. Government) |
| Maven Central repository metadata (repo1.maven.org POM/HEAD) | artifact metadata; each artifact carries its own license (captured per-component) |
| OpenSSF Scorecard (api.securityscorecards.dev) | Apache-2.0 |
| npm registry + weekly downloads API (registry.npmjs.org / api.npmjs.org) | npm Open Source Terms / public stats API |
| GitHub API (repo metadata, releases, community health files) | GitHub Terms of Service |

Note: the Maven Central *solrsearch* index was retired in this pipeline
(rate-limiting; replaced by repo1.maven.org direct lookups).

If you redistribute generated reports, keep the attribution in the report
footer or this file alongside them.

## 4. Sample projects used in end-to-end tests

Regression/E2E documentation references these upstream projects, which are
only *analyzed* (read-only) and never redistributed:

- python-poetry/poetry (MIT)
- mochajs/mocha (MIT)
- junit-team/junit-framework (EPL-2.0)

Their names and public metadata may appear in test reports and documentation
as factual evaluation results.
