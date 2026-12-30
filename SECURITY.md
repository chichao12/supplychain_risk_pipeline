# Security and disclosure

Report potential security issues privately to the maintainer through GitHub private vulnerability reporting when enabled. Do not post tokens, raw runs or private source in public issues.

Run on a dedicated Linux worker. Use only authorized public targets. The CLI contacts GitHub, package registries, OSV and other metadata services. Protect the run directory and the Docker socket. Keep tokens in the environment. Findings are for triage and require human review.

Use the README CLI and pinned images. Historical experiments under scripts/ may assume specific paths and modify files. Review them before use.
