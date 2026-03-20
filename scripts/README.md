# Scripts

Repository-level automation and maintenance scripts for the SHARD monorepo.

## Contents

| Script | Purpose |
|--------|---------|
| *(currently empty)* | Root-level scripts will be added as the monorepo matures |

## Guidelines

- All scripts must be POSIX-compliant (Bash) with a `.sh` extension
- PowerShell scripts (`.ps1`) are acceptable for Windows-specific tooling
- Scripts that modify secrets or credentials must never output those values to stdout
- Scripts that create files should use `set -euo pipefail` for safety
- Include a `--dry-run` flag for destructive operations where feasible

## Repo-level vs. shard-mvp Scripts

- **Root `scripts/`** — scripts that operate across the monorepo (e.g., release tooling, code generation)
- **`shard-mvp/scripts/`** — scripts for the MVP development workflow (bootstrap, migrate, seed, test)

---

**Status:** This directory is currently minimal. Root-level scripts will be added as the monorepo matures (e.g., cross-package release scripts, monorepo-wide linting).
