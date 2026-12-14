# FOSS Archetypes & Calibration

Calibrate trust surface, install UX, and outreach to what is shipping rather than applying uniform boilerplate.

## 1. Archetype Calibration

| Archetype | Minimum Trust Surface | Install Expectancy | Clean-Clone Gate |
| :--- | :--- | :--- | :--- |
| **Agent Skill** (`SKILL.md`) | `README.md`, `LICENSE`, `.gitignore`, `SKILL.md` (`^[a-z0-9-]+$` if standalone), bundled script tests | Ecosystem skill install (e.g. `npx skills add owner/repo -g` or harness skill dir copy/symlink) | Skill validator + bundled script tests pass |
| **CLI / Local Utility** | `README.md`, `LICENSE`, `.gitignore`, `tests/`, CI workflow | Single command (`brew`, `uvx`, `npx`, `curl \| sh`, or zero-dep script) + `--help` | Test suite passes inside a fresh clone on target OS(es) |
| **MCP Server / Daemon** | Above + `SECURITY.md` (threat model, ports/sockets/auth scope), `CONTRIBUTING.md`, release tags | One-line installer + harness snippets (Claude, Codex, AGY, Cursor) + clean uninstall | Protocol integration tests + binary/asset build pass from fresh clone |
| **Library / SDK** | Above + minimal runnable API examples, semver tags before publish | Standard package manager (`npm`, `pip`, `cargo`, `go get`) | Clean build + import/API tests pass from fresh clone |

## 2. README & Outreach Invariants

- **Above-the-Fold Contrast:** Name the broken status quo being eliminated, state why the repo's mechanism solves it, and show one runnable install/quickstart command verifiable from a clean clone.
- **Channel Adaptation (When Launch Copy Is Requested):**
  - *Technical forums (`Show HN`):* Lead with the non-obvious mechanism, architectural trade-offs, and honest caveats.
  - *Short-form (`X`):* Lead with the visceral pain hook, one clean visual/diagram or demo output, and the repository link.
  - *Niche communities (`Reddit`, `Discord`):* Match the sub-community's concrete workflow problem and invite reproducible bug reports.
