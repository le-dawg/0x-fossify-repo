---
name: 0x-fossify-repo
description: Use when converting a local, private, or scratch repository into a public open-source GitHub release, auditing FOSS readiness, crafting viral READMEs or launch collateral, or invoking `/0x-fossify-repo` (`0x:fossify-repo`).
---

# `0x-fossify-repo`

Turn rough local code, private utilities, or scratch projects into credible, high-signal public open-source releases with minimal ceremony.

## When to Use & When NOT to Use
- **Use when:** Auditing a repo before public release, flipping or re-initializing private code for FOSS distribution, sharpening positioning/READMEs, or creating public GitHub releases under the requested owner (default active `gh` user unless specified).
- **Non-goals (out of scope):** Publishing to paid registries (npm/PyPI/crates credentials), legal trademark searches, or penetration testing third-party code.

## Core Invariants

1. **Publication Is One-Way:** Every pushed commit is permanent. Audit full git history (secrets, author/committer PII, internal hostnames/paths, large blobs, symlinks, `.gitmodules`), not just HEAD. Flip private visibility to public **only** when full history is spotless and presentable; if any secret, PII, or scratch history ever existed, prefer an **orphan re-init** and **rotate leaked credentials regardless**.
2. **Proportionality to Threat Surface & Archetype:** Calibrate governance, licensing (`LICENSE`, copyright holder/year, dependency/vendored compatibility), CI, and install UX to what is actually shipping via [references/foss-archetypes.md](./references/foss-archetypes.md).
3. **Verifiable Value Proposition:** The README must state what broken status quo it replaces, why the architecture fixes it, and one reproducible install/quickstart path alongside honest caveats.
4. **Adversarial Separation & Clean-Clone Proof:** Red-team before remediating. Every claimed test count, badge, and install step must pass in a **fresh clone** after the final edit.
5. **Human Gate on Public Exposure:** Confirm explicitly with the user before executing an irreversible visibility flip or initial public push when prior consent was not already granted.

## Execution Loop

1. **Audit (`python3 scripts/audit_repo.py <path> --strict`):** Collect tracked, history, PII, symlink, blob, license-mismatch, and broken-link facts ([examples/sample-audit-output.json](./examples/sample-audit-output.json)), then inspect runtime entrypoints.
2. **Harden & Choose History Path:** Decide visibility-flip vs orphan re-init per Invariant 1; strip hardcoded paths/junk; align `LICENSE` and manifest metadata; add `SECURITY.md` (with threat model / private advisory guidance) or `CONTRIBUTING.md` when warranted.
3. **Position & Verify Gate:** Rewrite `README.md` and skill/package docs for fast comprehension without hype fluff; test from a clean clone on target OS(es) with all links checked.
4. **Publish & Distribute:** Create/push public repo (`gh repo create` or `git push`), set description, homepage, topics, and semver release tags/notes; draft channel-native launch assets ([references/foss-archetypes.md](./references/foss-archetypes.md)) only if appropriate or requested.
