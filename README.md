# 0x-fossify-repo

> **Stop pushing leaked `.env` secrets, hardcoded `/Users/...` paths, and 400-line AI-slop READMEs to public GitHub.**

[![Agent Skills](https://img.shields.io/badge/Agent_Skills-v1.0-111827?style=for-the-badge)](https://agentskills.io)
[![CI](https://github.com/le-dawg/0x-fossify-repo/actions/workflows/ci.yml/badge.svg)](https://github.com/le-dawg/0x-fossify-repo/actions/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/Dependencies-Python_Stdlib_Only-22C55E?style=for-the-badge)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](./LICENSE)

**Invariant-driven open-source release Agent Skill + zero-dependency git history hygiene scanner.** Designed to let frontier coding agents *reason* cleanly about archetype proportionality, irreversible git history exposure, and clean-clone verification — paired with a deterministic Python (`>= 3.10`) stdlib auditor ([audit_repo.py](./skills/0x-fossify-repo/scripts/audit_repo.py)).

---

## Why Scratch Repos Fail Public Release

| Failure Mode | Ad-Hoc Public Push | `0x-fossify-repo` |
| :--- | :--- | :--- |
| Deleted secret or `/Users/...` path sitting in commit `HEAD~4` | Exposed permanently on GitHub | **Full-history diff & object scan** (`{sha, path, line, rule}`) decides visibility-flip vs orphan re-init + rotation |
| Credentials embedded in a git remote URL (`user:token@github.com`) | Dumped or pushed unawares | **Automatic URL userinfo redaction** + `.git/config` finding |
| Author PII emails, external symlinks, `.gitmodules` internal hosts, 50 MB blobs | Siloed blind spots | **Enumerates all emails, `.mailmap`, symlinks, `rev-list --objects` sizes, license mismatches** |
| Same bloated governance boilerplate stamped onto tiny scripts & large daemons | Noise and dead links | **Archetype-calibrated trust surface** ([foss-archetypes.md](./skills/0x-fossify-repo/references/foss-archetypes.md)) |
| "Works on my machine" docs | Breaks on first user clone | **Clean-clone verification invariant** + `--strict` CI exit gate |

---

## Quick Start

### Install the Agent Skill

**Universal CLI (`npx skills`):**
```bash
npx skills add le-dawg/0x-fossify-repo -g
```

**macOS / Linux:**
```bash
git clone https://github.com/le-dawg/0x-fossify-repo.git ~/.agents/skills/0x-fossify-repo-repo
ln -sfn ~/.agents/skills/0x-fossify-repo-repo/skills/0x-fossify-repo ~/.agents/skills/0x-fossify-repo
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/le-dawg/0x-fossify-repo.git "$env:USERPROFILE\.agents\skills\0x-fossify-repo-repo"
Copy-Item -Recurse -Force "$env:USERPROFILE\.agents\skills\0x-fossify-repo-repo\skills\0x-fossify-repo" "$env:USERPROFILE\.agents\skills\0x-fossify-repo"
```

### Run the Pre-Publish Auditor Standalone
```bash
python3 skills/0x-fossify-repo/scripts/audit_repo.py /path/to/repo --strict
```
Optional flags:
- `--strict` — exit `1` if any secret/path leak, suspicious author email, license mismatch, external symlink, or broken relative link exists.
- `--no-history` — scan working tree/tracked files only.
- `--history-limit N` — scan only the newest `N` commits instead of full commit history.

See sample structured output: [sample-audit-output.json](./skills/0x-fossify-repo/examples/sample-audit-output.json).

---

## Core Design Philosophy

Instead of rigid 50-item checklists, [SKILL.md](./skills/0x-fossify-repo/SKILL.md) stays compact (**400 words**) around five reasoning invariants:
1. **Publication Is One-Way:** Rotate any credential that ever touched git history and prefer orphan re-init whenever dirty history exists.
2. **Proportionality to Threat Surface & Archetype:** Calibrate governance, licensing, CI, and install UX to what actually ships.
3. **Verifiable Value Proposition:** Lead `README.md` with what broken status quo is replaced, runnable quickstart proof, and honest caveats.
4. **Adversarial Separation & Clean-Clone Proof:** Red-team before remediating and verify tests/installs inside a fresh clone.
5. **Human Gate on Public Exposure:** Confirm explicitly before executing irreversible public visibility flips or initial public pushes.

---

## Testing

```bash
python3 -m unittest discover -s tests -v
```

---

## Honest Caveats
- Automated regex and object checks catch common credential formats, internal hostnames, symlinks, and large blobs, but cannot prove zero domain-specific business secrets without human/agent code review.
- `npm`, PyPI, or crates registry publishing, trademark clearance, and penetration testing of third-party code are intentionally out of scope.

---

## License

[MIT](./LICENSE) — Copyright (c) 2026 [le-dawg](https://github.com/le-dawg)
