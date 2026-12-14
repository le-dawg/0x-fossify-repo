#!/usr/bin/env python3
"""Read-only pre-publication hygiene and FOSS readiness fact collector."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any

SELF_SKILL_ROOT = Path(__file__).resolve().parent.parent

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "gcp_service_account": re.compile(r'"type"\s*:\s*"service_account"'),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    "npm_token": re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    "pypi_token": re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b"),
    "openai_or_stripe_key": re.compile(r"\bsk-(?:live-|proj-)?[A-Za-z0-9_-]{24,}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "jwt_token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "generic_secret_assign": re.compile(
        r"""(?i)\b(?:password|passwd|api_secret|client_secret|access_token|auth_token|private_key)\s*[:=]\s*["']([^"'\s]{8,})["']"""
    ),
    "url_userinfo": re.compile(r"https?://[^/\s:@]+:[^/\s@]+@[^\s]+"),
}

LOCAL_PATH_PATTERNS: dict[str, re.Pattern[str]] = {
    "macos_home_path": re.compile(r"/Users/[A-Za-z0-9._-]+/"),
    "windows_home_path": re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\"),
    "linux_home_path": re.compile(r"/home/[A-Za-z0-9._-]+/"),
}

PRIVATE_HOST_RE = re.compile(
    r"(?:\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b192\.168\.\d{1,3}\.\d{1,3}\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b|(?:^|[@.])[a-z0-9-]+\.(?:local|internal|corp|lan)\b)",
    re.I,
)
PRIVATE_GIT_URL_RE = re.compile(r"(?:git@[^\s\"']+|ssh://[^\s\"']+|https?://[^\s\"']+)", re.I)

SENSITIVE_EXTS = {".pem", ".p12", ".pfx", ".keystore", ".jks", ".key", ".sqlite", ".db", ".zip"}
SAFE_ENV_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
NOISY_ARTIFACT_PARTS = {"node_modules", "dist", ".venv", "venv", "__pycache__", "build"}
PRUNE_WALK_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
LARGE_BLOB_BYTES = 1_000_000


def _git(repo: Path, *args: str, input_text: str | None = None) -> tuple[int, str]:
    if not shutil.which("git"):
        return 127, ""
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode, proc.stdout


def _redact_url_userinfo(text: str) -> tuple[str, bool]:
    """Redact credentials in http(s)/ssh URLs; return (sanitized, had_userinfo)."""
    had_cred = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal had_cred
        raw = match.group(0)
        parsed = urllib.parse.urlsplit(raw)
        if parsed.username or parsed.password:
            had_cred = True
            host = parsed.hostname or ""
            port = f":{parsed.port}" if parsed.port else ""
            netloc = f"[REDACTED]@{host}{port}"
            return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
        return raw

    return re.sub(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>]+", _repl, text), had_cred


def _is_under(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _scan_text_lines(
    text: str,
    location: str,
    skip_local_paths: bool = False,
    limit: int = 200,
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule, pat in SECRET_PATTERNS.items():
            if pat.search(line):
                hits.append({"kind": "secret", "rule": rule, "path": location, "line": lineno})
        if not skip_local_paths:
            for rule, pat in LOCAL_PATH_PATTERNS.items():
                if pat.search(line):
                    hits.append({"kind": "local_path", "rule": rule, "path": location, "line": lineno})
        if len(hits) >= limit:
            break
    return hits[:limit]


def _check_md_links(md_path: Path, repo_root: Path) -> list[str]:
    broken: list[str] = []
    if not md_path.is_file() or md_path.is_symlink():
        return broken
    txt = md_path.read_text(encoding="utf-8", errors="replace")
    rel_src = str(md_path.relative_to(repo_root))
    for raw_target in MD_LINK_RE.findall(txt):
        target = raw_target.strip()
        if not target or "://" in target or target.startswith(("mailto:", "#")):
            continue
        resolved = (md_path.parent / target).resolve()
        if not resolved.exists():
            broken.append(f"{rel_src} -> {target}")
    return broken


def _detect_license(repo: Path) -> str | None:
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"):
        p = repo / name
        if p.is_file() and not p.is_symlink():
            head = p.read_text(encoding="utf-8", errors="ignore")[:800].lower()
            if "mit license" in head or "permission is hereby granted, free of charge" in head:
                return "MIT"
            if "apache license" in head and "2.0" in head:
                return "Apache-2.0"
            if "gnu general public license" in head:
                return "GPL"
            if "bsd" in head:
                return "BSD"
            if "isc license" in head:
                return "ISC"
            return "CUSTOM"
    return None


def _read_manifest_licenses_and_urls(repo: Path) -> tuple[dict[str, str], list[dict[str, str]]]:
    licenses: dict[str, str] = {}
    url_findings: list[dict[str, str]] = []

    pkg = repo / "package.json"
    if pkg.is_file() and not pkg.is_symlink():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data.get("license"), str):
                licenses["package.json"] = data["license"]
            repo_field = json.dumps(data.get("repository", "")) + " " + str(data.get("homepage", ""))
            for u in PRIVATE_GIT_URL_RE.findall(repo_field):
                if PRIVATE_HOST_RE.search(u):
                    url_findings.append({"kind": "private_url", "rule": "manifest_private_url", "path": "package.json"})
        except Exception:
            pass

    pyp = repo / "pyproject.toml"
    if pyp.is_file() and not pyp.is_symlink():
        txt = pyp.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r'(?m)^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?["\']([^"\']+)["\']', txt)
        if m:
            licenses["pyproject.toml"] = m.group(1)
        for u in PRIVATE_GIT_URL_RE.findall(txt):
            if PRIVATE_HOST_RE.search(u):
                url_findings.append({"kind": "private_url", "rule": "manifest_private_url", "path": "pyproject.toml"})

    cargo = repo / "Cargo.toml"
    if cargo.is_file() and not cargo.is_symlink():
        txt = cargo.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r'(?m)^\s*license\s*=\s*["\']([^"\']+)["\']', txt)
        if m:
            licenses["Cargo.toml"] = m.group(1)

    gitmodules = repo / ".gitmodules"
    if gitmodules.is_file() and not gitmodules.is_symlink():
        txt = gitmodules.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"(?m)^\s*url\s*=\s*(.+)$", txt):
            val = m.group(1).strip()
            if val.startswith(("git@", "ssh://", "/", "..")) or PRIVATE_HOST_RE.search(val):
                url_findings.append({"kind": "submodule", "rule": "private_or_local_submodule_url", "path": ".gitmodules"})

    return licenses, url_findings


def _scan_git_history(repo: Path, history_limit: int | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    args = ["log", "--all", "--no-color", "--format=COMMIT:%H"]
    if history_limit is not None:
        args.extend(["-n", str(history_limit)])
    args.append("-p")

    hits: list[dict[str, Any]] = []
    cur_sha = ""
    cur_path = ""
    cur_line = 0
    with subprocess.Popen(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
    ) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            if line.startswith("COMMIT:"):
                cur_sha = line[7:].strip()[:12]
                cur_path = ""
                cur_line = 0
            elif line.startswith("+++ b/"):
                cur_path = line[6:].rstrip("\n")
            elif line.startswith("@@"):
                m = re.search(r"\+(\d+)", line)
                cur_line = int(m.group(1)) if m else 0
            elif line.startswith("+") and not line.startswith("+++"):
                added = line[1:]
                for rule, pat in SECRET_PATTERNS.items():
                    if pat.search(added):
                        hits.append({"kind": "secret", "rule": rule, "sha": cur_sha, "path": cur_path, "line": cur_line})
                for rule, pat in LOCAL_PATH_PATTERNS.items():
                    if pat.search(added):
                        hits.append({"kind": "local_path", "rule": rule, "sha": cur_sha, "path": cur_path, "line": cur_line})
                cur_line += 1
            elif not line.startswith("-"):
                cur_line += 1
        proc.wait()

    # Author & committer emails
    _, emails_out = _git(repo, "log", "--all", "--format=%ae%n%ce")
    emails = sorted({e.strip() for e in emails_out.splitlines() if e.strip()})
    private_emails = [
        e for e in emails
        if "noreply" not in e.lower() and not e.lower().endswith(("example.com", "example.org"))
        and PRIVATE_HOST_RE.search("@" + e.split("@")[-1])
    ]

    # Object sizes across full history
    large_blobs: list[dict[str, Any]] = []
    rc_rev, objs = _git(repo, "rev-list", "--objects", "--all")
    if rc_rev == 0 and objs:
        rc_cat, sizes = _git(repo, "cat-file", "--batch-check=%(objecttype) %(objectsize) %(objectname) %(rest)", input_text=objs)
        if rc_cat == 0:
            for row in sizes.splitlines():
                parts = row.split(" ", 3)
                if len(parts) < 3 or parts[0] != "blob":
                    continue
                size = int(parts[1])
                sha = parts[2][:12]
                path = parts[3] if len(parts) == 4 else ""
                ext = Path(path).suffix.lower()
                if size >= LARGE_BLOB_BYTES or ext in SENSITIVE_EXTS:
                    large_blobs.append({"sha": sha, "size_bytes": size, "path": path, "ext": ext})
            large_blobs.sort(key=lambda x: x["size_bytes"], reverse=True)

    meta = {
        "history_scope": f"last_{history_limit}_commits" if history_limit is not None else "all_commits",
        "author_emails": emails,
        "suspicious_author_emails": private_emails,
        "has_mailmap": (repo / ".mailmap").is_file(),
        "large_or_binary_blobs": large_blobs[:25],
    }
    return hits[:200], meta


def audit_repo(repo: Path, scan_history: bool = True, history_limit: int | None = None) -> dict[str, Any]:
    git_available = shutil.which("git") is not None
    is_git = False
    if git_available:
        rc_top, top_out = _git(repo, "rev-parse", "--show-toplevel")
        if rc_top == 0 and Path(top_out.strip()).resolve() == repo.resolve():
            is_git = True

    tracked: list[str] = []
    untracked: list[str] = []
    remotes: list[str] = []
    remote_findings: list[dict[str, str]] = []
    symlinks: list[str] = []
    commit_count = 0

    if is_git:
        _, out = _git(repo, "ls-files")
        tracked = [line for line in out.splitlines() if line]
        _, st_out = _git(repo, "ls-files", "-s")
        for line in st_out.splitlines():
            if line.startswith("120000 "):
                symlinks.append(line.split("\t", 1)[-1])
        _, un_out = _git(repo, "ls-files", "-o", "--exclude-standard")
        untracked = [line for line in un_out.splitlines() if line]
        _, rem_out = _git(repo, "remote", "-v")
        for line in rem_out.splitlines():
            if not line:
                continue
            redacted, had_cred = _redact_url_userinfo(line)
            remotes.append(redacted)
            if had_cred:
                remote_findings.append({"kind": "secret", "rule": "remote_url_credentials", "path": ".git/config"})
        rc_cnt, cnt_out = _git(repo, "rev-list", "--count", "--all")
        if rc_cnt == 0 and cnt_out.strip().isdigit():
            commit_count = int(cnt_out.strip())

    # Pruned os.walk discovery for skills, symlinks, env files, and non-git tree
    skill_files: list[str] = []
    walk_files: list[Path] = []
    for cur, dirs, files in os.walk(repo, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in PRUNE_WALK_DIRS)
        cur_p = Path(cur)
        for fn in sorted(files):
            fp = cur_p / fn
            rel = str(fp.relative_to(repo))
            if fp.is_symlink():
                if rel not in symlinks:
                    symlinks.append(rel)
                continue
            if fn == "SKILL.md":
                skill_files.append(rel)
            walk_files.append(fp)

    top_files = sorted(p.name for p in repo.iterdir()) if repo.is_dir() else []
    detected_license = _detect_license(repo)
    manifest_licenses, manifest_url_findings = _read_manifest_licenses_and_urls(repo)
    license_mismatches = [
        {"manifest": mf, "manifest_license": mlic, "repo_license": detected_license}
        for mf, mlic in manifest_licenses.items()
        if detected_license and mlic.upper() != detected_license.upper()
    ]

    archetype_signals = {
        "has_skill_md": bool(skill_files),
        "skill_paths": skill_files,
        "has_package_json": (repo / "package.json").is_file(),
        "has_pyproject": (repo / "pyproject.toml").is_file() or (repo / "setup.py").is_file(),
        "has_go_mod": (repo / "go.mod").is_file(),
        "has_cargo_toml": (repo / "Cargo.toml").is_file(),
        "has_readme": any(n.lower() == "readme.md" for n in top_files),
        "detected_license": detected_license,
        "manifest_licenses": manifest_licenses,
        "license_mismatches": license_mismatches,
        "has_gitignore": ".gitignore" in top_files,
        "has_ci": (repo / ".github" / "workflows").is_dir(),
        "has_security_md": (repo / "SECURITY.md").is_file(),
        "has_contributing_md": (repo / "CONTRIBUTING.md").is_file(),
    }

    findings: list[dict[str, Any]] = []
    findings.extend(remote_findings)
    findings.extend(manifest_url_findings)

    for sym_rel in symlinks:
        sym_path = repo / sym_rel
        try:
            raw_target = os.readlink(sym_path)
            target_path = Path(raw_target)
            resolved_target = target_path.resolve() if target_path.is_absolute() else (sym_path.parent / target_path).resolve()
            if target_path.is_absolute() or not _is_under(resolved_target, repo):
                findings.append({"kind": "symlink", "rule": "external_or_absolute_symlink", "path": sym_rel, "target": raw_target})
        except OSError:
            pass

    files_to_scan = [repo / f for f in tracked] if tracked else walk_files
    # Also scan untracked .env or sensitive files without following symlinks
    seen_rels: set[str] = set()
    for fp in files_to_scan + [repo / u for u in untracked]:
        if not fp.exists() or fp.is_symlink() or not fp.is_file():
            continue
        rel = str(fp.relative_to(repo))
        if rel in seen_rels:
            continue
        seen_rels.add(rel)

        is_dotenv = fp.name == ".env" or (fp.name.startswith(".env.") and fp.name not in SAFE_ENV_NAMES)
        if is_dotenv:
            findings.append({"kind": "env_file", "rule": "dotenv_present", "path": rel, "line": 0})
        if fp.suffix.lower() in SENSITIVE_EXTS:
            findings.append({"kind": "binary_or_archive", "rule": f"sensitive_ext:{fp.suffix.lower()}", "path": rel, "line": 0})
        try:
            size = fp.stat().st_size
            if size >= LARGE_BLOB_BYTES:
                findings.append({"kind": "large_file", "rule": "file_over_1mb", "path": rel, "size_bytes": size})
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            findings.extend(_scan_text_lines(txt, rel, skip_local_paths=_is_under(fp, SELF_SKILL_ROOT)))
        except Exception:
            continue

    noisy_untracked = [
        p for p in (tracked if is_git else []) + untracked
        if any(part in NOISY_ARTIFACT_PARTS for part in Path(p).parts) or p.endswith(".log")
    ]

    history_findings: list[dict[str, Any]] = []
    history_meta: dict[str, Any] = {}
    if is_git and scan_history and commit_count > 0:
        history_findings, history_meta = _scan_git_history(repo, history_limit)

    broken_links = _check_md_links(repo / "README.md", repo)
    for sp in skill_files:
        broken_links.extend(_check_md_links(repo / sp, repo))

    return {
        "repo": str(repo.resolve()),
        "git_available": git_available,
        "is_git": is_git,
        "commit_count": commit_count,
        "remotes": remotes,
        "tracked_count": len(tracked),
        "symlinks": symlinks,
        "noisy_build_or_log_paths": sorted(set(noisy_untracked))[:50],
        "archetype_signals": archetype_signals,
        "working_tree_findings": findings,
        "history_findings": history_findings,
        "history_meta": history_meta,
        "broken_relative_links": broken_links,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only FOSS readiness and hygiene fact collector")
    parser.add_argument("path", nargs="?", default=".", help="Target repository directory")
    parser.add_argument("--no-history", action="store_true", help="Skip scanning git commit patches")
    parser.add_argument("--history-limit", type=int, default=None, help="Limit history scan to N latest commits (default: full history)")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if secrets, PII, broken links, or mismatches are found")
    args = parser.parse_args()

    report = audit_repo(
        Path(args.path).expanduser().resolve(),
        scan_history=not args.no_history,
        history_limit=args.history_limit,
    )
    print(json.dumps(report, indent=2))

    if args.strict:
        has_problems = bool(
            report["working_tree_findings"]
            or report["history_findings"]
            or report["broken_relative_links"]
            or report["archetype_signals"]["license_mismatches"]
            or report["history_meta"].get("suspicious_author_emails")
        )
        if has_problems:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
