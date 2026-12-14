"""Unit tests for audit_repo.py pre-publication hygiene and FOSS checks."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sys
SCRIPT_DIR = Path(__file__).resolve().parent.parent / 'skills' / '0x-fossify-repo' / 'scripts'
sys.path.insert(0, str(SCRIPT_DIR))
import audit_repo


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


class AuditRepoTests(unittest.TestCase):
    def test_detects_remote_creds_history_leak_symlinks_submodules_and_license_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.name", "Tester")
            _git(root, "config", "user.email", "dev@internal.corp")
            tok_gh = "ghp_" + "1234567890abcdefghijklmnop"
            remote_url = "https://" + f"alice:{tok_gh}" + "@github.com/x/y.git"
            _git(root, "remote", "add", "origin", remote_url)

            # Historical secret removed in commit 2 (tests full history beyond HEAD)
            sec = root / "config.py"
            tok_slack = "xoxb-" + "1234567890-" + "abcdef123456"
            sec.write_text(f'SLACK = "{tok_slack}"\n', encoding="utf-8")
            _git(root, "add", "config.py")
            _git(root, "commit", "-m", "add secret")

            sec.write_text('SLACK = ""\n', encoding="utf-8")
            (root / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge", encoding="utf-8")
            (root / "package.json").write_text(json.dumps({"name": "demo", "license": "Apache-2.0"}), encoding="utf-8")
            (root / ".gitmodules").write_text('[submodule "priv"]\n\tpath = sub\n\turl = git@internal.corp:org/priv.git\n', encoding="utf-8")
            (root / "README.md").write_text("[Broken](./missing.md)\n", encoding="utf-8")
            (root / "big.bin").write_bytes(b"\x00" * 1_100_000)
            (root / ".env.sample").write_text("TOKEN=\n", encoding="utf-8")
            (root / ".env").write_text("TOKEN=actual\n", encoding="utf-8")
            os.symlink("/etc/passwd", root / "link_outside")

            _git(root, "add", "config.py", "LICENSE", "package.json", ".gitmodules", "README.md", ".env.sample")
            _git(root, "commit", "-m", "clean config")

            report = audit_repo.audit_repo(root, scan_history=True)

            # Remote creds redacted + flagged
            self.assertEqual(report["remotes"], ["origin\thttps://[REDACTED]@github.com/x/y.git (fetch)", "origin\thttps://[REDACTED]@github.com/x/y.git (push)"])
            wt_rules = {f["rule"] for f in report["working_tree_findings"]}
            self.assertIn("remote_url_credentials", wt_rules)
            self.assertIn("private_or_local_submodule_url", wt_rules)
            self.assertIn("dotenv_present", wt_rules)
            self.assertIn("file_over_1mb", wt_rules)
            # .env.sample should NOT trigger dotenv_present
            self.assertFalse(any(f.get("path") == ".env.sample" for f in report["working_tree_findings"]))

            # Historical secret still detected with SHA & path
            self.assertTrue(any(h["rule"] == "slack_token" and h["path"] == "config.py" and h.get("sha") for h in report["history_findings"]))
            # Author PII email flagged
            self.assertIn("dev@internal.corp", report["history_meta"]["suspicious_author_emails"])
            # External symlink recorded and NOT followed/scanned, and flagged as external_or_absolute_symlink
            self.assertIn("link_outside", report["symlinks"])
            self.assertIn("external_or_absolute_symlink", wt_rules)
            # License mismatch & broken link caught
            self.assertEqual(len(report["archetype_signals"]["license_mismatches"]), 1)
            self.assertEqual(report["broken_relative_links"], ["README.md -> ./missing.md"])

    def test_missing_git_graceful_and_strict_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('clean')\n", encoding="utf-8")
            with mock.patch("shutil.which", return_value=None):
                report = audit_repo.audit_repo(root)
            self.assertFalse(report["git_available"])
            self.assertFalse(report["is_git"])
            self.assertEqual(report["working_tree_findings"], [])

            # --strict exits 1 when broken link or leak exists, 0 when clean
            proc_ok = subprocess.run(
                ["python3", str(Path(audit_repo.__file__).resolve()), str(root), "--strict"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_ok.returncode, 0)
            (root / "README.md").write_text("[Dead](./nope.md)\n", encoding="utf-8")
            proc_fail = subprocess.run(
                ["python3", str(Path(audit_repo.__file__).resolve()), str(root), "--strict"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_fail.returncode, 1)


if __name__ == "__main__":
    unittest.main()
