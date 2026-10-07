"""Closed, network-free tests for one-time restic source admission."""

import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock


MODULE = pathlib.Path(__file__).with_name("admit-scanner-restic-source.py")
SPEC = importlib.util.spec_from_file_location("restic_source_admission", MODULE)
ADMISSION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADMISSION)


class ResticSourceAdmissionTests(unittest.TestCase):
    def test_exact_selection_and_safe_paths(self):
        for path in (
            "internal/crypto/crypto.go",
            "go.mod",
            "go.sum",
            "LICENSE",
            "README.md",
            ".github/workflows/docker.yml",
            "docker/README.md",
        ):
            self.assertTrue(ADMISSION.selected(path))
            self.assertTrue(ADMISSION.safe_path(path))
        for path in ("internal/crypto/test-repo.tar.gz", "doc/design.rst", "Makefile"):
            self.assertFalse(ADMISSION.selected(path))
        for path in ("/outside.go", "../escape.go", "a/../b.go", ".git/config", "a//b.go", "a/./b.go", "a/é.go"):
            self.assertFalse(ADMISSION.safe_path(path))

    def test_marker_first_text_and_size_admission(self):
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "candidate.go"
            for safe in (b"package candidate\n", b"// public identifier only\n"):
                path.write_bytes(safe)
                self.assertEqual(ADMISSION.read_safe(path, len(safe)), safe)
            for unsafe in (
                b"// -----BEGIN PRIVATE KEY-----\n",
                b"prefix" + b"x" * 4090 + b"-----BEGIN RSA PRIVATE KEY-----\n",
                b"package candidate\x00\n",
                b"\xff\n",
            ):
                path.write_bytes(unsafe)
                with self.assertRaises(ValueError):
                    ADMISSION.read_safe(path, len(unsafe))
            path.write_bytes(b"a")
            with self.assertRaises(ValueError):
                ADMISSION.read_safe(path, 2)
            with self.assertRaises(ValueError):
                ADMISSION.read_safe(path, ADMISSION.MAX_FILE + 1)

    def test_existing_snapshot_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            existing = pathlib.Path(temp) / "existing"
            existing.mkdir()
            with mock.patch.object(ADMISSION, "DEST", existing):
                with self.assertRaisesRegex(ValueError, "never overwritten"):
                    ADMISSION.admit(pathlib.Path(temp))


if __name__ == "__main__":
    unittest.main()
