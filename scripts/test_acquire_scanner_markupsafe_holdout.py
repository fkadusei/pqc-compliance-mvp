import importlib.util
import io
import pathlib
import unittest

spec = importlib.util.spec_from_file_location(
    "holdout", pathlib.Path(__file__).with_name("acquire-scanner-markupsafe-holdout.py")
)
holdout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(holdout)


class AdmissionTests(unittest.TestCase):
    def test_private_marker_stops_before_body(self):
        stream = io.BytesIO(b"safe source\n-----BEGIN PRIVATE KEY-----\nBODY_NOT_TO_READ\n")
        with self.assertRaises(ValueError):
            holdout.read_bounded(stream, 128)
        self.assertEqual(stream.readline(), b"BODY_NOT_TO_READ\n")

    def test_text_bounds(self):
        for body in (b"x" * 33, b"a\x00b", b"\xff"):
            with self.assertRaises((ValueError, UnicodeError)):
                holdout.read_bounded(io.BytesIO(body), 32)

    def test_path_and_redirect_admission(self):
        for path in ("../a.py", "/a.py", "a/../b.py", "a\\b.py", ".git/a.py", "a?token=1", "a b.py"):
            self.assertFalse(holdout.safe_path(path))
        self.assertTrue(holdout.safe_path(".github/workflows/tests.yaml"))
        with self.assertRaises(ValueError):
            holdout.NoRedirect().redirect_request(None)


if __name__ == "__main__":
    unittest.main()
