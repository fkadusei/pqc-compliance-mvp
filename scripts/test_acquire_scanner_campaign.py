import importlib.util
import io
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("campaign", pathlib.Path(__file__).with_name("acquire-scanner-campaign.py"))
campaign = importlib.util.module_from_spec(spec)
spec.loader.exec_module(campaign)


class AdmissionTests(unittest.TestCase):
    def test_marker_stops_before_body(self):
        stream = io.BytesIO(b"safe source\n-----BEGIN PRIVATE KEY-----\nBODY_NOT_TO_READ\n")
        with self.assertRaises(ValueError):
            campaign.read_source(stream)
        self.assertEqual(stream.readline(), b"BODY_NOT_TO_READ\n")

    def test_text_bounds(self):
        for body in (b"x" * 33, b"a\x00b", b"\xff"):
            with self.assertRaises((ValueError, UnicodeError)):
                campaign.read_source(io.BytesIO(body), 32)

    def test_no_target_or_key_container_paths(self):
        for path in ("../a.py", "/a.py", "a/../b.py", "a\\b.py", ".git/a.py"):
            self.assertFalse(campaign.safe_path(path))
        self.assertFalse(campaign.selected("jwt-go", "rsa_test.go", "", ".go"))
        self.assertFalse(campaign.selected("jwt-go", "test/rsa.go", "", ".go"))
        self.assertFalse(campaign.selected("curl-crypto", "lib/anything.c", "lib/", ".c"))

    def test_network_redirect_closed(self):
        with self.assertRaises(ValueError):
            campaign.NoRedirect().redirect_request(None)


if __name__ == "__main__":
    unittest.main()
