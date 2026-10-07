"""Offline contract and loopback checks for the PQCScan project atlas."""

from __future__ import annotations

from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen
from zipfile import ZipFile


REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "docs" / "project-status-site"


class LinksAndIDs(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: list[str] = []
        self.links: list[str] = []
        self.assets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.append(values["id"])
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        if tag == "script" and values.get("src"):
            self.assets.append(values["src"])
        if tag == "link" and values.get("rel") == "stylesheet" and values.get("href"):
            self.assets.append(values["href"])


class ProjectStatusSiteTests(unittest.TestCase):
    def test_static_navigation_and_local_sources(self) -> None:
        html = (SITE / "index.html").read_text(encoding="utf-8")
        css = (SITE / "styles.css").read_text(encoding="utf-8")
        js = (SITE / "app.js").read_text(encoding="utf-8")
        parser = LinksAndIDs()
        parser.feed(html)
        self.assertEqual(len(parser.ids), len(set(parser.ids)))
        self.assertGreaterEqual(len(parser.ids), 8)
        for anchor in ("overview", "system", "delivered", "roadmap", "concerns", "dependencies", "qualification", "evidence"):
            self.assertIn(anchor, parser.ids)
            self.assertIn("#" + anchor, parser.links)
        for asset in parser.assets:
            self.assertFalse(urlsplit(asset).scheme, asset)
            self.assertTrue((SITE / asset).is_file(), asset)
        for link in parser.links:
            parsed = urlsplit(link)
            if parsed.scheme or link.startswith("#"):
                continue
            self.assertTrue((SITE / parsed.path).resolve().is_file(), link)
        self.assertEqual(html.count('class="risk-card"'), 11)
        self.assertIn('data-theme-choice="light"', html)
        self.assertIn('data-theme-choice="dark"', html)
        self.assertIn("localStorage", js)
        self.assertIn("prefers-reduced-motion", css)
        self.assertIn("connect-src 'none'", html)
        self.assertNotIn("https://fonts", html + css + js)
        self.assertIn("402a5db", html)

    def test_loopback_only_health_assets_and_denials(self) -> None:
        spec = importlib.util.spec_from_file_location("pqc_atlas_serve", SITE / "serve.py")
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        server = ThreadingHTTPServer(("127.0.0.1", 0), module.AtlasHandler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            for route in (module.HEALTH_PATH, "/project-status-site/", "/project-status-site/styles.css", "/project-status-site/app.js", "/STATUS.md", "/ROADMAP.md", "/TODOS.md"):
                with urlopen(base + route, timeout=3) as response:
                    self.assertEqual(response.status, 200, route)
                    self.assertTrue(response.read(128), route)
            with urlopen(base + module.HEALTH_PATH, timeout=3) as response:
                self.assertEqual(response.read(), module.HEALTH_BODY)
            for route in ("/.git/config", "/project-status-site/serve.py", "/project-status-site/no-such-file.md", "/%2e%2e/ROADMAP.md", "/project-status-site/index.html?anything=1"):
                with self.assertRaises(HTTPError, msg=route) as error:
                    urlopen(base + route, timeout=3)
                self.assertEqual(error.exception.code, 404)
                error.exception.close()
            reused = subprocess.run([sys.executable, str(SITE / "serve.py"), "--port", str(server.server_port)],
                                    capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual(reused.returncode, 0)
            self.assertIn("Reusing PQCScan Project Atlas", reused.stdout)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_unrelated_listener_is_not_reused(self) -> None:
        class OtherHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"another local service")

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), OtherHandler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            blocked = subprocess.run([sys.executable, str(SITE / "serve.py"), "--port", str(server.server_port)],
                                     capture_output=True, text=True, timeout=3, check=False)
            self.assertEqual(blocked.returncode, 1)
            self.assertIn("refusing to use another local service", blocked.stderr)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_portable_archive_has_unique_safe_members(self) -> None:
        spec = importlib.util.spec_from_file_location("pqc_atlas_package", REPO / "scripts" / "package_project_status_site.py")
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.main(), 0)
        with ZipFile(module.DESTINATION) as archive:
            names = archive.namelist()
            self.assertIsNone(archive.testzip())
            self.assertEqual(len(names), len(set(names)))
            self.assertIn("README_FIRST.txt", names)
            self.assertIn("docs/STATUS.md", names)
            self.assertIn("ROADMAP.md", names)
            self.assertIn("TODOS.md", names)
            self.assertIn("docs/project-status-site/index.html", names)
            self.assertFalse(any(".." in Path(name).parts or name.startswith("/") for name in names))
            self.assertTrue(archive.getinfo("docs/project-status-site/Open-PQCScan-Project-Atlas.command").external_attr >> 16 & 0o111)
            with tempfile.TemporaryDirectory(prefix="pqc-atlas-portable-") as temporary:
                archive.extractall(temporary)
                packed_site = Path(temporary) / "docs" / "project-status-site"
                packed_spec = importlib.util.spec_from_file_location("pqc_atlas_packed_serve", packed_site / "serve.py")
                self.assertIsNotNone(packed_spec)
                self.assertIsNotNone(packed_spec.loader)
                packed_module = importlib.util.module_from_spec(packed_spec)
                packed_spec.loader.exec_module(packed_module)
                server = ThreadingHTTPServer(("127.0.0.1", 0), packed_module.AtlasHandler)
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
                thread.start()
                try:
                    with urlopen(f"http://127.0.0.1:{server.server_port}/project-status-site/", timeout=3) as response:
                        self.assertIn(b"PQCScan", response.read(4096))
                    with urlopen(f"http://127.0.0.1:{server.server_port}/ROADMAP.md", timeout=3) as response:
                        self.assertIn(b"Roadmap", response.read(4096))
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
