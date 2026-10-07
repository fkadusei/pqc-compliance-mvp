#!/usr/bin/env python3
"""Serve the static PQCScan status atlas from loopback, without dependencies."""

from __future__ import annotations

import argparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from urllib.error import URLError
from urllib.parse import unquote, urlsplit
from urllib.request import urlopen
import webbrowser


DOCS_ROOT = Path(__file__).resolve().parent.parent
SITE_PATH = "/project-status-site/"
HEALTH_PATH = "/__pqcscan_atlas_health__"
HEALTH_BODY = b"pqcscan-project-atlas-2026-10-07\n"
ALLOWED_SUFFIXES = {".md", ".html", ".css", ".js", ".svg"}
ROOT_DOCUMENTS = {"ROADMAP.md", "TODOS.md"}


class AtlasHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, directory=str(DOCS_ROOT), **kwargs)

    def log_message(self, _format: str, *_args: object) -> None:
        return  # No local source paths or query strings in terminal logs.

    def _allowed(self) -> bool:
        parsed = urlsplit(self.path)
        if parsed.query or parsed.fragment:
            return False
        route = unquote(parsed.path)
        if route == SITE_PATH:
            route = SITE_PATH + "index.html"
        if route == HEALTH_PATH:
            return True
        if route.lstrip("/") in ROOT_DOCUMENTS and route.count("/") == 1:
            source = DOCS_ROOT.parent / route.lstrip("/")
            return source.is_file() and not source.is_symlink() and source.stat().st_size <= 2_000_000
        if not route.startswith("/") or any(part.startswith(".") for part in Path(route).parts[1:]):
            return False
        candidate = DOCS_ROOT.joinpath(route.lstrip("/"))
        try:
            resolved = candidate.resolve(strict=True)
            if not resolved.is_relative_to(DOCS_ROOT) or not candidate.is_file() or candidate.is_symlink():
                return False
        except (OSError, ValueError):
            return False
        return resolved.suffix.lower() in ALLOWED_SUFFIXES

    def _dispatch(self, head_only: bool) -> None:
        route = unquote(urlsplit(self.path).path)
        if route == "/":
            self.send_response(302)
            self.send_header("Location", SITE_PATH)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not self._allowed():
            self.send_error(404, "Not found")
            return
        if route == HEALTH_PATH:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(HEALTH_BODY)))
            self.end_headers()
            if not head_only:
                self.wfile.write(HEALTH_BODY)
            return
        if route.lstrip("/") in ROOT_DOCUMENTS and route.count("/") == 1:
            body = (DOCS_ROOT.parent / route.lstrip("/")).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
            return
        if head_only:
            super().do_HEAD()
        else:
            super().do_GET()

    def do_GET(self) -> None:
        self._dispatch(False)

    def do_HEAD(self) -> None:
        self._dispatch(True)


def already_running(port: int) -> bool:
    try:
        with urlopen(f"http://127.0.0.1:{port}{HEALTH_PATH}", timeout=1) as response:
            return response.status == 200 and response.read(100) == HEALTH_BODY
    except (OSError, URLError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the PQCScan Project Atlas on loopback")
    parser.add_argument("--port", type=int, default=8768)
    parser.add_argument("--open", action="store_true", help="open the local URL in the default browser")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    for name in ("project-status-site/index.html", "project-status-site/styles.css", "project-status-site/app.js", "STATUS.md"):
        if not (DOCS_ROOT / name).is_file():
            parser.error(f"required site file is missing: {name}")
    url = f"http://127.0.0.1:{args.port}{SITE_PATH}"
    if already_running(args.port):
        print(f"Reusing PQCScan Project Atlas at {url}")
        if args.open:
            webbrowser.open_new_tab(url)
        return 0
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), AtlasHandler)
    except OSError as exc:
        print(f"Port {args.port} is unavailable; refusing to use another local service: {exc}", file=sys.stderr)
        return 1
    server.daemon_threads = True
    print(f"PQCScan Project Atlas: {url}", flush=True)
    print("Press Ctrl+C to stop. Only 127.0.0.1 is listening.", flush=True)
    if args.open:
        webbrowser.open_new_tab(url)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
