#!/usr/bin/env python3
"""Explicit public test-data acquisition, never invoked by ordinary tests.

No credentials, git clones, archives, target execution or discovered URLs.
Private PEM markers stop a response before reading subsequent body lines.
SHA-256 below is test-fixture drift identity only, never product posture.
"""
import hashlib
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1] / "testdata/scanner_campaign"
MAX_FILE = 512 * 1024
MAX_TOTAL = 8 * 1024 * 1024
PRIVATE = re.compile(rb"-----BEGIN [^-\r\n]*PRIVATE KEY-----", re.I)
SPECS = [
    ("itsdangerous", "Python", "pallets/itsdangerous", "672971d66a2ef9f85151e53283113f33d642dabd", "LICENSE.txt", "src/itsdangerous/", ".py", "discovery"),
    ("jwt-go", "Go", "golang-jwt/jwt", "73c870b18e68b6e654b2b03f485aa3c9fab32cea", "LICENSE", "", ".go", "discovery"),
    ("spring-crypto", "Java", "spring-projects/spring-security", "1b17ecd7e6e5cfe1f74d3b8dfb22718fac246222", "LICENSE.txt", "crypto/src/main/java/", ".java", "discovery"),
    ("jsonwebtoken", "JavaScript", "auth0/node-jsonwebtoken", "b924272f29192e12926b5414546f7c5bfcc9579d", "LICENSE", "", ".js", "discovery"),
    ("jose", "TypeScript", "panva/jose", "2a3a5259683f21b8ae42181a33cdc812330104be", "LICENSE.md", "src/lib/", ".ts", "holdout"),
    ("curl-crypto", "C", "curl/curl", "52d6355bb81bf8435a72f44b12c76bd5c76eba7e", "COPYING", "lib/", ".c", "discovery"),
    ("poco-crypto", "C++", "pocoproject/poco", "9876c10177a29b987a7d8e9c3e15bce25a6e07ec", "LICENSE", "Crypto/src/", ".cpp", "discovery"),
    ("aspnet-identity", "C#", "dotnet/aspnetcore", "4449eb585c8c82b5cf0e6f5d88f7ba73cbcadf62", "LICENSE.txt", "src/Identity/Extensions.Core/src/", ".cs", "holdout"),
]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("redirect denied")


def read_source(response, limit=MAX_FILE):
    body = bytearray()
    while True:
        # Bound each line and refuse a marker before reading any following line.
        line = response.readline(min(4096, limit + 1 - len(body)))
        if not line:
            break
        if PRIVATE.search(line) or PRIVATE.search(bytes(body[-128:]) + line):
            raise ValueError("private marker: source not admitted")
        body.extend(line)
        if len(body) > limit or b"\x00" in line:
            raise ValueError("source exceeds text boundary")
    bytes(body).decode("utf-8-sig")
    return bytes(body)


def safe_path(value):
    p = pathlib.PurePosixPath(value)
    return bool(value and not value.startswith("/") and str(p) == value
                and all(x not in (".", "..", ".git") for x in p.parts)
                and not any(c in value for c in "\\\r\n\x00"))


def selected(identifier, path, prefix, suffix):
    if not safe_path(path) or not path.startswith(prefix) or not path.endswith(suffix):
        return False
    if identifier == "jsonwebtoken":
        return path in ("sign.js", "verify.js", "decode.js", "index.js") or path.startswith("lib/")
    if identifier == "curl-crypto":
        return path in ("lib/vtls/openssl.c", "lib/curl_sha512_256.c", "lib/sha256.c", "lib/md5.c", "lib/hmac.c")
    if identifier == "jwt-go":
        return "/" not in path and not path.endswith("_test.go")
    return not path.endswith("_test.go")


def acquire():
    if ROOT.exists():
        raise ValueError("existing campaign is never overwritten")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def get(url, limit):
        if not url.startswith(("https://api.github.com/repos/", "https://raw.githubusercontent.com/")):
            raise ValueError("network authority denied")
        request = urllib.request.Request(url, headers={"User-Agent": "PQCScan-public-test-data", "Accept": "application/vnd.github+json"})
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise ValueError("public acquisition failed")
            return read_source(response, limit)

    # Complete admission in memory before publishing any source. No partial
    # snapshot becomes an accepted catalog. No source body goes to stdout.
    admitted, catalog = {}, []
    for identifier, language, repo, commit, license_path, prefix, suffix, lane in SPECS:
        tree = json.loads(get(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1", 10 * 1024 * 1024))
        if tree.get("truncated") is not False:
            raise ValueError("incomplete public tree")
        entries = tree.get("tree", [])
        paths = sorted(x["path"] for x in entries if x.get("type") == "blob" and x.get("mode") == "100644"
                       and selected(identifier, x["path"], prefix, suffix))
        if not paths or len(paths) > 128:
            raise ValueError("invalid source scope")
        license_entry = [x for x in entries if x.get("path") == license_path and x.get("mode") == "100644"]
        if len(license_entry) != 1:
            raise ValueError("license unavailable")
        files, digest = {}, hashlib.sha256()
        for path in sorted(paths + [license_path]):
            body = get(f"https://raw.githubusercontent.com/{repo}/{commit}/{path}", MAX_FILE)
            files[path] = body
            digest.update(path.encode() + b"\x00" + body + b"\x00")
        size = sum(map(len, files.values()))
        if size > MAX_TOTAL or sum(len(b) for fs in admitted.values() for b in fs.values()) + size > 24 * 1024 * 1024:
            raise ValueError("campaign budget exceeded")
        admitted[identifier] = files
        catalog.append(dict(id=identifier, language=language, repository=repo, commit=commit,
                            license=license_path, scope="selected production source; not whole repository",
                            lane=lane, files=sorted(files), bytes=size, snapshot_sha256=digest.hexdigest()))
        print(f"ADMITTED {identifier}: {len(paths)} source files + license", flush=True)
    ROOT.mkdir()
    for identifier, files in admitted.items():
        for path, body in files.items():
            destination = ROOT / identifier / "repo" / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as out:
                out.write(body)
    with (ROOT / "catalog.json").open("x") as out:
        json.dump(dict(schema_version="1.0.0", purpose="public discovery; no full accuracy oracle", repositories=catalog), out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--acquire-public-test-data"]:
        sys.exit("usage: acquire-scanner-campaign.py --acquire-public-test-data")
    try:
        acquire()
    except Exception:
        sys.exit("Public campaign admission failed safely; no source/error body is printed.")
