#!/usr/bin/env python3
"""One-time fixed public test-fixture acquisition; never run by ordinary tests.

The two complete tracked trees are admitted in memory before any file is
published. No target source is imported, built, executed or printed. SHA-256
below identifies test-fixture bytes, not product posture or provenance trust.
"""

import hashlib
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1] / "testdata/public_holdouts/markupsafe"
REPOSITORY = "pallets/markupsafe"
MAX_FILE = 512 * 1024
MAX_TOTAL = 2 * 1024 * 1024
PRIVATE = re.compile(rb"-----BEGIN [^-\r\n]*PRIVATE KEY-----", re.I)
SPECS = (
    ("markupsafe-2.1.5", "2.1.5", "fbba4acd0312826cec9cfe18371c7df07962cb65", "LICENSE.rst", 55),
    ("markupsafe-3.0.4", "3.0.4", "ece26078ec168ebac69f02877238e68d4b376c91", "LICENSE.txt", 47),
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("redirect denied")


def read_bounded(response, limit):
    body = bytearray()
    while True:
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
    path = pathlib.PurePosixPath(value)
    return bool(value and not value.startswith("/") and str(path) == value
                and all(part not in (".", "..", ".git") for part in path.parts)
                and re.fullmatch(r"[A-Za-z0-9._/-]+", value))


def acquire():
    if ROOT.exists():
        raise ValueError("existing holdout is never overwritten")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def get(url, limit):
        if not url.startswith((f"https://api.github.com/repos/{REPOSITORY}/git/trees/",
                               f"https://raw.githubusercontent.com/{REPOSITORY}/")):
            raise ValueError("network authority denied")
        request = urllib.request.Request(url, headers={"User-Agent": "PQCScan-public-test-data"})
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise ValueError("public acquisition failed")
            return read_bounded(response, limit)

    admitted, catalog = {}, []
    total = 0
    for identifier, tag, commit, license_path, expected_count in SPECS:
        tree = json.loads(get(f"https://api.github.com/repos/{REPOSITORY}/git/trees/{commit}?recursive=1", MAX_FILE))
        if tree.get("truncated") is not False or tree.get("sha") != commit:
            raise ValueError("public tree identity or completeness changed")
        entries = tree.get("tree", [])
        if any(entry.get("type") not in ("blob", "tree") for entry in entries):
            raise ValueError("public tree contains a submodule or unsupported entry")
        blobs = [entry for entry in entries if entry.get("type") == "blob"]
        if len(blobs) != expected_count or any(entry.get("mode") not in ("100644", "100755")
                                                or not safe_path(entry.get("path", "")) for entry in blobs):
            raise ValueError("public tree contains an unadmitted file")
        paths = sorted(entry["path"] for entry in blobs)
        if len({path.lower() for path in paths}) != len(paths) or license_path not in paths:
            raise ValueError("public tree license or path collision")
        files, digest, records = {}, hashlib.sha256(), []
        for entry in sorted(blobs, key=lambda item: item["path"]):
            path = entry["path"]
            body = get(f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/{path}", MAX_FILE)
            files[path] = (body, entry["mode"])
            total += len(body)
            if total > MAX_TOTAL:
                raise ValueError("public holdout budget exceeded")
            digest.update(path.encode() + b"\x00" + body + b"\x00")
            records.append({"path": path, "mode": entry["mode"], "bytes": len(body),
                            "sha256": hashlib.sha256(body).hexdigest()})
        if len(files[license_path][0]) < 100:
            raise ValueError("public license unavailable")
        admitted[identifier] = files
        catalog.append({"id": identifier, "tag": tag, "repository": REPOSITORY, "commit": commit,
                        "license": license_path, "scope": "complete tracked public tree; not installed/runtime application",
                        "lane": "untuned-holdout", "files": records, "bytes": sum(len(x[0]) for x in files.values()),
                        "snapshot_sha256": digest.hexdigest()})

    ROOT.mkdir(parents=True)
    for identifier, files in admitted.items():
        for path, (body, mode) in files.items():
            destination = ROOT / identifier / "repo" / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as out:
                out.write(body)
            destination.chmod(0o755 if mode == "100755" else 0o644)
    with (ROOT / "catalog.json").open("x") as out:
        json.dump({"schema_version": "1.0.0", "purpose": "frozen public whole-tree holdout; no answer key",
                   "review_status": "author-prepared; non-author review pending", "versions": catalog}, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--acquire-public-test-data"]:
        sys.exit("usage: acquire-scanner-markupsafe-holdout.py --acquire-public-test-data")
    try:
        acquire()
    except Exception:
        sys.exit("Public holdout admission failed safely; no source/error body is printed.")
