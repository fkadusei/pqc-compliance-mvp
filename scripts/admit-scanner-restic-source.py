#!/usr/bin/env python3
"""One-time, offline admission of the reviewed restic source selection.

This never runs target code or fetches network content. The selected source
files are fully checked before publication under testdata. SHA-256 below is a
test-fixture drift identity, not upstream authenticity or product posture.
"""

import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile


COMMIT = "12875cc48ed34111f71fe94a24a47ad11660f3a4"
DEST = pathlib.Path(__file__).resolve().parents[1] / "testdata/public_repositories/restic-v0.19.0-source"
ROOT_FILES = {"go.mod", "go.sum", "LICENSE", "README.md"}
EXTRAS = {
    ".github/workflows/codespell.yml",
    ".github/workflows/docker.yml",
    ".github/workflows/tests.yml",
    "docker/README.md",
}
EXPECTED_FILES = 544
EXPECTED_GO = 536
MAX_FILE = 512 * 1024
MAX_TOTAL = 8 * 1024 * 1024
PRIVATE = re.compile(rb"-----BEGIN [^-\r\n]*PRIVATE KEY-----", re.I)
SAFE_PATH = re.compile(r"[A-Za-z0-9._/-]+\Z")


def fail(message):
    raise ValueError(message)


def git(source, *args):
    try:
        result = subprocess.run(
            ["git", "-C", str(source), *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise ValueError("source Git identity unavailable") from exc
    return result.stdout


def selected(path):
    return path.endswith(".go") or path in ROOT_FILES or path in EXTRAS


def safe_path(path):
    return bool(path and not path.startswith("/") and SAFE_PATH.fullmatch(path)
                and all(part not in ("", ".", "..", ".git") for part in path.split("/")))


def tree_selection(source):
    entries = git(source, "ls-tree", "-r", "-z", "HEAD").split(b"\x00")
    result = {}
    for entry in entries:
        if not entry:
            continue
        header, raw_path = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split(" ")
        path = raw_path.decode("utf-8")
        if not selected(path):
            continue
        if not safe_path(path) or kind != "blob" or mode not in ("100644", "100755"):
            fail("selected source has an unsafe tree entry")
        if path in result:
            fail("selected source has duplicate paths")
        result[path] = (mode, oid)
    if len(result) != EXPECTED_FILES or sum(path.endswith(".go") for path in result) != EXPECTED_GO:
        fail("selected source inventory changed")
    if not ROOT_FILES.issubset(result) or not EXTRAS.issubset(result):
        fail("selected source is missing a reviewed path")
    if len({path.casefold() for path in result}) != len(result):
        fail("selected source has case-colliding paths")
    return result


def disk_selection(source):
    paths = []
    for parent, dirs, files in os.walk(source, followlinks=False):
        parent_path = pathlib.Path(parent)
        if parent_path == source:
            dirs[:] = [name for name in dirs if name != ".git"]
        for name in dirs:
            if not stat.S_ISDIR((parent_path / name).lstat().st_mode):
                fail("selected source contains a linked or non-directory path")
        for name in files:
            path = parent_path / name
            if not stat.S_ISREG(path.lstat().st_mode):
                fail("selected source contains a linked or non-regular file")
            relative = path.relative_to(source).as_posix()
            if not safe_path(relative):
                fail("selected source has an unsafe disk path")
            paths.append(relative)
    return sorted(paths)


def read_safe(path, size):
    if size > MAX_FILE:
        fail("selected source exceeds file-size limit")
    body = bytearray()
    with path.open("rb") as stream:
        while True:
            line = stream.readline(4096)
            if not line:
                break
            if PRIVATE.search(bytes(body[-128:]) + line) or b"\x00" in line:
                fail("selected source contains private-key marker or binary data")
            body.extend(line)
            if len(body) > MAX_FILE:
                fail("selected source exceeds file-size limit")
    if len(body) != size:
        fail("selected source size changed")
    try:
        body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("selected source is not UTF-8 text") from exc
    return bytes(body)


def admit(source):
    if not source.is_absolute() or source.is_symlink() or not source.is_dir():
        fail("source must be an absolute, regular directory")
    if DEST.exists():
        fail("existing public source snapshot is never overwritten")
    if git(source, "rev-parse", "HEAD").decode("ascii").strip() != COMMIT:
        fail("source commit is not the reviewed revision")
    if git(source, "status", "--porcelain"):
        fail("source checkout is modified")
    expected = tree_selection(source)
    if disk_selection(source) != sorted(expected):
        fail("source disk inventory differs from the pinned tree selection")

    admitted, records, digest, total = {}, [], hashlib.sha256(), 0
    for path in sorted(expected):
        mode, oid = expected[path]
        size = (source / path).stat().st_size
        body = read_safe(source / path, size)
        if hashlib.sha1(b"blob " + str(len(body)).encode() + b"\x00" + body).hexdigest() != oid:
            fail("selected source differs from the pinned Git tree")
        total += len(body)
        if total > MAX_TOTAL:
            fail("selected source exceeds aggregate-size limit")
        admitted[path] = (mode, body)
        digest.update(path.encode("utf-8") + b"\x00" + body + b"\x00")
        records.append({
            "path": path,
            "mode": mode,
            "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        })

    catalog = {
        "schema_version": "1.0.0",
        "repository": "restic/restic",
        "tag": "v0.19.0",
        "commit": COMMIT,
        "scope": "reviewed 544-file sparse source selection; not whole upstream tree or runtime build",
        "license": "LICENSE",
        "review_status": "independent Stage 1, Stage 2 and scope addendum retained outside Git",
        "files": records,
        "bytes": total,
        "snapshot_sha256": digest.hexdigest(),
    }
    DEST.parent.mkdir(parents=True, exist_ok=True)
    stage = pathlib.Path(tempfile.mkdtemp(prefix=".restic-admit-", dir=DEST.parent))
    try:
        for path, (mode, body) in admitted.items():
            output = stage / "repo" / path
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as stream:
                stream.write(body)
            output.chmod(0o755 if mode == "100755" else 0o644)
        (stage / "catalog.json").write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        stage.rename(DEST)
    except BaseException:
        shutil.rmtree(stage)
        raise
    print("admitted exact restic source selection: 544 files, 536 Go files")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        fail("usage: admit-scanner-restic-source.py ABSOLUTE_PINNED_CHECKOUT")
    admit(pathlib.Path(sys.argv[1]))
