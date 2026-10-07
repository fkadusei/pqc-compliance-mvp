#!/usr/bin/env python3
"""Package the dated, public-document-only PQCScan atlas for local use."""

from __future__ import annotations

from pathlib import Path
import stat
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


REPO = Path(__file__).resolve().parent.parent
DESTINATION = REPO / "pqcscan-output" / "project-status-atlas-2026-10-07.zip"
FILES = (
    "ROADMAP.md",
    "TODOS.md",
    "docs/project-status-site/index.html",
    "docs/project-status-site/styles.css",
    "docs/project-status-site/app.js",
    "docs/project-status-site/serve.py",
    "docs/project-status-site/Open-PQCScan-Project-Atlas.command",
    "docs/project-status-site/README.md",
    "docs/PROJECT_CHARTER.md",
    "docs/DOCUMENTATION_HOME.md",
    "docs/STATUS.md",
    "docs/SCANNER_QUALITY.md",
    "docs/THREAT_MODEL.md",
    "docs/PRODUCTION_QUALIFICATION_PLAN.md",
    "docs/VALIDATION.md",
    "docs/adr/0263-receiver-first-finding-source-context.md",
    "docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html",
)
NOTICE = """PQCScan Project Atlas — 2026-10-07 snapshot

Extract this archive. In Terminal, from the extracted directory, run:

    python3 docs/project-status-site/serve.py --open

Or double-click docs/project-status-site/Open-PQCScan-Project-Atlas.command.
The site uses only a loopback HTTP server and has no external assets.
This archive includes selected public documentation snapshots, not runtime
configuration, scans, customer material, credentials or private review files.
GitHub links require internet and repository access. Source documents linked
from these selected snapshots but not in this archive may be unavailable.
This status map does not qualify a production deployment.
"""


def add_bytes(archive: ZipFile, name: str, body: bytes, executable: bool = False) -> None:
    info = ZipInfo(name, date_time=(2026, 10, 7, 12, 0, 0))
    info.compress_type = ZIP_DEFLATED
    info.external_attr = ((0o755 if executable else 0o644) | stat.S_IFREG) << 16
    archive.writestr(info, body)


def main() -> int:
    seen: set[str] = set()
    DESTINATION.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with ZipFile(DESTINATION, "w") as archive:
        for name in FILES:
            if name in seen:
                raise ValueError("duplicate archive member")
            seen.add(name)
            source = REPO / name
            if source.is_symlink() or not source.is_file() or source.stat().st_size > 2_000_000:
                raise ValueError(f"missing, linked or oversized source: {name}")
            add_bytes(archive, name, source.read_bytes(), executable=name.endswith((".py", ".command")))
        add_bytes(archive, "README_FIRST.txt", NOTICE.encode("utf-8"))
        if len(archive.namelist()) != len(set(archive.namelist())):
            raise ValueError("archive member identities are not unique")
    print(DESTINATION)
    return 0


if __name__ == "__main__":
    sys.exit(main())
