# MarkupSafe public-source holdouts

Acquired 2026-10-05 for offline PQCScan scanner-quality measurement only.
Original tracked bytes, file modes, license notices and source headers remain
under each `repo/`. The catalog pins the exact file list, per-file test-only
SHA-256 and sorted-path/content snapshot identity. This is not an upstream
signature check, a recommended dependency or production/customer evidence.

The two unchanged `docs/changes.rst` heading underlines resemble Git conflict
markers. `.gitattributes` suppresses only those two diff hunks so the project
can run `git diff --check`; both files remain present, byte-pinned and
reviewable.

| Snapshot | Exact source | License in snapshot | Build-form difference |
| --- | --- | --- | --- |
| 2.1.5 | [Pallets GitHub tag](https://github.com/pallets/markupsafe/tree/fbba4acd0312826cec9cfe18371c7df07962cb65) | `LICENSE.rst`, BSD-3-Clause | `setup.cfg`, `setup.py`, requirements files and Python/C source |
| 3.0.4 | [Pallets GitHub tag](https://github.com/pallets/markupsafe/tree/ece26078ec168ebac69f02877238e68d4b376c91) | `LICENSE.txt`, BSD-3-Clause | `pyproject.toml`, `uv.lock`, Python/C source and an executable devcontainer helper |

The complete tracked trees contain 55 and 47 files, respectively. The
one-time fixed acquisition tool denies redirects, submodules, symlinks,
unsafe paths, binary or malformed text, private-key markers and resource
overflow. Ordinary tests never reacquire, import, build, execute or install
either version. Review the source and license in this local fixture before
using it as an answer-key example.

The author-drafted no-direct-crypto expectation is separate from the observed
scanner checkpoint. A non-author reviewer has not approved it. Text escaping
is a security-relevant application function, but it is not by itself a
cryptographic primitive. Neither release establishes a representative
enterprise application, active C-extension selection or installed runtime.
