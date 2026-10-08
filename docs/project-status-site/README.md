# PQCScan Project Atlas

A dated, self-contained status website. It makes no external asset requests and
does not read scan results, credentials, customer source or local runtime state.
The charts and labels describe implementation progress, not scan posture.

From the repository root on macOS:

```bash
python3 docs/project-status-site/serve.py --open
```

Or double-click `Open-PQCScan-Project-Atlas.command`. Open
<http://127.0.0.1:8768/project-status-site/> if your browser did not open.
The server binds only to `127.0.0.1`, serves allowlisted documentation file
types from `docs/` plus only the root `ROADMAP.md` and `TODOS.md`, and stays
in the terminal until you press `Ctrl+C`.
Starting it again reuses an existing atlas server; an unrelated process on
the port is refused. Use `--port 8769` to select another local port.

The site is a **2026-10-07 snapshot** refreshed against `main` commit `402a5db`. It is
not a live status service. Core sections and local source-document links work
without internet. GitHub links need a connection and repository access.
For a portable snapshot archive with selected primary documentation, run
`python3 scripts/package_project_status_site.py` from the repository root.
The ZIP is written under ignored `pqcscan-output/`; it is not a release or
qualification evidence package.
Before a deployment or compliance decision, re-read `docs/STATUS.md`,
`docs/PRODUCTION_QUALIFICATION_PLAN.md` and current live CI/provider evidence.
