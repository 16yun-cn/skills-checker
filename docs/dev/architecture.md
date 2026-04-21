# Architecture

`skills-scan` is organized around a simple pipeline:

1. Discover scan roots.
2. Build a scan payload from those roots.
3. Score each target across capability risk and unsafe behavior.
4. Optionally render report files from that payload.
5. Sync stable "latest" report entries for local browsing and reuse.

## Main Entry Points

- `skills-scan/scripts/run_skills_scan.py`
  - primary real-scan entry
  - accepts explicit roots or discovers them automatically
  - writes timestamped `report.json`, `report.md`, and `report.html`
  - updates either `full-library-latest` or `changed-only-latest`
- `skills-scan/scripts/scan_security_skills.py`
  - payload builder and scan logic
  - CLI form prints JSON to stdout
- `skills-scan/scripts/render_security_report.py`
  - renders Markdown and HTML from the scan payload
- `skills-scan/scripts/validate_report_ui_contract.py`
  - checks that generated HTML still satisfies the current UI contract
- `skills-scan/rust-scanner`
  - lower-level evidence scanner
  - writes `evidence-report.json` and `evidence-report.md`
  - syncs `evidence-latest`
  - does not generate HTML

## Discovery And Scan Flow

When explicit roots are not provided, the Python runner discovers real scan roots and passes them into the scan layer.

The scan is expected to cover:

- local skill directories containing `SKILL.md`
- supported workbench configuration bundles
- project-level agent surfaces such as `AGENTS.md`, `CLAUDE.md`, and selected `.claude/.codex` files

The implementation is deliberately evidence-first. It records why a target is risky or unsafe instead of only assigning a label.

## Output Model

`run_skills_scan.py` writes:

- `report.json`
- `report.md`
- `report.html`

These are written under:

- `skills-scan/_skills_scan_reports/<timestamp>/`

Stable copies are also maintained under:

- `skills-scan/_skills_scan_reports/full-library-latest/`
- `skills-scan/_skills_scan_reports/changed-only-latest/`

`scan_security_skills.py` does not write these files. It emits JSON payload directly to stdout.

The Rust scanner writes:

- `evidence-report.json`
- `evidence-report.md`

under:

- `skills-scan/_skills_scan_reports/<timestamp>/`
- `skills-scan/_skills_scan_reports/evidence-latest/`

## Maintenance Boundaries

- Real scans are the default operating mode.
- Eval fixtures are secondary and should not replace real-scan verification.
- Generated reports, caches, and build outputs are runtime artifacts, not source documents.
