# Architecture

`skills-scan` is organized around a simple pipeline:

1. Discover scan roots.
2. Build a scan payload from those roots.
3. Score each target across capability risk and unsafe behavior.
4. Render JSON, Markdown, and HTML reports.
5. Sync stable "latest" report entries for local browsing and reuse.

## Main Entry Points

- `skills-scan/scripts/run_skills_scan.py`
  - primary real-scan entry
  - accepts explicit roots or discovers them automatically
  - writes timestamped reports plus `full-library-latest` or `changed-only-latest`
- `skills-scan/scripts/scan_security_skills.py`
  - payload builder and scan logic
- `skills-scan/scripts/render_security_report.py`
  - renders Markdown and HTML from the scan payload
- `skills-scan/scripts/validate_report_ui_contract.py`
  - checks that generated HTML still satisfies the current UI contract

## Discovery And Scan Flow

When explicit roots are not provided, the Python runner discovers real scan roots and passes them into the scan layer.

The scan is expected to cover:

- local skill directories containing `SKILL.md`
- supported workbench configuration bundles
- project-level agent surfaces such as `AGENTS.md`, `CLAUDE.md`, and selected `.claude/.codex` files

The implementation is deliberately evidence-first. It records why a target is risky or unsafe instead of only assigning a label.

## Output Model

The primary real scan writes:

- `report.json`
- `report.md`
- `report.html`

These are written under:

- `skills-scan/_skills_scan_reports/<timestamp>/`

Stable copies are also maintained under:

- `skills-scan/_skills_scan_reports/full-library-latest/`
- `skills-scan/_skills_scan_reports/changed-only-latest/`

## Maintenance Boundaries

- Real scans are the default operating mode.
- Eval fixtures are secondary and should not replace real-scan verification.
- Generated reports, caches, and build outputs are runtime artifacts, not source documents.
