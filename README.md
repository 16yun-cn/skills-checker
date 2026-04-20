# Skills Scan

`skills-scan` is the active security-first audit implementation for local skill libraries and AI workbench surfaces.

[中文说明](docs/skills-scan/skills-scan-安全检查原理分析.md)

All active code, evals, and scanner flows live under `skills-scan/`.

It scans skill packages and supported workbench configuration targets, separates `capability risk` from `unsafe behavior`, and renders a bilingual HTML audit report with:

- global overview
- type-based data analysis
- per-module audit opinion cards
- concrete evidence trails with paths, lines, evidence kind, and confidence

## Architecture And Guidance

These notes capture the long-lived operating model behind `skills-scan`.

- Solution architecture: `reports/solution-architecture.md`
- Security principles: `references/security-principles.md`
- Detection taxonomy: `references/detection-taxonomy.md`
- Report blueprint: `references/report-blueprint.md`
- Report UI contract: `references/report-ui-contract.md`

## What It Audits

- local skill packages discovered by `SKILL.md`
- supported Codex and Claude workbench surfaces
- project-level agent surfaces such as `AGENTS.md`, `CLAUDE.md`, and selected `.claude/.codex` files

## Core Output

The main runner writes runtime outputs:

- `report.json`
- `report.md`
- `report.html`

Generated reports, evidence snapshots, and caches are intentionally gitignored in this repository.

## Quick Start

```bash
cd skills-scan
python3 scripts/run_skills_scan.py --full-scan
```

Rust evidence scanner:

```bash
rtk python3 skills-scan/scripts/discover_scan_roots.py
rtk cargo run --manifest-path skills-scan/rust-scanner/Cargo.toml -- --full-scan <root1> <root2> ...
```

The Rust scanner writes:

- `_skills_scan_reports/<timestamp>/evidence-report.json`
- `_skills_scan_reports/<timestamp>/evidence-report.md`
- `_skills_scan_reports/evidence-latest/evidence-report.json`

The Rust scanner is intentionally evidence-first. Its provisional scoring and disposition fields are intermediate analysis only. Final human-facing conclusions are expected to be produced by the Codex or Claude review skills after secondary audit.

Validate the current report UI contract against a generated local report:

```bash
rtk python3 skills-scan/scripts/validate_report_ui_contract.py \
  skills-scan/_skills_scan_reports/full-library-latest/report.html
```

## Key Files

- `SKILL.md`
- `references/security-principles.md`
- `references/detection-taxonomy.md`
- `references/report-blueprint.md`
- `references/report-ui-contract.md`
- `scripts/scan_security_skills.py`
- `scripts/render_security_report.py`
- `scripts/run_skills_scan.py`

## Notes

- This repository separates broad permissions from confirmed unsafe behavior.
- The current report UI is treated as a fixed contract and should not drift silently.
- Runtime outputs are not part of the committed project structure.
