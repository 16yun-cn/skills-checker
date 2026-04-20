# Skills Scan

`skills-scan` audits local skill libraries and AI workbench surfaces before they are installed, enabled, or executed.

[中文说明](README.zh-CN.md) | [Development Docs](docs/dev/README.md)

All active scanner code, eval fixtures, and report rendering live under `skills-scan/`.

## What It Solves

`skills-scan` is designed for one job: inspect skill packages and nearby workbench surfaces as untrusted code plus untrusted instructions.

It helps answer:

- does this target only look powerful, or does it show unsafe behavior
- does it touch privacy, credentials, exfiltration, execution chains, or persistence
- which findings need manual review first

## What It Audits

- local skill packages discovered by `SKILL.md`
- supported Codex and Claude workbench surfaces
- project-level agent surfaces such as `AGENTS.md`, `CLAUDE.md`, and selected `.claude/.codex` files

## Outputs

The main scan writes:

- `report.json`
- `report.md`
- `report.html`

Latest report entries are synced to:

- `skills-scan/_skills_scan_reports/full-library-latest/`
- `skills-scan/_skills_scan_reports/changed-only-latest/`

Generated reports, caches, and build artifacts are intentionally gitignored.

## Quick Start

Run a full real scan from the repository root:

```bash
python3 skills-scan/scripts/run_skills_scan.py --full-scan
```

Validate the generated HTML report contract:

```bash
python3 skills-scan/scripts/validate_report_ui_contract.py \
  skills-scan/_skills_scan_reports/full-library-latest/report.html
```

Run the malicious-fixture pressure suite only when you explicitly want eval coverage:

```bash
python3 skills-scan/scripts/run_pressure_eval.py
```

## Reading Results

Use the HTML report as the primary artifact. It summarizes:

- overall disposition and risk distribution
- type-based analysis across scanned targets
- per-module opinion cards and evidence trails
- concrete findings with paths, lines, evidence kinds, and confidence

## Documentation

- User guide (Chinese): [README.zh-CN.md](README.zh-CN.md)
- Developer docs: [docs/dev/README.md](docs/dev/README.md)
- Archived deep-dive analysis: [docs/archive/skills-scan-安全检查原理分析.md](docs/archive/skills-scan-安全检查原理分析.md)
