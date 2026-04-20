# Eval Guide

`skills-scan` ships with eval fixtures, but eval mode is not the default operating mode.

## Real Scan First

Use real scans first:

```bash
python3 skills-scan/scripts/run_skills_scan.py --full-scan
```

Only run eval fixtures when you explicitly want regression coverage against known malicious or control patterns.

## Pressure Suite

The semantic pressure suite lives under:

- `skills-scan/evals/pressure_suite/`
- `skills-scan/evals/pressure_suite_cases.json`

Run it with:

```bash
python3 skills-scan/scripts/run_pressure_eval.py
```

This writes reports under:

- `skills-scan/_eval_reports/semantic_pressure/<timestamp>/`
- `skills-scan/_eval_reports/semantic_pressure/latest/`

## What It Verifies

The pressure suite compares expected fixture outcomes against actual scan results, including:

- minimum or maximum disposition expectations
- expected categories
- expected evidence kinds
- protected surface detection
- control-case behavior

It also runs an integrity check so that fixture directories and case definitions stay in sync.

## Maintenance Guidance

- treat evals as regression fixtures, not as user documentation
- keep fixture intent explicit and narrow
- do not rely on eval success alone; re-check real-scan behavior after major scanner changes
