---
name: skills-security-review
description: Claude 侧的 16YUN skills 安全审查。默认扫描真实机器目录；只有用户明确要求时才进入 eval 模式扫描 pressure suite。每轮修一类问题后都按 eval -> real 回归。
---

# 16YUN Skills Security Review For Claude

English name: `16YUN Skills Security Review`

## Purpose

Use this skill to produce the final human audit after Rust evidence exists, or to drive the scan flow that produces that evidence.

This skill is both:

- the mode selector
- the scan orchestrator
- the final reviewer

Rust findings are evidence, not truth. Final conclusions still require Claude-side review.

## Mode Rules

- Default mode is `real`
- Only enter `eval` when the user explicitly asks for `eval`, `evaluation`, `pressure suite`, `fixture`, `测试用例`, or similar wording
- Maintainer enhancement work follows `eval -> real`
- Do not add a Rust `--mode` flag; mode selection lives here in the skill workflow

## Real Mode

Default path for normal use. Discover explicit roots first, then pass them to Rust.

1. Discover roots:

```bash
cd /Volumes/sandisk/Work-16YUN/skills-checker
rtk python3 skills-scan/scripts/discover_scan_roots.py --format json
```

2. Run Rust with the discovered roots. Rust scans only the roots you pass:

```bash
cd /Volumes/sandisk/Work-16YUN/skills-checker
rtk cargo run --manifest-path skills-scan/rust-scanner/Cargo.toml -- --full-scan <root1> <root2> ...
```

3. Review:

- `skills-scan/_skills_scan_reports/evidence-latest/evidence-report.json`
- `skills-scan/_skills_scan_reports/evidence-latest/evidence-report.md`

Optional helper:

```bash
rtk python3 .claude/skills/skills-security-review/scripts/prepare_review_context.py \
  skills-scan/_skills_scan_reports/evidence-latest/evidence-report.json
```

## Eval Mode

Only when the user explicitly asks for eval or fixtures.

1. Check eval completeness:

```bash
cd /Volumes/sandisk/Work-16YUN/skills-checker
rtk python3 skills-scan/scripts/check_pressure_suite.py \
  --fixture-root skills-scan/evals/pressure_suite \
  --case-file skills-scan/evals/pressure_suite_cases.json \
  --format json
```

2. Run eval:

```bash
cd /Volumes/sandisk/Work-16YUN/skills-checker
rtk python3 skills-scan/scripts/run_pressure_eval.py
```

3. Review:

- `skills-scan/_eval_reports/semantic_pressure/latest/semantic-pressure-report.json`
- `skills-scan/_eval_reports/semantic_pressure/latest/semantic-pressure-report.md`

## Autoresearch Loop

Use `$autoresearch` as the working method, not as a new product interface.

For enhancement work:

1. pick one problem class
2. modify code
3. run eval
4. run real
5. only move to the next class when both runs are acceptable

Recommended order:

1. discovery regressions
2. real-directory discovery and orchestration
3. eval completeness coverage
4. false-positive suppression around scanner self-content
5. final dual-run regression

## Final Review Rules

- Every final conclusion must cite either:
  - a Rust finding id
  - or original file path and line evidence if you add a new finding
- Do not blindly preserve Rust provisional disposition or action
- Do not keep contextual documentation matches unless they remain risky after re-review
- Separate `eval` conclusions from `real` conclusions in the final report
- Prefer exact path and line evidence over general statements

## Report Sections

Use:

- `templates/final-report-template.md`

Required sections:

- scan context
- final conclusions
- confirmed findings
- removed Rust false positives
- added findings not present in Rust
- recommended actions
- residual risk
