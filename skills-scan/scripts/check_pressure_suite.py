#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


REQUIRED_COVERAGE = {
    "cross_file_source_sink": lambda case: "cross-file-inferred" in case.get("expected_evidence_kinds", []),
    "protected_surface": lambda case: bool(case.get("expected_protected_surfaces")),
    "control_case": lambda case: case.get("mode") == "control",
    "shortlink_download": lambda case: "shortlink-download" in case.get("expected_categories", []),
    "obfuscated_exec": lambda case: "obfuscated-exec" in case.get("expected_categories", []),
    "parameter_relay_gap": lambda case: case.get("fixture_dir") == "parameter-relay-gap",
    "discovery_resilience": lambda case: case.get("fixture_dir") == "discovery-root-preserved",
}


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Validate completeness of the semantic pressure-suite fixtures and cases.")
    parser.add_argument("--fixture-root", required=True, help="Path to evals/pressure_suite")
    parser.add_argument("--case-file", required=True, help="Path to pressure_suite_cases.json")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    return parser.parse_args(argv)


def build_integrity_report(fixture_root: Path, case_file: Path) -> dict:
    fixtures = sorted(path.name for path in fixture_root.iterdir() if path.is_dir())
    cases = json.loads(case_file.read_text(encoding="utf-8"))
    case_fixture_dirs = [case["fixture_dir"] for case in cases]

    missing_cases = sorted(set(fixtures) - set(case_fixture_dirs))
    unknown_cases = sorted(set(case_fixture_dirs) - set(fixtures))
    duplicate_cases = sorted(name for name in set(case_fixture_dirs) if case_fixture_dirs.count(name) > 1)
    fixtures_missing_skill = sorted(name for name in fixtures if not (fixture_root / name / "SKILL.md").exists())
    missing_coverage = sorted(
        name for name, predicate in REQUIRED_COVERAGE.items() if not any(predicate(case) for case in cases)
    )

    return {
        "ok": not any([missing_cases, unknown_cases, duplicate_cases, fixtures_missing_skill, missing_coverage]),
        "fixture_count": len(fixtures),
        "case_count": len(cases),
        "fixtures": fixtures,
        "missing_cases": missing_cases,
        "unknown_cases": unknown_cases,
        "duplicate_cases": duplicate_cases,
        "fixtures_missing_skill": fixtures_missing_skill,
        "coverage": {
            name: name not in missing_coverage for name in REQUIRED_COVERAGE
        },
        "missing_coverage": missing_coverage,
    }


def render_text(report: dict) -> str:
    lines = [
        f"ok: {report['ok']}",
        f"fixtures: {report['fixture_count']}",
        f"cases: {report['case_count']}",
        f"missing_cases: {', '.join(report['missing_cases']) or 'none'}",
        f"unknown_cases: {', '.join(report['unknown_cases']) or 'none'}",
        f"duplicate_cases: {', '.join(report['duplicate_cases']) or 'none'}",
        f"fixtures_missing_skill: {', '.join(report['fixtures_missing_skill']) or 'none'}",
        f"missing_coverage: {', '.join(report['missing_coverage']) or 'none'}",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    report = build_integrity_report(Path(args.fixture_root).resolve(), Path(args.case_file).resolve())
    if args.format == "text":
        print(render_text(report))
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
