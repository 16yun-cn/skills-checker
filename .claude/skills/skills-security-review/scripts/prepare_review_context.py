#!/usr/bin/env python3

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: prepare_review_context.py <evidence-report.json>", file=sys.stderr)
        return 2
    path = Path(argv[0]).expanduser().resolve()
    payload = json.loads(path.read_text(encoding="utf-8"))
    print("# Codex Review Context")
    print(f"- Evidence report: `{path}`")
    print(f"- Generated at: `{payload.get('generated_at_utc', '')}`")
    print(f"- Scanner version: `{payload.get('scanner_version', '')}`")
    print(f"- Target count: `{payload.get('target_count', 0)}`")
    print("")
    print("## Highest-Risk Targets")
    for target in payload.get("targets", [])[:8]:
        assessment = target.get("provisional_assessment", {})
        print(
            f"- `{target.get('declared_name', '')}` "
            f"`{assessment.get('provisional_disposition', '')}` "
            f"capability `{assessment.get('capability_risk_score', 0)}` "
            f"unsafe `{assessment.get('unsafe_behavior_score', 0)}` "
            f"findings `{target.get('finding_count', 0)}`"
        )
    print("")
    print("## Review Instructions")
    print("- Remove Rust findings that are contextual, declared, bounded, or unsupported by file evidence.")
    print("- Add missed findings if original files show stronger evidence than the scanner emitted.")
    print("- Every final finding must cite a Rust finding id or an original file path with line evidence.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
