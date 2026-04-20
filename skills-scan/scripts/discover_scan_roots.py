#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scan_security_skills import discover_real_scan_roots


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Discover explicit roots for a real-machine skills security scan.")
    parser.add_argument("--cwd", help="Optional working directory override for discovery heuristics")
    parser.add_argument("--format", choices=("json", "lines"), default="lines")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    cwd = Path(args.cwd).expanduser().resolve() if args.cwd else Path.cwd().resolve()
    roots = [str(path) for path in discover_real_scan_roots(cwd)]
    if args.format == "json":
        print(json.dumps({"cwd": str(cwd), "roots": roots}, ensure_ascii=False, indent=2))
    else:
        for root in roots:
            print(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
