# Developer Docs

This section is the developer-facing entry for `skills-scan`.

Use these documents in this order:

1. [Architecture](architecture.md): system shape, data flow, and generated artifacts.
2. [Scan Model](scan-model.md): how the scanner separates capability risk from unsafe behavior.
3. [Report Contract](report-contract.md): the fixed HTML report structure and compatibility expectations.
4. [Eval Guide](evals.md): how the pressure suite, trigger cases, and baselines fit into maintenance work.

Important entrypoint split:

- `run_skills_scan.py` writes rendered report files, including HTML.
- `scan_security_skills.py` is the payload builder and CLI JSON emitter.
- `rust-scanner` writes evidence JSON and Markdown only.

Additional reference:

- [Archived Deep Dive](../archive/skills-scan-安全检查原理分析.md): historical long-form analysis and background detail.
