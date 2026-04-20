# 16YUN Skills Security Review

This directory is the self-contained local Codex skill package for `yun16-skills-security-review`.

Contents:

- `SKILL.md`: Codex skill entrypoint
- `manifest.json`: package metadata
- `agents/interface.yaml`: display metadata
- `scripts/prepare_review_context.py`: helper for summarizing scanner evidence
- `templates/final-report-template.md`: final report skeleton

Default workflow is now:

- real scan by default
- eval mode only on explicit user request
- maintainer enhancement loop runs `eval -> real`

If you later want to install it into a Codex local skills root, copy this whole directory as-is.
