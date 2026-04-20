# Report Contract

The generated HTML report is treated as a compatibility surface, not a disposable rendering detail.

## Primary Report Sections

The current HTML report is expected to preserve this fixed section order:

1. overview
2. data analysis
3. definitions
4. module guide
5. skill modules
6. footer note

## Required Interactive Elements

The report contract currently depends on these behaviors remaining present:

- sticky top navigation
- Chinese default with English toggle
- quick links
- type filters connected to data analysis and module views
- module cards with audit opinion, findings, and capability evidence

## Validation Entry Point

`skills-scan/scripts/validate_report_ui_contract.py` is the guardrail for this contract.

It checks for required markers such as:

- section ids like `overview`, `data-analysis`, `definitions`, `module-guide`, and `skills`
- language toggle and filter hooks
- rendering calls used by the current page logic

If you change report rendering, update the validator only when the new contract is intentional and reviewed.

## Output Expectations

The rendered report should remain useful as the main reviewer-facing artifact:

- high-level summary first
- concrete evidence trails preserved
- per-target opinion cards kept readable
- latest stable report entries available for local reuse
