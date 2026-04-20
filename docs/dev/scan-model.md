# Scan Model

This document captures the developer-facing model behind `skills-scan` without repeating the archived long-form theory writeup.

## Core Separation

Every target is judged on two separate layers:

- capability risk: what the target can access, execute, or influence
- unsafe behavior: what the target appears to actually do with sensitive data, execution chains, or boundary-sensitive actions

This split is intentional. Powerful targets are not automatically unsafe.

## What The Scanner Looks For

Typical capability signals include:

- file reads
- command execution
- environment access
- network access
- remote installation
- persistence or automation hooks

Typical unsafe-behavior signals include:

- privacy or credential reads
- source-to-sink chains toward external exfiltration
- download-then-execute patterns
- staged or obfuscated execution
- deceptive boundary-crossing behavior

## Evidence Model

The scanner is designed to produce evidence-backed findings rather than vague suspicion.

Per target, the report should retain:

- exact path
- finding category
- severity and rationale
- evidence kind
- confidence
- recommended action

This is why the HTML report is the primary review artifact.

## Decision Logic

Disposition is derived from the combined picture, not from a single permission:

- `safe`
- `risky`
- `suspicious`
- `unsafe`
- `critical`

The important rule is consistency:

- broad permissions alone should not escalate a target to an unsafe conclusion
- stronger conclusions require stronger evidence
- source-plus-sink combinations should escalate faster than isolated indicators

## Noise Control

The scanner is expected to stay pragmatic:

- prefer path-level evidence over generic fear signals
- distinguish capability from intent
- reduce false positives where a target is powerful but not showing strong malicious behavior
- keep high-risk conclusions tied to concrete evidence trails

## Developer Guidance

When changing scan logic:

- preserve the split between capability risk and unsafe behavior
- avoid weakening evidence detail in the final payload
- validate that the rendered report still explains why a target was classified the way it was
- treat archived long-form analysis as background, not as the active maintenance spec

For historical depth and earlier reasoning detail, see [Archived Deep Dive](../archive/skills-scan-安全检查原理分析.md).
