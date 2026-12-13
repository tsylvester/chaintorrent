---
name: fixcycle
description: fixCycle
disable-model-invocation: true
---
# Retired Skill — Checkbox Workplan Cycle Runner Is Retired

Markdown checkbox workplan files and `[ ]` / `[✅]` status markers are retired (`docs/agents/standards/structure/workplan-structure.md`, `docs/agents/process/orchestration.md`).

Progress is determined directly from the committed folder graph, module-documentation `Requirements:` and branch tags (including `@vN` revisions), `Covers:` test/doctest headers, and package check outputs via the orchestrator's walk (`orchestrate`) or interactive folder review (`start` / `check`). Do not edit any file under this retired skill; report that it is retired and halt.