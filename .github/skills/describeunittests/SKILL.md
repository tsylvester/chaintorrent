---
name: describeunittests
description: describeUnitTests
disable-model-invocation: true
---
# Retired Skill — Markdown Workplan Unit-Test Authoring Is Retired

Separate markdown checkbox workplan nodes and authoring unit-test bullets into workplan files are retired (`docs/agents/standards/structure/workplan-structure.md`, `docs/agents/process/roles.md`).

Requirements (`Requirements:` tags) and branch contracts (`BRANCH-ID`: Condition, Decision, Dependency called, Outcome) are authored in each node folder's module documentation by `generate` (`generatenode`), and unit tests and executable documentation examples carrying matching `Covers:` headers are authored in the folder by `implement` (`implementnode` / `unittest`). Do not edit any file under this retired skill; report that it is retired and halt.
