---
name: auditcorrection
description: auditCorrection
disable-model-invocation: true
---
# Retired Skill — Separate Workplan Correction Files Are Retired

Separate markdown workplan correction files and their `Completion check` checkboxes are retired.

Corrections are proposed in reports (`createcorrection`) and applied directly to folder module documentation (`REQ-ID@vN`, `BRANCH-ID@vN`, cross-references), package roots, build manifests, or planning documents (`applycorrection`), then verified by `validate` and the orchestrator's walk (`docs/agents/process/roles/planning/correction.md`, `docs/agents/standards/structure/workplan-structure/walk.md`). Do not edit any file under this retired skill; report that it is retired and halt.