# Fuzz test

Coverage-guided fuzz targets over every untrusted input. Shared standards live in [tests](../tests/shared-standards.md); element files are mapped in [workplan-structure](../../structure/workplan-structure/element-files.md).

## Every untrusted input has a fuzz target

Every function that takes untrusted input — each receipt decoder, plan intake, settings admission, and validating guard — has a coverage-guided fuzz target over its untrusted input type. The target is seeded from its owning package's malformed-encoding generators. Every failing input is reduced and persisted as a regression fixture, replayed by the unit tests.

Each target's configuration sets its maximum input length and its maximum run count or duration. Only the [orchestrate role](../../../process/roles/orchestrators/orchestrate.md) runs fuzz targets, at the cadence each target's configuration states (see [orchestration](../../../process/orchestration/checks-and-live-verification.md)).
