# Upstream Chain-Document Changes & Earlier-Chain Instances: `telemetry-capture` Test-Support Package

- **Kind:** stale chain document recorded in the build view
- **Source:** `planning-correction` run `f48e4a98-99b5-4ce2-9f84-846f662fe90f` (`pcorr-telemetry-capture` resolving `docs/owner-queue/workspace-telemetry-capture-package.md` in `.agent/worktrees/wt-2`):

> ### Chain Documents Edited in the Build View (Upstream Changes for `orchestrate-planning`)
> - `docs/planning/tech-stack.md` (`tech_stack`) — added `Shared Rust telemetry capture (RO-04, RO-05, XA-07)` recording the third-party crate evaluation and `packages/telemetry-capture` (`telemetry-capture/capture`) built directly on lockfile-pinned `tracing` `0.1.45`.
> - `docs/planning/technical-requirements.md` (`technical_requirements`) — added Ring 1 Test-support `telemetry-capture` row to `# Subsystems`, updated `# Proposed File Tree` Ring 1 summary and refined-entry index, and moved-and-linked the Ring 1 foundation tree section to `technical-requirements/foundation-and-core-primitives.md`.
> - `docs/planning/dependency-map.md` (`dependency_map`) — added Ring 1 test-support `telemetry-capture` (`dev-dependencies` / `test-support` only) to Overview, Components, Conflict Flags, and Sequencing.
> - `docs/planning/dependency-map/workflows-and-composition.md` (`dependency_map` subgroup file, `planning-correction` run `6b6ae87b-a543-4d2f-837a-7baf2f12ba46`) — added `plan-orchestrator/plan_intake` to `Import: telemetry-capture` (`dev-dependencies` / `test-support` only) and `[telemetry-capture](#import-telemetry-capture)` (`test-support`) to the `plan-orchestrator/plan_intake` source-unit row.
> - `docs/planning/milestones.md` (`milestones`) — replaced inline `## Boundary wrappers and canonical codecs` section with Move-and-link pointer to `milestones/foundation-and-core-primitives.md` and `technical-requirements/foundation-and-core-primitives.md`.
>
> ### Instances of the Same Defect in Earlier Revisable Planning Documents
> 1. **`docs/planning/system-architecture.md` (lines 206, 481, 502, 549)** — *in the revision loop, earlier than `tech_stack`*: specifies the direct workspace `tracing` instrumentation facade (with zero `telemetry` adapter wrapper family) and lists the verification tiers without naming the single shared workspace test-support package `telemetry-capture` (`telemetry-capture/capture`) for Rust instrumentation test assertions.
> 2. **`docs/planning/technical-approach.md` (line 332)** — *before the revision loop, earlier than `tech_stack`*: specifies wiring the direct instrumentation collector with zero `telemetry` adapter family without naming the shared `telemetry-capture` test-support package.

- **Blocks:** none in the build view (`orchestrate-planning` upstream chain-document reconciliation and revision-loop pass).
- **Status:** `open`
- **Resolution:** pending `orchestrate-planning` pass on `technical-approach.md`, `system-architecture.md`, and the four edited chain documents.
