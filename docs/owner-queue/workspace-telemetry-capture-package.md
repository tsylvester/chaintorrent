# Workspace Telemetry-Capture Test-Support Package

- **Kind:** discovery report
- **Source:** `validate` run `00e4eea3-951f-42c8-b7a2-297500af4a3d` (`val-op-esc-call-r2`, follow-up validation r2 on `packages/operator-escalation-port/src/call` in `.agent/worktrees/fix-operator-escalation-port-telemetry`):

> **Outcome:** Not complete, correct, or compliant. No edits applied (no checks run). Halting with a non-detached discovery report.
>
> ### Findings
>
> 1. **Folder-owned telemetry capture subscriber, installation, and harness in `packages/operator-escalation-port/src/call/test_harness.rs` (non-detached)**
>    - **Location:** `.agent/worktrees/fix-operator-escalation-port-telemetry/packages/operator-escalation-port/src/call/test_harness.rs` lines 48–221 (called from `packages/operator-escalation-port/src/call/test.rs` lines 32, 147, 270, 359, 449 and `packages/operator-escalation-port/src/call/test_resume.rs` lines 32, 252).
>    - **Violated rules:**
>      - `docs/agents/process/proof/review-checklist.md` ("Built-folder verification"):
>        > "Instrumentation assertions captured only through the workspace's telemetry-capture package, with no subscriber, subscriber installation, or capture harness of the folder's own (`telemetry capture`)."
>      - `docs/agents/standards/testing/tests/telemetry-capture.md` ("One owner"):
>        > "One test-support package owns the recording subscriber, its installation, the arming guard, the recorded span and event types, and the tests that prove them. No other package implements `tracing::Subscriber` for a test, calls `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` in a test, or wraps the capture in a harness of its own."
>        > "Where the package does not exist or lacks something a test needs, the run reports a discovery and halts (`locate before create`). It never writes a local capture. Planning the package first looks for a third-party package that provides the capability (`third-party capabilities`)."
>      - `docs/agents/standards/testing/tests/telemetry-capture.md` ("What the capture does"):
>        - `test_harness.rs` lines 173–177 discard `Err` from `tracing::subscriber::set_global_default(ThreadRoutedTelemetrySubscriber).is_ok()` and fall back to `tracing::subscriber::set_default(ThreadRoutedTelemetrySubscriber)`, violating: *"The first arm installs one global subscriber with `set_global_default`, behind a `OnceLock`. An `Err` panics with its message, because discarding it leaves the capture uninstalled without saying so."* and reintroducing the scoped-subscriber callsite-interest race.
>        - `test_harness.rs` lines 97–107 return `Interest::always()` from `register_callsite` and `Some(LevelFilter::TRACE)` from `max_level_hint`, violating: *"The subscriber's `register_callsite` returns `Interest::sometimes()`, its `max_level_hint` returns `None`, and its `enabled` returns whether the calling thread is armed."*
>        - `test_harness.rs` lines 69–73 silently drop fields past `MAX_RECORDED_TELEMETRY_FIELDS` instead of failing the test, and neither accept caller-specified target filters nor return span name/level/parent/enter-exit counts or event level/parent, violating: *"The caller states which targets the store records and the most records it may hold, and a record past that limit fails the test."*
>    - **Why no in-folder edit was applied:** The r1 edit (`b172caa3`) cannot be landed as-is or patched in place because `telemetry-capture.md` ("One owner") forbids any local subscriber, installation, or capture harness outside the single workspace telemetry-capture test-support package, and no such package exists in the workspace or planning documents yet.
>
> ### Discovery Report
>
> - **Discovery:**
>   No workspace telemetry-capture test-support package exists on disk or in `docs/planning/`.
>   - **Paths and patterns searched:**
>     - Inspected workspace manifest `.agent/worktrees/fix-operator-escalation-port-telemetry/Cargo.toml` (`[workspace].members`) and directory `.agent/worktrees/fix-operator-escalation-port-telemetry/packages/` — 65 workspace packages, zero telemetry-capture test-support packages.
>     - Searched `docs/` with pattern `telemetry-capture|telemetry_capture|test-support package` — matched only rule files (`docs/agents/standards/testing/tests/telemetry-capture.md`, `tests.md`, `review-checklist.md`, `required-instrumentation.md`, `placement.md`); zero matches in `docs/planning/`.
>     - Searched `docs/planning/dependency-map.md`, `docs/planning/dependency-map/`, `docs/planning/milestones.md`, and `docs/planning/tech-stack.md` with patterns `telemetry|tracing|capture|subscriber` and `test-support|telemetry.capture|telemetry_capture|tracing_subscriber|tracing-subscriber` — zero planned telemetry-capture test-support packages or admitted third-party tracing test-capture crates.
>     - Searched `packages/` with structural-invariant pattern `set_global_default|set_default|rebuild_interest_cache|impl Subscriber for` — matched 63 test files across 42 packages (including `packages/operator-escalation-port/src/{call,port_substitute,reconcile}/test_harness.rs`), confirming widespread local test captures with no shared workspace owner.
> - **Impact:**
>   - `packages/operator-escalation-port/src/call` (and sibling built folders `packages/operator-escalation-port/src/{port_substitute,reconcile}`, plus the other 41 workspace packages currently holding local `tracing::Subscriber` test harnesses) cannot comply with `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/agents/process/proof/review-checklist.md` until one workspace test-support package owns telemetry capture and is built in its permanent location ahead of its dependents (`docs/agents/standards/structure/boundaries/placement.md`).
>   - `packages/operator-escalation-port/Cargo.toml` requires a `[dev-dependencies]` entry on that test-support package (with `features = ["test-support"]`), and `packages/operator-escalation-port/src/call/{test_harness.rs,test.rs,test_resume.rs}` must delete the local subscriber/guard/wrapper and assert instrumentation through the shared capture directly.
> - **Proposed planning update:**
>   1. Evaluate third-party Rust crates for `tracing` test capture under `docs/agents/standards/families/third-party-capabilities.md` (license compatibility, zero advisories, maintained/non-yanked, minimal features, pinned lockfile) to decide whether the workspace test-support package wraps an admitted third-party crate or owns the thin `tracing::Subscriber` directly; record any admitted third-party crate in `docs/planning/tech-stack.md`.
>   2. Plan one workspace test-support package (e.g., `packages/telemetry-capture` with flat node folder `src/capture`, zero workspace dependencies, items exported behind `feature = "test-support"`, per `docs/agents/standards/structure/boundaries/placement.md`) in `docs/planning/dependency-map.md`, `docs/planning/dependency-map/foundation-and-core-primitives.md`, and `docs/planning/milestones.md`:
>      - **Build-manifest dependencies:** `tracing` (minimal features, behind `test-support` / `dev-dependencies`); zero workspace package dependencies.
>      - **Requirement tags:** assign the instrumentation-verification requirement tag(s) (`RO-04`, `RO-05`, `XA-07`) citing `docs/agents/standards/testing/tests/telemetry-capture.md`.
>      - **Branch contracts for `telemetry-capture/capture`:**
>        - `BRANCH-TELEMETRY-CAPTURE-INSTALL-ONCE`: first arm installs one global `tracing::Subscriber` via `set_global_default` behind `OnceLock` (panicking with the `Err` message on failure), with `register_callsite -> Interest::sometimes()`, `max_level_hint -> None`, and `enabled -> is_current_thread_armed()`.
>        - `BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD`: arming places a bounded, target-filtered store in a thread-local slot, calls `tracing::callsite::rebuild_interest_cache()`, records each matching span's name, level, fields, parent, and enter/exit counts and each matching event's level, fields, and parent span, and fails the test when a record exceeds the caller's bound.
>        - `BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC`: dropping the arming guard (normal exit or panic unwind) disarms the thread and empties its thread-local slot; unarmed threads record nothing.
>        - `BRANCH-TELEMETRY-CAPTURE-UNARMED-FIRST-CALLSITE`: regression proof where an unarmed thread reaches a callsite and joins before the arming thread arms and captures the same callsite's event.
>   3. Add the test-support `dev-dependencies` edge from `operator-escalation-port/call` (in `docs/planning/dependency-map/process-and-custody-ports.md` and `packages/operator-escalation-port/Cargo.toml`) — and schedule retirement of the remaining 62 local subscriber files across the other 41 packages and sibling folders `operator-escalation-port/src/{port_substitute,reconcile}`.

- **Blocks:**
  - `packages/operator-escalation-port/src/call` (telemetry-harness revision held in `.agent/worktrees/fix-operator-escalation-port-telemetry`; `operator-escalation-port/call` is already built and committed in `HEAD`, so downstream packages remain unblocked).
  - `packages/adapter-clock-os/src/adapter` (held in `.agent/worktrees/impl-clock-os-adapter` after `validate` run `e1d37b53-11d3-491e-a1f4-e10ab6715063` applied whole-error/direct-builder edits and halted on `packages/adapter-clock-os/src/adapter/test_telemetry.rs:34-231` defining a local `ThreadRoutingSubscriber` and `set_global_default` capture harness; once the shared workspace `telemetry-capture` package is built and declared in `packages/adapter-clock-os/Cargo.toml` `[dev-dependencies]`, route `.agent/worktrees/impl-clock-os-adapter` to `revise` to replace `test_telemetry.rs` lines 34–231 with the shared capture, followed by follow-up `validate`).
  - `packages/adapter-at-rest-cipher-aes-gcm/src/adapter` (held in `.agent/worktrees/wt-8` after `validate` run `f39e902f-309a-41b7-9974-e39f621cccc7` confirmed zero other EO&D across all checklist areas and halted on `packages/adapter-at-rest-cipher-aes-gcm/src/adapter/mod.rs:44` and `Cargo.toml` lacking the shared workspace `telemetry-capture` test-support package).
- **Owner answer:**
  > "yes, you're right - the repo doesn't have the package yet. There are multiple existing packages that have their own local implementation. We need to extract one into its own support package, then apply it to each package that currently reproduces it."
- **Status:** `answered, awaiting planning update`
- **Resolution:** answered by owner; awaiting `planning-correction` to plan the single workspace telemetry-capture test-support package and add `dev-dependencies` / migration entries for packages currently reproducing local `tracing::Subscriber` test harnesses.
