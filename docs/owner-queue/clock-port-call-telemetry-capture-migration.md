# Migrate `clock-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/clock-port/src/call`
- **Held paths:** `packages/clock-port/src/call`
- **Raised from:** `packages/clock-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/process-and-custody-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `clock-port/call` (`XA-06`, `XA-10`; `RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 6 folders of `packages/clock-port` are **built** on disk (`declaration`, `error`, `port`, `acceptance`, and `port_substitute` emit zero `tracing` and require zero edits), and `packages/clock-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/clock-port`:**
  1. `packages/clock-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/clock-port/src/call/test_telemetry.rs` defines a local `RecordingSubscriber` (`impl tracing::Subscriber`), calls `set_global_default` / `set_default` / `rebuild_interest_cache()`, and runs a 256-attempt `yield_now()` warm-up loop (consumed by `test_telemetry.rs` and `test_telemetry_errors.rs`).
  3. `packages/clock-port/src/call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]` and the `telemetry_capture::capture::arm` verification specification.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/clock-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `proptest.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/clock-port/src/call`

Apply to `packages/clock-port/src/call/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
2. **Instrumentation specification:** Update the `call_clock` instrumentation bullet to state that `#[cfg(test)]` verification captures spans and outcome events exclusively via `telemetry_capture::capture::arm` against `"clock_port::call"` with bounded `max_records` and zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, local harness, or warm-up/retry loops.
3. **Versioned `Requirements:` tags:** Bump `XA-06` -> `XA-06@v2` and `XA-10` -> `XA-10@v2`.
4. **Versioned branch contract tags (`call_clock`):** Bump all 6 `call_clock` branches to `@v2` (`BRANCH-CALL-CLOCK-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-CLOCK-RESUME-BY-KEY-REFUSED@v2`, `BRANCH-CALL-CLOCK-INPUT-FORM-REFUSED@v2`, `BRANCH-CALL-CLOCK-PORT-ERROR-PROPAGATED@v2`, `BRANCH-CALL-CLOCK-OUTPUT-FORM-REFUSED@v2`, `BRANCH-CALL-CLOCK-SUCCESS@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`. Leave `BRANCH-WIRED-CLOCK-MEMBER-DEBUG` unchanged.
5. **Follow-on `revise` obligations:** Delete `RecordingSubscriber` and local capture infrastructure from `src/call/test_telemetry.rs`, rewrite `test_telemetry.rs` and `test_telemetry_errors.rs` directly onto `telemetry_capture::capture::arm`, and update all out-of-date `Covers:` headers in `call/` unit tests and doctests to `XA-06@v2`, `XA-10@v2`, and `BRANCH-CALL-CLOCK-*@v2`.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/clock-port/src/call`.
- **Unaffected sibling & downstream folders:** Built sibling folders `packages/clock-port/src/{declaration,error,port,acceptance,port_substitute}` and built downstream consumers (`adapter-clock-os`, `adapter-operator-escalation-ipc`, `chain-port`, `plan-orchestrator/{error,plan_intake}`) plus plan-only/in-flight `plan-orchestrator/{declaration_graph,fold,saga_runner,completer}` have zero public/`test-support` type, signature, or runtime changes.
- **Coupled revision set:** None (add no `Coupled:` line).
