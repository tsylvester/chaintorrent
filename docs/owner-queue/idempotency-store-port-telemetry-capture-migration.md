# Migrate `idempotency-store-port/{call,port_substitute}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/idempotency-store-port/src/call`, `packages/idempotency-store-port/src/port_substitute`
- **Held paths:** `packages/idempotency-store-port/src/call`, `packages/idempotency-store-port/src/port_substitute`
- **Raised from:** `packages/idempotency-store-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/process-and-custody-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `idempotency-store-port/call` and `idempotency-store-port/port_substitute` (`XA-03`; `RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 6 folders of `packages/idempotency-store-port` are **built** on disk (`declaration`, `error`, `port`, and `acceptance` emit zero `tracing` and require zero edits), and `packages/idempotency-store-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified across `packages/idempotency-store-port`:**
  1. `packages/idempotency-store-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. **`packages/idempotency-store-port/src/call` (built):** `src/call/test_tracing_harness.rs` defines local `IdleInterestSubscriber` and `RecordingSubscriber`, calls `set_global_default` / `with_default` / `rebuild_interest_cache()`, locks `TELEMETRY_CAPTURE_LOCK`, and runs a 64-iteration `yield_now()` loop (`test_dispatch_and_tracing.rs`), 5 of the 7 `call_idempotency_store` branches lack telemetry assertions, and `call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.
  3. **`packages/idempotency-store-port/src/port_substitute` (built):** `invoke_stage.rs:63-72` wraps every `IIdempotencyStorePort::invoke` path in `"idempotency_store_substitute_invoke"` and emits outcome events on every `Ok` and `Err` exit across all 19 `invoke` branches, plus all 6 setting-named events (including on `BRANCH-INVOKE-RENEW-STAGE-LEASE`, `BRANCH-INVOKE-CLAIM-SINGLE-USE-OUTPUTS`, and `BRANCH-INVOKE-CHECKPOINT-SAGA-RUN`), with zero `telemetry_capture::capture::arm` assertions (and zero local subscriber), and `port_substitute/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/idempotency-store-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`call`, `port_substitute`)

1. **`packages/idempotency-store-port/src/call/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `call_idempotency_store` instrumentation bullets, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` with zero local subscriber, lock, or warm-up loop.
   - Version `XA-03` -> `XA-03@v2`.
   - Version all 7 `call_idempotency_store` branches to `@v2` (`BRANCH-UNSELECTED-MEMBER-IDENTIFIER@v2`, `BRANCH-ZERO-CALL-START-TIMESTAMP-REFUSAL@v2`, `BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSAL@v2`, `BRANCH-PRE-DISPATCH-INPUT-ENVELOPE-MISMATCH@v2`, `BRANCH-PORT-ERROR-PROPAGATED-INTACT@v2`, `BRANCH-POST-INVOKE-OUTPUT-FORM-VIOLATION@v2`, `BRANCH-DISPATCH-AND-OUTPUT-CONFORMANT@v2`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`.

2. **`packages/idempotency-store-port/src/port_substitute/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Under `IdempotencyStorePortSubstitute` `tracing` bullet, specify `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm`.
   - Version `XA-03@v2` -> `XA-03@v3`.
   - Version all **19** telemetry-emitting `IIdempotencyStorePort::invoke` branches in `port_substitute/mod.rs:130-212` (16 unversioned -> `@v2`; 3 already at `@v2` -> `@v3`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification of `"idempotency_store_substitute_invoke"` spans, `Ok`/`Err` outcome events, and applicable setting-named events (including `"timing_policy.lease_duration_millis"`, `"declaration.max_single_use_custody_slots"`, and `"declaration.max_saga_compensable_stages"` on `BRANCH-INVOKE-RENEW-STAGE-LEASE@v2`, `BRANCH-INVOKE-CLAIM-SINGLE-USE-OUTPUTS@v2`, and `BRANCH-INVOKE-CHECKPOINT-SAGA-RUN@v2`) in `Outcome`:
     - `BRANCH-INVOKE-OUTER-PRE-CUSTODY-UNAVAILABLE` -> `BRANCH-INVOKE-OUTER-PRE-CUSTODY-UNAVAILABLE@v2`
     - `BRANCH-INVOKE-OUTER-PRE-CUSTODY-VALUE-REJECTED` -> `BRANCH-INVOKE-OUTER-PRE-CUSTODY-VALUE-REJECTED@v2`
     - `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL@v2` -> `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL@v3`
     - `BRANCH-INVOKE-DEADLINE-OR-FENCING-OVERFLOW` -> `BRANCH-INVOKE-DEADLINE-OR-FENCING-OVERFLOW@v2`
     - `BRANCH-INVOKE-STAGE-KEY-PAYLOAD-MISMATCH` -> `BRANCH-INVOKE-STAGE-KEY-PAYLOAD-MISMATCH@v2`
     - `BRANCH-INVOKE-CORRUPTED-RETAINED-RECORD-VERSION` -> `BRANCH-INVOKE-CORRUPTED-RETAINED-RECORD-VERSION@v2`
     - `BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE@v2` -> `BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE@v3`
     - `BRANCH-INVOKE-LIVE-OR-LAPSED-LEASE-CONFLICT` -> `BRANCH-INVOKE-LIVE-OR-LAPSED-LEASE-CONFLICT@v2`
     - `BRANCH-INVOKE-ACQUIRE-FRESH-OR-ZERO-CUSTODY-LAPSED-GRANT` -> `BRANCH-INVOKE-ACQUIRE-FRESH-OR-ZERO-CUSTODY-LAPSED-GRANT@v2`
     - `BRANCH-INVOKE-RESUME-LAPSED-IN-FLIGHT-RECLAMATION` -> `BRANCH-INVOKE-RESUME-LAPSED-IN-FLIGHT-RECLAMATION@v2`
     - `BRANCH-INVOKE-RENEW-STAGE-LEASE` -> `BRANCH-INVOKE-RENEW-STAGE-LEASE@v2`
     - `BRANCH-INVOKE-SETTLE-FENCING-OR-LIFECYCLE-REFUSAL` -> `BRANCH-INVOKE-SETTLE-FENCING-OR-LIFECYCLE-REFUSAL@v2`
     - `BRANCH-INVOKE-SETTLE-OUTPUT-PRODUCTS-COMMIT` -> `BRANCH-INVOKE-SETTLE-OUTPUT-PRODUCTS-COMMIT@v2`
     - `BRANCH-INVOKE-SETTLE-OBSERVED-SERVICE-SETTLEMENT@v2` -> `BRANCH-INVOKE-SETTLE-OBSERVED-SERVICE-SETTLEMENT@v3`
     - `BRANCH-INVOKE-CLAIM-SINGLE-USE-OUTPUTS` -> `BRANCH-INVOKE-CLAIM-SINGLE-USE-OUTPUTS@v2`
     - `BRANCH-INVOKE-CHECKPOINT-SAGA-RUN` -> `BRANCH-INVOKE-CHECKPOINT-SAGA-RUN@v2`
     - `BRANCH-INVOKE-LIST-LAPSED-RECORDS` -> `BRANCH-INVOKE-LIST-LAPSED-RECORDS@v2`
     - `BRANCH-INVOKE-PURGE-EXPIRED-RECORDS` -> `BRANCH-INVOKE-PURGE-EXPIRED-RECORDS@v2`
     - `BRANCH-INVOKE-OUTER-POST-COMMIT-AMBIGUOUS-OR-SETTLED-FAILURE` -> `BRANCH-INVOKE-OUTER-POST-COMMIT-AMBIGUOUS-OR-SETTLED-FAILURE@v2`

3. **Follow-on `revise` obligations (`call`, then `port_substitute`):**
   - In `call`: delete `src/call/test_tracing_harness.rs` and remove `#[cfg(test)] mod test_tracing_harness;` from `call/mod.rs`, migrate `test_dispatch_and_tracing.rs` and add `telemetry_capture::capture::arm` assertions for all 7 `@v2` branches, and update all out-of-date `Covers:` headers in `call/` unit tests and doctests to `XA-03@v2` and `@v2` branch tags.
   - In `port_substitute`: add `telemetry_capture::capture::arm` assertions proving all **19** bumped `IIdempotencyStorePort::invoke` branches (covering `"idempotency_store_substitute_invoke"` spans, `Ok`/`Err` outcome events on every branch, and all 6 setting-named events including on `BRANCH-INVOKE-RENEW-STAGE-LEASE@v2`, `BRANCH-INVOKE-CLAIM-SINGLE-USE-OUTPUTS@v2`, and `BRANCH-INVOKE-CHECKPOINT-SAGA-RUN@v2`), and update all out-of-date `Covers:` headers in `port_substitute/` unit tests and doctests to `XA-03@v3` and the bumped branch tags.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/idempotency-store-port/src/call`, `packages/idempotency-store-port/src/port_substitute`.
- **Downstream folders cross-referencing `idempotency_store_port::call` and/or `idempotency_store_port::port_substitute` (zero code or test breaks expected — no production or `test-support` public types, signatures, or runtime behaviors change):**
  - **Built downstream folders entering cross-reference `validate` under `docs/agents/process/roles.md` (31 folders across 20 built packages on disk, all holding `Requirements:` tags):**
    - `packages/adapter-idempotency-store-redb/src/adapter` (cross-references `call` in module doc; invokes `port_substitute` in `#[cfg(test)]`)
    - `packages/adapter-operator-escalation-ipc/src/adapter` (`call`, `port_substitute`)
    - `packages/filesystem-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/cas-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/resolution-stage-port/src/reconcile` (`call`, `port_substitute`)
    - `packages/operator-escalation-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/seed-host-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/lifecycle-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/credential-store-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/firewall-port/src/{reconcile,port_substitute}` (`reconcile`: `call`; `port_substitute`: `call`, `port_substitute`)
    - `packages/redirect-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/custody-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/payment-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/submission-port/src/{reconcile,port_substitute}` (`call`, `port_substitute`)
    - `packages/{delivery,identity,first-finder,install,publish,claim}-stage-port/src/reconcile` (`call`, `port_substitute`)
  - **Plan-only downstream folders referencing `call` and `port_substitute`:**
    - `packages/plan-orchestrator/src/saga_runner` (plan-only, holds `Requirements:` tags — enters cross-reference `validate` under `roles.md`)
    - `packages/plan-orchestrator/src/completer` (plan-only, holds `Requirements:` tags after `documentation: plan-orchestrator/completer` lands — enters cross-reference `validate` under `roles.md`)
- **Unaffected sibling and downstream folders (do not cross-reference `call` or `port_substitute`; zero cross-reference `validate` and zero edits):**
  - **Built sibling folders in `idempotency-store-port`:** `packages/idempotency-store-port/src/{declaration,error,port,acceptance}`.
  - **Built folders referencing only `idempotency_store_port::{declaration,error}` (or none):** `packages/adapter-idempotency-store-redb/src/{settings,declaration,error}`, `packages/adapter-operator-escalation-ipc/src/{settings,declaration,error}`, `packages/plan-orchestrator/src/{error,plan_intake}`.
  - **Plan-only folders referencing only `idempotency_store_port::{declaration,acceptance}`:** `packages/plan-orchestrator/src/{declaration_graph,fold}`.
- **Coupled revision set:** None (`port_substitute` has zero local `tracing::Subscriber`, and `call` revises ahead of `port_substitute` in dependency order; add no `Coupled:` line).
