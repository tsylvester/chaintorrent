# Migrate `entropy-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/entropy-port/src/call`
- **Held paths:** `packages/entropy-port/src/call`
- **Raised from:** `packages/entropy-port` (Story 1 `US-DEV-SELF-HOST` `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/process-and-custody-ports.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-ports.md` (`### Import: telemetry-capture`, Components table) already declares `telemetry-capture` (`test-support`) on `entropy-port/call` (`CR-05`; `RO-04`, `RO-05`, `XA-07` belong to `telemetry-capture` per `docs/planning/technical-requirements.md` line 64). All 6 folders of `packages/entropy-port` are **built** on disk (`declaration`, `error`, `port`, `acceptance`, and `port_substitute` emit zero `tracing` and require zero edits), and `packages/entropy-port/Cargo.toml` has zero unused crate dependencies.
- **Defects verified in `packages/entropy-port`:**
  1. `packages/entropy-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/entropy-port/src/call/test_telemetry.rs` defines two local `tracing::Subscriber` implementations (`CallTelemetrySubscriber` and `ThreadRoutingTelemetrySubscriber`) and calls `set_global_default` / `with_default` / `rebuild_interest_cache()` (consumed by `test_call_dispatch.rs`).
  3. `packages/entropy-port/src/call/mod.rs` omits `#![cfg_attr(test, ...)]` to `[`telemetry_capture::capture`]` and the `telemetry_capture::capture::arm` verification specification.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/entropy-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/entropy-port/src/call`

Apply to `packages/entropy-port/src/call/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
2. **Instrumentation specification:** Update the `call_entropy` instrumentation bullet to state that `#[cfg(test)]` verification captures spans and outcome events exclusively via `telemetry_capture::capture::arm` against `"entropy_port::call"` with bounded `max_records` and zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or local harness.
3. **Versioned `Requirements:` tag:** Bump `CR-05` -> `CR-05@v2`.
4. **Versioned branch contract tags (`call_entropy`):** Bump the 3 `call_entropy` branches (`BRANCH-CALL-UNSELECTED-IDENTIFIER@v2` -> `@v3`, `BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v2` -> `@v3`, `BRANCH-CALL-DISPATCH-MEMBER-ERROR@v2` -> `@v3`), documenting `#[cfg(test)]` `telemetry_capture::capture::arm` verification in `Outcome`. Leave `BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY` and contract-runner branches unchanged.
5. **Follow-on `revise` obligations:** Delete `src/call/test_telemetry.rs` and remove `#[cfg(test)] mod test_telemetry;` from `call/mod.rs`, rewrite `test_call_dispatch.rs` directly onto `telemetry_capture::capture::arm`, and update all out-of-date `Covers:` headers in `call/` unit tests and doctests to `CR-05@v2` and `BRANCH-CALL-*@v3`.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/entropy-port/src/call`.
- **Unaffected sibling & downstream folders:** Built sibling folders `packages/entropy-port/src/{declaration,error,port,acceptance,port_substitute}`, built downstream consumers (`adapter-entropy-os`, `concrete-signature-*`, `concrete-kem-*`, `concrete-envelope-*`, `plan-orchestrator/{error,plan_intake}`), and plan-only/in-flight `plan-orchestrator/{declaration_graph,fold,saga_runner,completer}` and `concrete-proof-schnorr-bls12-381-arkworks/concrete` have zero public/`test-support` type, signature, or runtime changes.
- **Coupled revision set:** None (add no `Coupled:` line).
