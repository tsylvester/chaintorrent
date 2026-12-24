# Migrate `concrete-kem-c12-mp-cat5/concrete` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/concrete-kem-c12-mp-cat5/src/concrete`
- **Held paths:** `packages/concrete-kem-c12-mp-cat5/src/concrete`
- **Raised from:** `packages/concrete-kem-c12-mp-cat5/src/concrete` (local `tracing::Subscriber` defect discovered during `kem-port/call` audit `61db7eb4` per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cryptographic-and-process-concretes.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md` (`### Import: telemetry-capture`, Components table, and Dependencies Mermaid graph) already declares `telemetry-capture` (`test-support`) on `concrete-kem-c12-mp-cat5/concrete`.
- **Defects verified on disk in `packages/concrete-kem-c12-mp-cat5`:**
  1. `packages/concrete-kem-c12-mp-cat5/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/concrete-kem-c12-mp-cat5/src/concrete/test_contracts_and_telemetry.rs` defines two local `tracing::Subscriber` implementations (`IdleInterestSubscriber` and `CapturingSubscriber`), `GLOBAL_IDLE_INTEREST_SUBSCRIBER` (`OnceLock`), and direct calls to `tracing::subscriber::set_global_default`, `tracing::subscriber::with_default`, and `tracing::callsite::rebuild_interest_cache`.
  3. `packages/concrete-kem-c12-mp-cat5/src/concrete/mod.rs` omits the `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]` and the `#[cfg(test)]` `telemetry_capture::capture::arm` verification specification.
  - Built sibling folders `packages/concrete-kem-c12-mp-cat5/src/{settings,declaration,error}`, `src/concrete/{mock,bench}.rs`, and `fuzz/` have zero `tracing::Subscriber` implementations and require zero edits.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/concrete-kem-c12-mp-cat5/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `protocol-products = { path = "../protocol-products", features = ["test-support"] }`; leave `[dependencies]`, `[features]`, and `packages/concrete-kem-c12-mp-cat5/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/concrete-kem-c12-mp-cat5/src/concrete`

Apply to `packages/concrete-kem-c12-mp-cat5/src/concrete/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Directly after the dependency paragraph (lines 3-4), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Observability rationale bullet:** Under `Inner collaborator least-authority scoping and direct workspace tracing observability`, specify that `#[cfg(test)]` assertions on emitted `tracing` spans, outcome events, fields, and secret exclusion capture strictly through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, targeting `"concrete_kem_c12_mp_cat5::concrete"` with bounded `max_records` and zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, `rebuild_interest_cache`, local capture harness, retry/warmup loop, `yield_now`, or `sleep`; `CR-08@v2`).
3. **Versioned `Requirements:` tag:** Bump `CR-08` -> `CR-08@v2` (leaving `CD-08`, `E93`, `E94`, `R01`, and `R09` unchanged; do not add `RO-04`, `RO-05`, or `XA-07`).
4. **Versioned branch contract tags:** Bump the 2 telemetry-captured branches to `@v2` and specify `#[cfg(test)]` verification via `telemetry_capture::capture::arm` in `Decision`:
   - `BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL` -> `BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL@v2`
   - `BRANCH-SETUP-SUCCESS` -> `BRANCH-SETUP-SUCCESS@v2`
   Keep all other 29 branch tags unchanged.
5. **Follow-on obligations for `revise`:** Remove the local `tracing::Subscriber` harness from `src/concrete/test_contracts_and_telemetry.rs`, migrate `call_kem_dispatch_emits_secret_free_tracing_span_and_outcome_events` onto `telemetry_capture::capture::arm`, and update `Covers:` headers across `src/concrete/` unit tests and `src/concrete/interface.rs` doctests to match `CR-08@v2`, `BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL@v2`, and `BRANCH-SETUP-SUCCESS@v2`.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/concrete-kem-c12-mp-cat5/src/concrete`.
- **Unaffected sibling & downstream folders:** Built sibling folders `packages/concrete-kem-c12-mp-cat5/src/{settings,declaration,error}` have zero `tracing` capture; zero downstream workspace packages depend on `concrete-kem-c12-mp-cat5`.
- **Coupled revision set:** None (add no `Coupled:` line).
