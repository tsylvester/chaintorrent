# Migrate `proof-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/proof-port/src/call`
- **Held paths:** `packages/proof-port/src/call`
- **Raised from:** `packages/proof-port/src/call` (scheduled `telemetry-capture` migration on built Ring 2a ports per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cryptographic-delivery-families.md`)

## Discovery Finding (Verified on Disk)

- **Built folder:** `packages/proof-port/src/call` (`packages/proof-port/Cargo.toml`, `packages/proof-port/src/lib.rs`). Sibling built folders `declaration`, `error`, `port`, and `acceptance` contain zero `tracing` / `Subscriber` usage and no dependency on `call`.
- **Defects verified on disk:**
  1. `packages/proof-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`, contrary to `docs/planning/dependency-map/cryptographic-delivery-families.md` (`proof-port/call` depends on `[telemetry-capture](#import-telemetry-capture) (test-support)`), `docs/agents/standards/structure/boundaries/placement.md`, and `docs/agents/standards/testing/tests/telemetry-capture.md`.
  2. `packages/proof-port/src/call/test_telemetry.rs` defines a local `impl Subscriber for RecordingSubscriber`, installs it via `let _ = tracing::dispatcher::set_global_default(...)`, returns `Interest::always()` / `Some(LevelFilter::TRACE)` / `enabled -> true`, lacks caller target filtering and bounded overflow failure, and wraps capture in a local harness (`with_recording_subscriber`, `capture_ok_call`, `capture_err_call`) consumed by `test_telemetry_mint.rs`, `test_telemetry_outcomes.rs`, and `test_telemetry_errors.rs`.
  3. `packages/proof-port/src/call/mod.rs` declares `#[cfg(test)] mod test_telemetry;`, omits the `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`, and omits the specification binding `#[cfg(test)]` instrumentation assertions exclusively to `telemetry_capture::capture::arm`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/proof-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, `packages/proof-port/fuzz/Cargo.toml`, and `packages/proof-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/proof-port/src/call`

Apply to `packages/proof-port/src/call/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Immediately after line 1, add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Module-doc instrumentation prose (lines 5-7):** Append that `#[cfg(test)]` instrumentation tests capture and verify all `"proof_port.call"` spans and structured outcome events directly through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, targeting `"proof_port::call"` with a bounded `max_records` limit and inspecting mid-poll and completed captures via `CaptureGuard::snapshot` and `CaptureGuard::finish`, with zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, zero local capture wrapper harness, and zero retries, warm-up calls, yields, sleeps, or locks; `CD-01@v2`, `CD-02@v2`, `CR-09@v2`).
3. **Versioned `Requirements:` tags:** Bump `CD-01` -> `CD-01@v2`, `CD-02` -> `CD-02@v2`, and `CR-09` -> `CR-09@v2` (and update `call_delivery_proof` item doc comment trailing tags to `(`CD-01@v2`, `CD-02@v2`, `CR-09@v2`)`). Do not add `RO-04`, `RO-05`, or `XA-07`.
4. **Versioned `Branches (call_delivery_proof)` tags:** Bump all 8 `call_delivery_proof` branch tags to `@v2`, update inline requirement citations to `CD-01@v2`, `CD-02@v2`, `CR-09@v2`, and add `#[cfg(test)]` verification directly via `telemetry_capture::capture::arm` to each branch's `Outcome`:
   - `BRANCH-CALL-UNSELECTED-MEMBER` -> `BRANCH-CALL-UNSELECTED-MEMBER@v2`
   - `BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH` -> `BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH@v2`
   - `BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL` -> `BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL@v2`
   - `BRANCH-CALL-MEMBER-ERROR-PROPAGATED` -> `BRANCH-CALL-MEMBER-ERROR-PROPAGATED@v2`
   - `BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH` -> `BRANCH-CALL-EMITTED-OUTPUT-FORM-MISMATCH@v2`
   - `BRANCH-CALL-PROVE-MINT-SUCCESS` -> `BRANCH-CALL-PROVE-MINT-SUCCESS@v2`
   - `BRANCH-CALL-PROVE-TRANSFER-SUCCESS` -> `BRANCH-CALL-PROVE-TRANSFER-SUCCESS@v2`
   - `BRANCH-CALL-VERIFY-SUCCESS` -> `BRANCH-CALL-VERIFY-SUCCESS@v2`
   Keep all remaining 16 non-telemetry branch tags unchanged.
5. **Follow-on obligations for `revise`:** Delete `test_telemetry.rs` and remove `#[cfg(test)] mod test_telemetry;` from `mod.rs`, migrate `test_telemetry_mint.rs`, `test_telemetry_outcomes.rs`, and `test_telemetry_errors.rs` directly onto `telemetry_capture::capture::arm`, and synchronize `Covers:` headers across `packages/proof-port/src/call/` tests and doctests to `@v2`.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/proof-port/src/call`.
- **Unaffected sibling folders & downstream consumers:** Sibling folders (`declaration`, `error`, `port`, `acceptance`) and downstream consumers (`concrete-proof-schnorr-bls12-381-arkworks`, `plan-orchestrator`) have zero public or `test-support` type, signature, or runtime changes.
- **Coupled revision set:** None (add no `Coupled:` line).
