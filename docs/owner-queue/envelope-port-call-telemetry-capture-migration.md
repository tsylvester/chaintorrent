# Migrate `envelope-port/call` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/envelope-port/src/call`
- **Held paths:** `packages/envelope-port/src/call`
- **Raised from:** `packages/envelope-port/src/call` (scheduled `telemetry-capture` migration on built Ring 2a ports per `docs/agents/standards/testing/tests/telemetry-capture.md` and `docs/planning/dependency-map/cryptographic-delivery-families.md`)

## Discovery Finding (Verified on Disk)

- **Built folder:** `packages/envelope-port/src/call` (`packages/envelope-port/Cargo.toml`, `packages/envelope-port/src/lib.rs`). Sibling built folders `declaration`, `error`, `port`, and `acceptance` contain zero `tracing` calls, zero `tracing::Subscriber` implementations, and zero telemetry capture harnesses.
- **Defects verified on disk:**
  1. `packages/envelope-port/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`, contrary to `docs/planning/dependency-map/cryptographic-delivery-families.md` (`envelope-port/call` depends on `[telemetry-capture](#import-telemetry-capture) (test-support)`), `docs/agents/standards/structure/boundaries/placement.md`, and `docs/agents/standards/testing/tests/telemetry-capture.md`.
  2. `packages/envelope-port/src/call/test_telemetry_harness.rs` defines `IdleInterestSubscriber` and `CallTelemetrySubscriber`, `TELEMETRY_CAPTURE_LOCK`, and `ensure_telemetry_dispatch_anchor` calling `tracing::subscriber::set_global_default`, `tracing::subscriber::with_default`, `tracing::callsite::rebuild_interest_cache`, a 64-iteration warm-up retry loop, and `std::thread::yield_now()`, used across `test_telemetry.rs`, `test_telemetry_outcomes.rs`, and `test_telemetry_errors.rs`.
  3. `packages/envelope-port/src/call/mod.rs` declares `#[cfg(test)] mod test_telemetry_harness;`, omits the `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`, and omits the specification binding `#[cfg(test)]` instrumentation assertions exclusively to `telemetry_capture::capture::arm`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning` and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/envelope-port/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `subtle.workspace = true`; leave `[dependencies]`, `[features]`, and `packages/envelope-port/src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folder `packages/envelope-port/src/call`

Apply to `packages/envelope-port/src/call/mod.rs`:

1. **Test-only cross-reference (`#![cfg_attr(test, ...)]`):** Immediately after line 1 (before `//!`), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Versioned `Requirements:` tags:** Bump `CR-04` -> `CR-04@v2` and `IW-05` -> `IW-05@v2`. Do not add `RO-04`, `RO-05`, or `XA-07`.
3. **Architectural surface telemetry-capture contract note:** Under `Primary family call entrypoint: call_envelope` (immediately after the `Structured secret-free outcome event:` bullet), specify that `#[cfg(test)]` instrumentation assertions capture and verify all `"envelope_port.call"` spans, enter/exit counts across `.await` suspension, parent links, and secret-free outcome events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, scoped to target `"envelope_port::call"` with a bounded `max_records` limit), with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls in tests, zero local capture harness wrapper, and zero retries, warm-up loops, yields, sleeps, or locks (`CR-04@v2`, `IW-05@v2`).
4. **Versioned `Branches (call_envelope)` tags:** Bump all 6 `call_envelope` branch tags to `@v2` and amend each branch's `Outcome:` (and inline requirement citations to `CR-04@v2`, `IW-05@v2`) to require `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` with zero local subscriber or harness:
   - `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER` -> `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER@v2`
   - `BRANCH-CALL-REFUSE-OPERATION-MISMATCH` -> `BRANCH-CALL-REFUSE-OPERATION-MISMATCH@v2`
   - `BRANCH-CALL-DISPATCH-GENERATE-KEYS` -> `BRANCH-CALL-DISPATCH-GENERATE-KEYS@v2`
   - `BRANCH-CALL-DISPATCH-VERIFY-POP` -> `BRANCH-CALL-DISPATCH-VERIFY-POP@v2`
   - `BRANCH-CALL-DISPATCH-WRAP` -> `BRANCH-CALL-DISPATCH-WRAP@v2`
   - `BRANCH-CALL-DISPATCH-UNWRAP` -> `BRANCH-CALL-DISPATCH-UNWRAP@v2`
   Keep all remaining 15 branch tags unchanged.
5. **Follow-on obligations for `revise`:** Migrate `test_telemetry.rs`, `test_telemetry_outcomes.rs`, and `test_telemetry_errors.rs` directly onto `telemetry_capture::capture::arm` (`CaptureGuard::spans()` / `snapshot()` / `finish()`), delete `test_telemetry_harness.rs` and remove `#[cfg(test)] mod test_telemetry_harness;` from `mod.rs`, and update `Covers:` annotations across `packages/envelope-port/src/call/` to match `CR-04@v2`, `IW-05@v2`, and the 6 `BRANCH-CALL-*@v2` tags.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/envelope-port/src/call`.
- **Unaffected sibling folders & downstream consumers:** Sibling folders (`declaration`, `error`, `port`, `acceptance`) and downstream consumers (`chain-port`, `concrete-envelope-elgamal-bls12-381-arkworks`, `concrete-proof-schnorr-bls12-381-arkworks`, `plan-orchestrator`) have zero public or `test-support` type, signature, or runtime changes.
- **Coupled revision set:** None (add no `Coupled:` line).
