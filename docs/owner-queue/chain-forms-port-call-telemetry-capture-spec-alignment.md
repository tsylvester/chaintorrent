# Align `chain-forms-port/call` Module Documentation with `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `released`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/chain-forms-port/src/call`
- **Held paths:** `packages/chain-forms-port/src/call`
- **Raised from:** `packages/chain-forms-port/src/call` (`telemetry-capture` cross-reference and executable-specification audit per `docs/agents/standards/structure/workplan-structure/edges.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/agents/standards/testing/tests/telemetry-capture.md`)

## Discovery Finding (Verified on Disk)

- **Already compliant on disk:**
  - `packages/chain-forms-port/Cargo.toml` **line 32** already declares `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }` strictly in `[dev-dependencies]`.
  - Zero local `tracing::Subscriber` implementations (and zero `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` calls) exist anywhere in `packages/chain-forms-port`.
  - `packages/chain-forms-port/src/call/dispatch.rs` already enters the direct `"call_chain_forms"` span (lines 182-188), captures write-only `Instant::now()` (line 190), and emits `"chain_forms_call_succeeded"` (line 148), `"chain_forms_call_refused"` (lines 154-159), and `"chain_forms_call_member_failed"` (lines 162-167) inside `record_call_outcome` (lines 133-170).
  - `packages/chain-forms-port/src/call/test_telemetry.rs` already captures telemetry exclusively through `telemetry_capture::capture::arm` on **4 of the 10** `call_chain_forms` branches:
    1. `BRANCH-CALL-DISPATCH-DERIVE-PRINCIPAL-SUCCESS` (line 86)
    2. `BRANCH-CALL-PRE-DECODE-ACCEPTANCE-REFUSED` (line 148)
    3. `BRANCH-CALL-UNSELECTED-MEMBER-IDENTIFIER` (line 336)
    4. `BRANCH-CALL-MEMBER-ERROR-SURFACED-INTACT` (line 422)
- **Residual module-documentation and test-coverage defects in `packages/chain-forms-port/src/call`:**
  1. `packages/chain-forms-port/src/call/mod.rs` line 1 names `` `telemetry_capture::capture` `` only in plain backticks rather than a `#![cfg_attr(test, ...)]` module-path link `[`telemetry_capture::capture`]`.
  2. Neither the architectural surface nor `Branches (call_chain_forms)` in `packages/chain-forms-port/src/call/mod.rs` documents the `"call_chain_forms"` span, structured outcome events (`duration_us`, `output_form`, `disposition`, secret-free `refusal_detail`), or the `#[cfg(test)]` `telemetry_capture::capture::arm` verification invariant.
  3. `packages/chain-forms-port/src/call/test_telemetry.rs` currently leaves the remaining **6 of the 10** `call_chain_forms` branches without `telemetry_capture::capture::arm` assertions:
     - `BRANCH-CALL-STATELESS-RESUME-BY-KEY-REFUSED` (refusal event carrying `disposition == "pre_effect_failure"` and `refusal_detail == ChainFormsRefusalDetail::KeyPayloadMismatch.to_string()`, i.e. `"idempotency key payload fingerprint mismatch"` per `packages/chain-forms-port/src/error/diagnostics_and_equality.rs` line 95)
     - `BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH@v2` (refusal event carrying `disposition == "value_refusal"` and `refusal_detail == ChainFormsRefusalDetail::ReceiptFormRefusal { expected_slot }.to_string()`, i.e. `"receipt form descriptor refused for slot <expected_slot.name()>"` per `diagnostics_and_equality.rs` lines 77-81)
     - `BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS@v2` (`dispatch.rs` line 139 `output_form` arm: `o.transcript_form.name()`)
     - `BRANCH-CALL-DISPATCH-UNSIGNED-INTENT-SUCCESS` (`dispatch.rs` lines 140-142 `output_form` arm: `o.intent_transcript_form.name()`)
     - `BRANCH-CALL-DISPATCH-ASSEMBLE-SIGNED-INTENT-SUCCESS` (`dispatch.rs` line 143 `output_form` arm: `o.signed_intent_form.name()`)
     - `BRANCH-CALL-DISPATCH-EXTRACT-SIGNED-INTENT-SUCCESS` (`dispatch.rs` lines 144-146 `output_form` arm: `o.intent_transcript_form.name()`)
     Leaving 4 of the 5 `ChainFormsOutput` `output_form` match arms in `dispatch.rs` lines 137-147 (match arms on lines 138-146) and both pre-dispatch refusal details unverified by `telemetry_capture::capture::arm`.

## Planning Grounding

- **`docs/planning/dependency-map/cryptographic-delivery-families.md` line 48** (and `### Import: telemetry-capture`, lines 19-21): declares that `chain-forms-port/call` depends on `[telemetry-capture](#import-telemetry-capture) (test-support)` (consumed via `dev-dependencies` / `test-support` only) alongside `chain-forms-port/{declaration,error,port,acceptance}`, `[boundary-wrappers](#import-boundary-wrappers)`, and `[protocol-products](#import-protocol-products)`, and proves `CR-09, LC-13`.
- **`docs/planning/technical-requirements.md` line 64:** declares that the Ring 1 test-support package `telemetry-capture` owns `RO-04, RO-05, XA-07` (`dev-dependencies` / `test-support` only; zero production consumers), establishing that `chain-forms-port/call` keeps `CR-09` and `LC-13` as its sole `Requirements:` tags and does not claim `RO-04`, `RO-05`, or `XA-07`.

## Planning-Document, Research-Area, and Manifest Edits Required

- **`docs/planning`, `docs/research`, `packages/chain-forms-port/Cargo.toml`, and `packages/chain-forms-port/src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folder `packages/chain-forms-port/src/call`

Apply to `packages/chain-forms-port/src/call/mod.rs`:

1. **Test-only rustdoc cross-reference (`#![cfg_attr(test, ...)]`):** Remove the plain-backtick trailing parenthetical on line 1 and add immediately beneath the leading `//!` summary paragraph:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. **Versioned `Requirements:` tags:** Bump `CR-09@v2` -> `CR-09@v3` and `LC-13@v2` -> `LC-13@v3`. Do not add `RO-04`, `RO-05`, or `XA-07` (owned by `telemetry-capture` per `docs/planning/technical-requirements.md` line 64).
3. **Architectural surface instrumentation bullet:** Under `Production four-slot family-call types and primary entrypoint` (`CallChainFormsFn` / `call_chain_forms`), document the synchronous `tracing::info_span!("call_chain_forms", ...)` span (`run_key`, `stage_identifier`, `member_identifier`, `operation`), write-only elapsed microseconds (`duration_us: u64` from `std::time::Instant::now()`), structured exit events (`"chain_forms_call_succeeded"` with `duration_us` and `output_form`, `"chain_forms_call_refused"` with `duration_us`, `disposition`, and secret-free `refusal_detail`, and `"chain_forms_call_member_failed"` with `duration_us`, `disposition`, and `refusal_detail = "member_source"`), and `#[cfg(test)]` verification exclusively via `telemetry_capture::capture::arm` (`CR-09@v3`, `LC-13@v3`).
4. **Versioned branch contract tags (`Branches (call_chain_forms)`):** Version the 10 `call_chain_forms` branch tags below. In each branch's **`Dependency`** clause, add **only runtime invocations** (`tracing::info_span!`, `tracing::info!` on the 5 success branches or `tracing::warn!` on the 5 refusal/failure branches, and write-only `std::time::Instant::now`); **never** place `[dev-dependencies]` `telemetry_capture::capture::arm` in any branch's production `Dependency` clause. In each branch's **`Outcome`** clause, document the entered/exited `"call_chain_forms"` span, exact structured exit event (`"chain_forms_call_succeeded"` with `duration_us` and the branch's `output_form` arm, `"chain_forms_call_refused"` with `duration_us`, `disposition`, and secret-free `refusal_detail = %detail`, or `"chain_forms_call_member_failed"` with `duration_us`, `disposition`, and `refusal_detail = "member_source"`), and `#[cfg(test)]` verification via `telemetry_capture::capture::arm`:
   - `BRANCH-CALL-UNSELECTED-MEMBER-IDENTIFIER` -> `BRANCH-CALL-UNSELECTED-MEMBER-IDENTIFIER@v2`
   - `BRANCH-CALL-STATELESS-RESUME-BY-KEY-REFUSED` -> `BRANCH-CALL-STATELESS-RESUME-BY-KEY-REFUSED@v2`
   - `BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH@v2` -> `BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH@v3`
   - `BRANCH-CALL-PRE-DECODE-ACCEPTANCE-REFUSED` -> `BRANCH-CALL-PRE-DECODE-ACCEPTANCE-REFUSED@v2`
   - `BRANCH-CALL-MEMBER-ERROR-SURFACED-INTACT` -> `BRANCH-CALL-MEMBER-ERROR-SURFACED-INTACT@v2`
   - `BRANCH-CALL-DISPATCH-DERIVE-PRINCIPAL-SUCCESS` -> `BRANCH-CALL-DISPATCH-DERIVE-PRINCIPAL-SUCCESS@v2`
   - `BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS@v2` -> `BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS@v3`
   - `BRANCH-CALL-DISPATCH-UNSIGNED-INTENT-SUCCESS` -> `BRANCH-CALL-DISPATCH-UNSIGNED-INTENT-SUCCESS@v2`
   - `BRANCH-CALL-DISPATCH-ASSEMBLE-SIGNED-INTENT-SUCCESS` -> `BRANCH-CALL-DISPATCH-ASSEMBLE-SIGNED-INTENT-SUCCESS@v2`
   - `BRANCH-CALL-DISPATCH-EXTRACT-SIGNED-INTENT-SUCCESS` -> `BRANCH-CALL-DISPATCH-EXTRACT-SIGNED-INTENT-SUCCESS@v2`
   Keep all remaining 16 branch tags (`BRANCH-DEPS-DEBUG-IDENTIFIER-SUMMARY`, `BRANCH-TEST-SUPPORT-FUNCTION-MOCKS`, `BRANCH-CONTRACT-*`, `BRANCH-PRODUCER-CONTRACT-*`, `BRANCH-CONSUMER-CONTRACT-*`, `BRANCH-CLOSED-SET-ORDER`) unchanged.
5. **Follow-on obligations for `revise`:**
   - **Expand `telemetry_capture::capture::arm` test coverage in `packages/chain-forms-port/src/call/test_telemetry.rs`** to assert `"call_chain_forms"` span fields/enter-exit counts and exact exit-event fields across all **6 previously uncovered** `BRANCH-CALL-*` branches:
     - `BRANCH-CALL-STATELESS-RESUME-BY-KEY-REFUSED@v2`: WARN `"chain_forms_call_refused"` with `disposition == "pre_effect_failure"` and `refusal_detail == ChainFormsRefusalDetail::KeyPayloadMismatch.to_string()` (`"idempotency key payload fingerprint mismatch"`, `diagnostics_and_equality.rs` line 95).
     - `BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH@v3`: WARN `"chain_forms_call_refused"` with `disposition == "value_refusal"` and `refusal_detail == ChainFormsRefusalDetail::ReceiptFormRefusal { expected_slot }.to_string()` (`"receipt form descriptor refused for slot <expected_slot.name()>"`, `diagnostics_and_equality.rs` lines 77-81), proving secret-free telemetry and single-use recovery.
     - `BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS@v3`: INFO `"chain_forms_call_succeeded"` with `output_form == o.transcript_form.name()` (`dispatch.rs` line 139).
     - `BRANCH-CALL-DISPATCH-UNSIGNED-INTENT-SUCCESS@v2`: INFO `"chain_forms_call_succeeded"` with `output_form == o.intent_transcript_form.name()` (`dispatch.rs` lines 140-142).
     - `BRANCH-CALL-DISPATCH-ASSEMBLE-SIGNED-INTENT-SUCCESS@v2`: INFO `"chain_forms_call_succeeded"` with `output_form == o.signed_intent_form.name()` (`dispatch.rs` line 143).
     - `BRANCH-CALL-DISPATCH-EXTRACT-SIGNED-INTENT-SUCCESS@v2`: INFO `"chain_forms_call_succeeded"` with `output_form == o.intent_transcript_form.name()` (`dispatch.rs` lines 144-146).
     Together with the existing 4 tests, this proves all 10 `call_chain_forms` branches and all 5 `ChainFormsOutput` `output_form` match arms (`dispatch.rs` lines 137-147; arms on lines 138-146).
   - **Update all 25 existing `Covers:` headers across all 8 files in `packages/chain-forms-port/src/call/`** (plus tag the new `test_telemetry.rs` tests) to match `CR-09@v3`, `LC-13@v3`, and the 10 versioned `BRANCH-CALL-*` tags.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/chain-forms-port/src/call`.
  - **All 8 files inside `packages/chain-forms-port/src/call/` whose 25 `Covers:` headers update during `revise`:**
    1. `packages/chain-forms-port/src/call/interface.rs` (1 doctest `Covers:` header)
    2. `packages/chain-forms-port/src/call/test.rs` (3 `Covers:` headers)
    3. `packages/chain-forms-port/src/call/test_acceptance_and_member_err.rs` (2 `Covers:` headers)
    4. `packages/chain-forms-port/src/call/test_dispatch_success.rs` (5 `Covers:` headers)
    5. `packages/chain-forms-port/src/call/test_telemetry.rs` (4 existing `Covers:` headers + new tests for the 6 newly covered branches)
    6. `packages/chain-forms-port/src/call/test_contract_and_types.rs` (4 `Covers:` headers)
    7. `packages/chain-forms-port/src/call/test_contract_runners.rs` (3 `Covers:` headers)
    8. `packages/chain-forms-port/src/call/test_consumer_contract.rs` (3 `Covers:` headers)
- **Unaffected sibling folders:** `packages/chain-forms-port/src/{declaration,error,port,acceptance}` (**built**) do not cross-reference `chain_forms_port::call` and require zero edits.
- **Downstream folders on disk that cross-reference `chain_forms_port::call` (4 total; zero type, signature, or runtime changes):**
  1. `packages/concrete-chain-forms-evm/src/concrete` — **built** (holds `Requirements:` tags `CR-09`, `LC-13`, `BS33`, `S32`, `X33`; cross-references `[`chain_forms_port::call`]`); requires post-commit cross-reference `validate` per `docs/agents/process/roles.md`.
  2. `packages/concrete-chain-forms-pq/src/concrete` — **plan-only** (stub `mod.rs`, no `Requirements:` tags yet; cross-references `[`chain_forms_port::call`]`); unaffected by this correction.
  3. `packages/concrete-proof-schnorr-bls12-381-arkworks/src/concrete` — **plan-only** (`mod.rs` and `bench.rs`, no `Requirements:` tags yet; cross-references `[`chain_forms_port::call`]`); unaffected by this correction.
  4. `packages/plan-orchestrator/src/saga_runner` — **plan-only** (`mod.rs`, holds `Requirements:` tags `XA-03`, `XA-04`, `SI-10`, `NF-R13`; cross-references `[`chain_forms_port::call`]`); qualifies for post-commit cross-reference `validate` per `docs/agents/process/roles.md`.
- **Coupled revision set:** None (add no `Coupled:` line).
