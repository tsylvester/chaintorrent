//! Single operating-system entropy family call entrypoint and test-support producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This entry folder of `entropy-port` depends exclusively on [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], and the workspace's direct `tracing` instrumentation facade (with zero concrete, adapter, or other third-party vendor dependencies and zero operating-system clock reads in decision or return paths), and owns the sole family call dispatch entrypoint injected into entropy-drawing concretes, stages, and composition roots alongside the `test-support` producer and consumer contract test runners (exposing zero concrete or adapter types and returning no concrete, adapter, or callback handles):
//! - Registered-member map alias `EntropyMemberMap = std::collections::BTreeMap<EntropyIdentifier, std::sync::Arc<dyn IEntropyPort>>` and family call collaborator slot `EntropyCallDeps` (`Clone`, custom `std::fmt::Debug`) holding `pub members: EntropyMemberMap` keyed by typed `EntropyIdentifier` from [`crate::declaration`] (never by text, and requiring zero structural change to `EntropyCallDeps` or `call_entropy` if a further member identifier is added; `Debug` renders sorted registered `EntropyIdentifier` keys alone because `IEntropyPort` in [`crate::port`] requires no `Debug` supertrait and member internals stay private).
//! - Family call parameter slot `EntropyCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) pairing `pub identifier: EntropyIdentifier` and `pub plan_params: EntropyPlanParams` from [`crate::declaration`], paired with `EntropyPortPayload` (`pub idempotency_key: StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `pub envelope: EntropyInvocationEnvelope::Fresh(EntropyInput)`) and sendable future alias `EntropyCallFuture<'a>` from [`crate::port`].
//! - Direct two-arm family call return alias `EntropyCallReturn = Result<EntropyOutput, EntropyError>` (identical to `EntropyPortReturn` in [`crate::port`], with zero per-function return wrapper structs), higher-ranked function-pointer alias `EntropyCallFn = for<'a> fn(&'a EntropyCallDeps, EntropyCallParams, EntropyPortPayload) -> EntropyCallFuture<'a>`, and primary family call entrypoint `call_entropy<'a>(deps: &'a EntropyCallDeps, params: EntropyCallParams, payload: EntropyPortPayload) -> EntropyCallFuture<'a>`:
//!   - Refuses unselected member identifiers absent from `deps.members` before any port call as `EntropyError` from [`crate::error`] pairing `EntropyDisposition::PreEffectFailure` with `EntropyRefusalDetail::UnselectedIdentifier { identifier: params.identifier }` (classified as `PreEffectFailure` rather than `ValueRefusal` because missing member wiring precedes receipt validation and any OS draw rather than rejecting a runtime payload value or service request).
//!   - Executes inside a direct `tracing` span (`ENTROPY_CALL_SPAN_NAME = "entropy_port.call"`, attached across `EntropyCallFuture` via `tracing::Instrument::instrument` so zero `!Send` span guard is held across `.await`) carrying secret-free `(run_key, stage_id, member_id)` correlation fields derived in lowercase hex and canonical `.name()` spellings from `payload.idempotency_key` (`scope_kind().name()`, `correlation_id()`, `stage_identity_digest()`) and `params.identifier.name()`, projects `params.plan_params` into `EntropyPortParams { plan_params: params.plan_params }` without relaying `params.identifier` across the port boundary, invokes `IEntropyPort::invoke` on the selected `&'a dyn IEntropyPort` handle with `payload`,
//!     emits a secret-free structured `tracing` outcome event (`tracing::info!` on `Ok`, `tracing::warn!` on `Err`) inside that span on every return path carrying monotonic telemetry `duration_micros: u64` (`u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)`), closed request/output form descriptors, and on `Err` `EntropyDisposition::name`, `EntropyRefusalDetail` canonical kind spelling (or `"member_source"`), and `EntropySlot::name` where applicable (never `Debug` or `Display` text or raw secret bytes), and forwards `EntropyOutput` or `EntropyError` intact;
//!     rationale: `entropy-port` is a leaf operating-system randomness family port with zero `clock-port` dependency (`EntropyCallDeps` holds only `EntropyMemberMap`), so `std::time::Instant` measures write-only `tracing` outcome-event telemetry duration alone without influencing any branch decision, return value, or error payload;
//!     `#[cfg(test)]` verification captures all `"entropy_port.call"` spans and structured outcome events exclusively via `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`) against target `"entropy_port::call"` with bounded `max_records` and zero local `tracing::Subscriber` implementations, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, and zero local capture harness.
//! - `#[cfg(any(test, feature = "test-support"))]` reusable producer and consumer contract test runners executing through `accept_entropy` from [`crate::acceptance`] and `call_entropy` over multi-sample valid and malformed `EntropyRequestProduct` fixtures from [`crate::declaration`]:
//!   - Bounded interior-sampling ceiling `MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT: usize = 64` (bounding per-invocation seeded interior draw-width evaluations while boundary endpoints `min_draw_byte_length` and `max_draw_byte_length` are always exercised), shared contract parameter struct `EntropyContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`: `pub declaration: EntropyDeclaration`, `pub seed: u64`, `pub interior_sample_count: usize`), and shared contract payload struct `EntropyContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`: `pub idempotency_key: StageIdempotencyKey`).
//!   - Producer contract runner `run_entropy_producer_contract<'a>(deps: &'a EntropyCallDeps, params: EntropyContractParams, payload: EntropyContractPayload) -> EntropyProducerContractFuture<'a>` (`EntropyProducerContractFn = for<'a> fn(&'a EntropyCallDeps, EntropyContractParams, EntropyContractPayload) -> EntropyProducerContractFuture<'a>`, resolving to `EntropyProducerContractReturn = Result<EntropyProducerContractSuccessReturn, EntropyProducerContractErrorReturn>`):
//!     - Proves every emitted `EntropyOutput` over accepted `EntropyRequestFormDescriptor::FreshDraw` samples matches `accept_entropy`'s computed `EntropyOutputForms`, passes `EntropyDrawProduct::decode_receipt` under `SecretMaterialKind::EntropyDraw` and `SecretCustodyClass::MemoryOnly`, and emits canonical form-descriptor-only `Debug` and `Display` diagnostics.
//!     - Returns `EntropyProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`: `pub verified_sample_count: usize`) or secret-free uniquely owned `EntropyProducerContractErrorReturn` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`).
//!     - `EntropyProducerContractErrorReturn` variants: `InteriorSampleCountExceedsMaximum { requested_count: usize, max_count: usize }`, `RequestSampleEncoding(EntropyDeclarationError)`, `UnexpectedCompositionRefusal(EntropyCompositionRefusal)`, `CallInvocation { draw_byte_length: usize, error: EntropyError }`, `OutputFormMismatch { expected: EntropyOutputForms, actual: EntropyOutputForms }`, `DrawReceiptConformance { expected_form: EntropyDrawFormDescriptor, error: EntropyDeclarationError }`, and `NonCanonicalDescriptorDiagnostic { expected_form: EntropyDrawFormDescriptor }`.
//!   - Consumer contract runner `run_entropy_consumer_contract<'a>(deps: &'a EntropyCallDeps, params: EntropyContractParams, payload: EntropyContractPayload) -> EntropyConsumerContractFuture<'a>` (`EntropyConsumerContractFn = for<'a> fn(&'a EntropyCallDeps, EntropyContractParams, EntropyContractPayload) -> EntropyConsumerContractFuture<'a>`, resolving to `EntropyConsumerContractReturn = Result<EntropyConsumerContractSuccessReturn, EntropyConsumerContractErrorReturn>`):
//!     - Proves acceptance at `min_draw_byte_length`, `max_draw_byte_length`, and seeded interior widths; pre-run and receipt `ReceiptFormRefusal { expected_slot: EntropySlot::Request }` (`EntropyDisposition::ValueRefusal`) just below `min_draw_byte_length`, just above `max_draw_byte_length`, and on cross-slot `EntropySlotRelation::RequestWidthMatchesPlanDrawWidth` mismatches; and `EntropyDisposition::ValueRefusal` on malformed canonical request encodings under accepted descriptors (replaying persisted regression fixtures before seeded corruptions).
//!     - Returns `EntropyConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`: `pub verified_accepted_sample_count: usize`, `pub verified_boundary_refusal_count: usize`, `pub verified_malformed_refusal_count: usize`) or secret-free uniquely owned `EntropyConsumerContractErrorReturn` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`), recording `EntropyOutputForms` and dropping `EntropyOutput` immediately whenever an unexpected draw occurs so zero secret bytes enter any error.
//!     - `EntropyConsumerContractErrorReturn` intake and accepted-sample variants: `InteriorSampleCountExceedsMaximum { requested_count: usize, max_count: usize }`, `FixturePreparation(EntropyDeclarationError)`, `UnexpectedCompositionRefusal(EntropyCompositionRefusal)`, `AcceptedSampleCall { draw_byte_length: usize, error: EntropyError }`, `AcceptedSampleOutputFormMismatch { expected: EntropyOutputForms, actual: EntropyOutputForms }`, and `AcceptedSampleReceiptDecode { expected_form: EntropyDrawFormDescriptor, error: EntropyDeclarationError }`.
//!     - `EntropyConsumerContractErrorReturn` boundary and malformed-encoding variants: `BoundaryAcceptedByFold { plan_draw_byte_length: usize, request_form: EntropyRequestFormDescriptor, computed_output: EntropyOutputForms }`, `BoundaryAcceptedByMember { plan_draw_byte_length: usize, request_form: EntropyRequestFormDescriptor, output_forms: EntropyOutputForms }`, `UnexpectedBoundaryError { plan_draw_byte_length: usize, request_form: EntropyRequestFormDescriptor, error: EntropyError }`, `MalformedEncodingAccepted { accepted_form: EntropyRequestFormDescriptor, output_forms: EntropyOutputForms }`, and `UnexpectedMalformedDisposition { accepted_form: EntropyRequestFormDescriptor, error: EntropyError }`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and function mocks (with zero invalidators on trusted in-process parameter and payload structs):
//!   - Family-call builders and mock: `EntropyCallDepsOverrides` (fieldless `Default`, because `members: EntropyMemberMap` holds injected `IEntropyPort` collaborator handles and is taken as a handed leading parameter in field order by `build_entropy_call_deps(members: EntropyMemberMap, overrides: EntropyCallDepsOverrides) -> EntropyCallDeps`), `EntropyCallParamsOverrides`, `build_entropy_call_params`, and `mock_call_entropy`.
//!   - Contract-runner builders and mocks: `EntropyContractParamsOverrides`, `build_entropy_contract_params`, `EntropyContractPayloadOverrides`, `build_entropy_contract_payload`, `EntropyProducerContractSuccessReturnOverrides`, `build_entropy_producer_contract_success_return`, `mock_run_entropy_producer_contract`, `EntropyConsumerContractSuccessReturnOverrides`, `build_entropy_consumer_contract_success_return`, and `mock_run_entropy_consumer_contract`.
//!
//! Requirements:
//! - `CR-05@v2`
//!
//! Branches (`EntropyCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY`:
//!   Condition: `EntropyCallDeps` formatted via `std::fmt::Debug`.
//!   Decision: collects registered `EntropyIdentifier` keys from `self.members.keys()` in deterministic `BTreeMap` order and emits struct diagnostic field `registered_identifiers` via `std::fmt::Formatter::debug_struct` without requiring `Debug` on `dyn IEntropyPort` or inspecting member state.
//!   Dependency: `std::collections::BTreeMap::keys` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free registered-identifier diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`call_entropy`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v3`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None` because `params.identifier` is absent from `deps.members`.
//!   Decision: enters the `"entropy_port.call"` `tracing::info_span!` carrying secret-free `(run_key, stage_id, member_id)` correlation fields via `tracing::Instrument::instrument`, refuses dispatch prior to any member invocation via `EntropyError::from_refusal_detail(EntropyRefusalParams { disposition: EntropyDisposition::PreEffectFailure, detail: EntropyRefusalDetail::UnselectedIdentifier { identifier: params.identifier } })` (carrying zero single-use wrappers because `EntropyPortPayload` holds only multi-use `EntropyInput`), and emits a secret-free structured `tracing::warn!` outcome event carrying `duration_micros`, the closed request form descriptor, and canonical `(disposition, refusal_detail)` spellings (`EntropyDisposition::name` and `EntropyRefusalDetail::kind_name`).
//!   Dependency: `std::collections::BTreeMap::get`, `StageIdempotencyKey::scope_kind`, `IdempotencyScopeKind::name`, `StageIdempotencyKey::correlation_id`, `StageIdempotencyKey::stage_identity_digest`, `EntropyIdentifier::name`, `EntropyInput::input_forms`, `std::time::Instant::now`, `std::time::Instant::elapsed`, `EntropyError::from_refusal_detail`, `EntropyDisposition::name`, `EntropyRefusalDetail::kind_name`, `tracing::info_span!`, `tracing::warn!`, `tracing::Instrument::instrument`, and `Box::pin`.
//!   Outcome: emits the secret-free structured `tracing::warn!` outcome event carrying `duration_micros`, the closed request form descriptor, and canonical `(disposition, refusal_detail)` spellings inside the `"entropy_port.call"` span (verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` against `"entropy_port::call"` with bounded `max_records`), and returns the instrumented `EntropyCallFuture` resolving intact to `Err(EntropyError)` pairing `EntropyDisposition::PreEffectFailure` with `EntropyRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`.
//! - `BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v3`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)` and `member.invoke(EntropyPortParams { plan_params: params.plan_params }, payload)` resolves to `Ok(output)`.
//!   Decision: enters the `"entropy_port.call"` `tracing::info_span!` carrying secret-free `(run_key, stage_id, member_id)` correlation fields via `tracing::Instrument::instrument`, projects `params.plan_params` into `EntropyPortParams { plan_params: params.plan_params }` without relaying `params.identifier` across the port trait boundary, invokes `IEntropyPort::invoke` on the selected `&'a dyn IEntropyPort` handle with `payload`, emits a secret-free structured `tracing::info!` outcome event carrying `duration_micros` and closed request and output form descriptors (`EntropyInput::input_forms` and `EntropyOutput::output_forms`), and forwards `EntropyOutput` intact.
//!   Dependency: `std::collections::BTreeMap::get`, `StageIdempotencyKey::scope_kind`, `IdempotencyScopeKind::name`, `StageIdempotencyKey::correlation_id`, `StageIdempotencyKey::stage_identity_digest`, `EntropyIdentifier::name`, `EntropyInput::input_forms`, `std::time::Instant::now`, `IEntropyPort::invoke`, `std::time::Instant::elapsed`, `EntropyOutput::output_forms`, `tracing::info_span!`, `tracing::info!`, `tracing::Instrument::instrument`, and `Box::pin`.
//!   Outcome: emits the secret-free structured `tracing::info!` outcome event carrying `duration_micros` and closed request/output form descriptors inside the `"entropy_port.call"` span (verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` against `"entropy_port::call"` with bounded `max_records`), and returns the instrumented `EntropyCallFuture` resolving intact to `Ok(output)`.
//! - `BRANCH-CALL-DISPATCH-MEMBER-ERROR@v3`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)` and `member.invoke(EntropyPortParams { plan_params: params.plan_params }, payload)` resolves to `Err(error)`.
//!   Decision: enters the `"entropy_port.call"` `tracing::info_span!` carrying secret-free `(run_key, stage_id, member_id)` correlation fields via `tracing::Instrument::instrument`, projects `params.plan_params` into `EntropyPortParams { plan_params: params.plan_params }` without relaying `params.identifier` across the port trait boundary, invokes `IEntropyPort::invoke` on the selected `&'a dyn IEntropyPort` handle with `payload`, emits a secret-free structured `tracing::warn!` outcome event carrying `duration_micros`, the closed request form descriptor, and canonical `(disposition, refusal_detail)` spellings (`EntropyDisposition::name`, `EntropyRefusalDetail::kind_name` or `"member_source"`, and `EntropySlot::name` where applicable), and surfaces `EntropyError` intact (`EntropyDisposition::ValueRefusal` or `EntropyDisposition::PreEffectFailure`, preserving `downcast_member_source` opaque-source type recovery).
//!   Dependency: `std::collections::BTreeMap::get`, `StageIdempotencyKey::scope_kind`, `IdempotencyScopeKind::name`, `StageIdempotencyKey::correlation_id`, `StageIdempotencyKey::stage_identity_digest`, `EntropyIdentifier::name`, `EntropyInput::input_forms`, `std::time::Instant::now`, `IEntropyPort::invoke`, `std::time::Instant::elapsed`, `EntropyError::disposition`, `EntropyDisposition::name`, `EntropyError::refusal_detail`, `EntropyError::cause_kind`, `EntropyCauseKind::name`, `EntropyRefusalDetail::kind_name`, `EntropySlot::name`, `tracing::info_span!`, `tracing::warn!`, `tracing::Instrument::instrument`, and `Box::pin`.
//!   Outcome: emits the secret-free structured `tracing::warn!` outcome event carrying `duration_micros`, the closed request form descriptor, and canonical `(disposition, refusal_detail)` spellings inside the `"entropy_port.call"` span (verified in `#[cfg(test)]` via `telemetry_capture::capture::arm` against `"entropy_port::call"` with bounded `max_records`), and returns the instrumented `EntropyCallFuture` resolving intact to `Err(error)` unchanged.
//!
//! Branches (`run_entropy_producer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `params.interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` (`64`).
//!   Decision: rejects unbounded interior sample count exceeding `MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` (`64`) prior to sample generation or member invocation.
//!   Dependency: `std::future::ready` and `Box::pin`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Err(EntropyProducerContractErrorReturn::InteriorSampleCountExceedsMaximum { requested_count: params.interior_sample_count, max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT })`.
//! - `BRANCH-PRODUCER-CONTRACT-REQUEST-SAMPLE-ENCODING-FAILURE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `params.interior_sample_count <= MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` and constructing the multi-sample valid `EntropyRequestProduct` suite across `params.declaration.draw_bounds()` (`min_draw_byte_length`, `max_draw_byte_length`, and deterministic `params.seed`-derived interior widths up to `params.interior_sample_count`) returns `Err(error)`.
//!   Decision: aborts before member invocation and carries `EntropyDeclarationError` intact.
//!   Dependency: [`crate::declaration`] `test-support` multi-sample request form builder and `EntropyRequestProduct::encode`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Err(EntropyProducerContractErrorReturn::RequestSampleEncoding(error))`.
//! - `BRANCH-PRODUCER-CONTRACT-UNEXPECTED-COMPOSITION-REFUSAL`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `accept_entropy` returns `Err(refusal)` for an in-bounds `(params.declaration, EntropyPlanParams { draw_byte_length }, input.input_forms())` sample.
//!   Decision: surfaces the unexpected pre-run `EntropyCompositionRefusal` intact prior to `call_entropy`.
//!   Dependency: `EntropyInput::input_forms` and `accept_entropy`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Err(EntropyProducerContractErrorReturn::UnexpectedCompositionRefusal(refusal))`.
//! - `BRANCH-PRODUCER-CONTRACT-CALL-ERROR`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `accept_entropy` returns `Ok(expected_output_forms)` for an in-bounds sample and `call_entropy` resolves to `Err(error)`.
//!   Decision: pairs the failing `draw_byte_length` with the intact `EntropyError` in `CallInvocation`.
//!   Dependency: `accept_entropy` and `call_entropy`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Err(EntropyProducerContractErrorReturn::CallInvocation { draw_byte_length, error })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-FORM-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `call_entropy` resolves to `Ok(output)` for an in-bounds sample and `output.output_forms() != expected_output_forms`.
//!   Decision: records `actual = output.output_forms()`, drops `output` immediately so its private `SecretWrapper` zeroizes in place, and refuses the mismatched output form descriptor before receipt decoding.
//!   Dependency: `accept_entropy`, `call_entropy`, and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Err(EntropyProducerContractErrorReturn::OutputFormMismatch { expected: expected_output_forms, actual })`.
//! - `BRANCH-PRODUCER-CONTRACT-RECEIPT-CONFORMANCE-FAILURE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `call_entropy` resolves to `Ok(output)` with `output.output_forms() == expected_output_forms`, and `output.random_bytes.decode_receipt(expected_output_forms.random_bytes)` returns `Err(error)`.
//!   Decision: drops `output` to zeroize its private buffer and carries the receipt-decoder conformance `EntropyDeclarationError` intact.
//!   Dependency: `EntropyDrawProduct::decode_receipt`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Err(EntropyProducerContractErrorReturn::DrawReceiptConformance { expected_form: expected_output_forms.random_bytes, error })`.
//! - `BRANCH-PRODUCER-CONTRACT-NON-CANONICAL-DIAGNOSTIC`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `output.random_bytes.decode_receipt(expected_output_forms.random_bytes)` returns `Ok(view)`, and `view.random_bytes.form_descriptor() != expected_output_forms.random_bytes.secret_form_descriptor()`, `view.random_bytes.expose_secret_bytes().len() != expected_output_forms.random_bytes.draw_byte_length()`, or `Debug`/`Display` rendering of `output.random_bytes` or `view` deviates from its canonical form-descriptor-only summary.
//!   Decision: drops `view` and `output` to zeroize secret bytes and refuses the descriptor or diagnostic violation without copying secret material into the error.
//!   Dependency: `EntropyDrawProduct::decode_receipt`, `EntropyDrawFormDescriptor::secret_form_descriptor`, `EntropyDrawFormDescriptor::draw_byte_length`, `SecretWrapper::form_descriptor`, and `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Err(EntropyProducerContractErrorReturn::NonCanonicalDescriptorDiagnostic { expected_form: expected_output_forms.random_bytes })`.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-SAMPLES-VERIFIED`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, every generated in-bounds `EntropyRequestProduct` sample across `params.declaration.draw_bounds()` (`min_draw_byte_length`, `max_draw_byte_length`, and deterministic seeded interior widths) passes `accept_entropy`, resolves `call_entropy` to `Ok(output)`, matches `expected_output_forms`, passes `EntropyDrawProduct::decode_receipt` under `SecretMaterialKind::EntropyDraw` and `SecretCustodyClass::MemoryOnly` of exact byte length `draw_byte_length`, and renders canonical form-descriptor-only `Debug` and `Display` output.
//!   Decision: tallies `verified_sample_count` via checked addition (`usize::checked_add`) and drops every `EntropyDrawView` and `EntropyOutput` so secret bytes zeroize on completion.
//!   Dependency: `accept_entropy`, `call_entropy`, `EntropyOutput::output_forms`, `EntropyDrawProduct::decode_receipt`, `SecretWrapper::form_descriptor`, and `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `EntropyProducerContractFuture` resolving to `Ok(EntropyProducerContractSuccessReturn { verified_sample_count })`.
//!
//! Branches (`EntropyProducerContractErrorReturn::fmt` for `std::fmt::Display` and `EntropyProducerContractErrorReturn::source` for `std::error::Error`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, any `EntropyProducerContractErrorReturn` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret sample counts, draw byte widths, form descriptors, and carried `EntropyDeclarationError`, `EntropyCompositionRefusal`, or `EntropyError` diagnostics without emitting raw secret bytes.
//!   Dependency: `EntropyDrawFormDescriptor::fmt`, `EntropyDeclarationError::fmt`, `EntropyCompositionRefusal::fmt`, `EntropyError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-PRODUCER-CONTRACT-ERROR-SOURCE-DELEGATE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `std::error::Error::source` called on `RequestSampleEncoding(inner)`, `UnexpectedCompositionRefusal(inner)`, `CallInvocation { error, .. }`, or `DrawReceiptConformance { error, .. }`.
//!   Decision: exhaustive `match` borrows the carried `std::error::Error` source as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-PRODUCER-CONTRACT-ERROR-SOURCE-LOCAL`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `std::error::Error::source` called on `InteriorSampleCountExceedsMaximum`, `OutputFormMismatch`, or `NonCanonicalDescriptorDiagnostic`.
//!   Decision: exhaustive `match` identifies no lower `std::error::Error` cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`run_entropy_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `params.interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` (`64`).
//!   Decision: rejects unbounded interior sample count exceeding `MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` (`64`) prior to fixture construction or member invocation.
//!   Dependency: `std::future::ready` and `Box::pin`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum { requested_count: params.interior_sample_count, max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT })`.
//! - `BRANCH-CONSUMER-CONTRACT-FIXTURE-PREPARATION-FAILURE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `params.interior_sample_count <= MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` and constructing an accepted sample, an out-of-bounds descriptor fixture, or a malformed-encoding fixture from [`crate::declaration`] returns `Err(error)`.
//!   Decision: aborts before member invocation and carries `EntropyDeclarationError` intact.
//!   Dependency: [`crate::declaration`] `test-support` request form builder, untrusted-byte product wrapper, and malformed-encoding generator.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::FixturePreparation(error))`.
//! - `BRANCH-CONSUMER-CONTRACT-UNEXPECTED-COMPOSITION-REFUSAL`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `accept_entropy` returns `Err(refusal)` for an accepted `EntropyRequestFormDescriptor::FreshDraw` sample within `params.declaration.draw_bounds()` (`min_draw_byte_length`, `max_draw_byte_length`, or a seeded interior width) paired with matching `EntropyPlanParams`.
//!   Decision: surfaces the unexpected `EntropyCompositionRefusal` intact.
//!   Dependency: `EntropyInput::input_forms` and `accept_entropy`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::UnexpectedCompositionRefusal(refusal))`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-SAMPLE-CALL-ERROR`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `call_entropy` resolves to `Err(error)` for an accepted `EntropyRequestFormDescriptor::FreshDraw` sample within `params.declaration.draw_bounds()` paired with matching `EntropyPlanParams`.
//!   Decision: pairs the failing `draw_byte_length` with the intact `EntropyError` in `AcceptedSampleCall`.
//!   Dependency: `call_entropy`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::AcceptedSampleCall { draw_byte_length, error })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-OUTPUT-FORM-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `call_entropy` resolves to `Ok(output)` for an accepted sample and `output.output_forms() != expected_output_forms`.
//!   Decision: records `actual = output.output_forms()`, drops `output` immediately to zeroize secret bytes, and refuses the mismatched output form descriptor.
//!   Dependency: `call_entropy` and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::AcceptedSampleOutputFormMismatch { expected: expected_output_forms, actual })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-RECEIPT-DECODE-FAILURE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `call_entropy` resolves to `Ok(output)` with `output.output_forms() == expected_output_forms`, and `output.random_bytes.decode_receipt(expected_output_forms.random_bytes)` returns `Err(error)`.
//!   Decision: drops `output` to zeroize secret bytes and surfaces `EntropyDeclarationError` intact.
//!   Dependency: `EntropyDrawProduct::decode_receipt`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::AcceptedSampleReceiptDecode { expected_form: expected_output_forms.random_bytes, error })`.
//! - `BRANCH-CONSUMER-CONTRACT-BOUNDARY-ACCEPTED-BY-FOLD`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `accept_entropy` returns `Ok(computed_output)` for a draw width just below `min_draw_byte_length` (`min_draw_byte_length - 1` via `checked_sub` when `min_draw_byte_length > MIN_ENTROPY_DRAW_BYTE_LENGTH`, or `0` when `min_draw_byte_length == MIN_ENTROPY_DRAW_BYTE_LENGTH`), a draw width just above `max_draw_byte_length` (`max_draw_byte_length + 1` via `checked_add` when `max_draw_byte_length < MAX_ENTROPY_DRAW_BYTE_LENGTH`, or `MAX_ENTROPY_DRAW_BYTE_LENGTH + 1` when `max_draw_byte_length == MAX_ENTROPY_DRAW_BYTE_LENGTH`), or a cross-slot width mismatch (`plan_params.draw_byte_length = min_draw_byte_length` paired with `request` at `max_draw_byte_length` when `min_draw_byte_length < max_draw_byte_length`).
//!   Decision: detects missing pre-run boundary or cross-slot acceptance refusal.
//!   Dependency: `accept_entropy`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::BoundaryAcceptedByFold { plan_draw_byte_length, request_form, computed_output })`.
//! - `BRANCH-CONSUMER-CONTRACT-BOUNDARY-ACCEPTED-BY-MEMBER`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `accept_entropy` refuses an out-of-bounds or cross-slot mismatched `(plan_params, request_form)` receipt case, and `call_entropy` unexpectedly resolves to `Ok(output)`.
//!   Decision: records `output_forms = output.output_forms()` and drops `output` immediately so zero secret bytes enter the error.
//!   Dependency: `call_entropy` and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::BoundaryAcceptedByMember { plan_draw_byte_length, request_form, output_forms })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNEXPECTED-BOUNDARY-ERROR`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `call_entropy` resolves to `Err(error)` on an out-of-bounds or cross-slot mismatched receipt case, and `error.disposition() != EntropyDisposition::ValueRefusal` or `error.refusal_detail() != Some(&EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request })`.
//!   Decision: rejects non-conformant receipt refusal disposition or refusal detail, carrying `error` intact.
//!   Dependency: `call_entropy`, `EntropyError::disposition`, and `EntropyError::refusal_detail`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::UnexpectedBoundaryError { plan_draw_byte_length, request_form, error })`.
//! - `BRANCH-CONSUMER-CONTRACT-MALFORMED-ENCODING-ACCEPTED`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, for a malformed `EntropyRequestProduct` case emitted by [`crate::declaration`]'s `test-support` malformed-encoding generator (replaying persisted regression fixtures before seeded corruptions across frame length, leading tag, unsupported encoding version, and encoded little-endian `u32` width under an accepted `EntropyRequestFormDescriptor::FreshDraw`), `call_entropy` resolves to `Ok(output)`.
//!   Decision: records `output_forms = output.output_forms()` and drops `output` immediately so zero secret bytes enter the error.
//!   Dependency: [`crate::declaration`] `test-support` malformed-encoding generator, `call_entropy`, and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::MalformedEncodingAccepted { accepted_form, output_forms })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNEXPECTED-MALFORMED-DISPOSITION`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `call_entropy` resolves to `Err(error)` on a malformed `EntropyRequestProduct` encoding under an accepted `EntropyRequestFormDescriptor::FreshDraw`, and `error.disposition() != EntropyDisposition::ValueRefusal`.
//!   Decision: rejects non-`ValueRefusal` failure disposition on malformed canonical request data, carrying `error` intact.
//!   Dependency: [`crate::declaration`] `test-support` malformed-encoding generator, `call_entropy`, and `EntropyError::disposition`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Err(EntropyConsumerContractErrorReturn::UnexpectedMalformedDisposition { accepted_form, error })`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CASES-VERIFIED`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, every accepted `EntropyRequestFormDescriptor::FreshDraw` sample across `params.declaration.draw_bounds()` (`min_draw_byte_length`, `max_draw_byte_length`, and deterministic seeded interior widths) succeeds and passes `EntropyDrawProduct::decode_receipt`, every out-of-bounds width just outside `min_draw_byte_length` and `max_draw_byte_length` (plus cross-slot width mismatch where `min_draw_byte_length < max_draw_byte_length`) is refused by `accept_entropy` and by `call_entropy` with `EntropyDisposition::ValueRefusal` and `EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request }`, and every malformed `EntropyRequestProduct` encoding under accepted descriptors (persisted regression fixtures replayed first, plus seeded malformed frames) fails via `call_entropy` with `EntropyDisposition::ValueRefusal`.
//!   Decision: tallies `verified_accepted_sample_count`, `verified_boundary_refusal_count`, and `verified_malformed_refusal_count` via checked addition (`usize::checked_add`) and drops all decoded views and outputs so secret bytes zeroize on completion.
//!   Dependency: `accept_entropy`, `call_entropy`, `EntropyOutput::output_forms`, `EntropyDrawProduct::decode_receipt`, `EntropyError::disposition`, and `EntropyError::refusal_detail`.
//!   Outcome: returns `EntropyConsumerContractFuture` resolving to `Ok(EntropyConsumerContractSuccessReturn { verified_accepted_sample_count, verified_boundary_refusal_count, verified_malformed_refusal_count })`.
//!
//! Branches (`EntropyConsumerContractErrorReturn::fmt` for `std::fmt::Display` and `EntropyConsumerContractErrorReturn::source` for `std::error::Error`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, any `EntropyConsumerContractErrorReturn` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret sample counts, draw byte widths, form descriptors, and carried `EntropyDeclarationError`, `EntropyCompositionRefusal`, or `EntropyError` diagnostics without emitting raw secret bytes.
//!   Dependency: `EntropyRequestFormDescriptor::fmt`, `EntropyDrawFormDescriptor::fmt`, `EntropyDeclarationError::fmt`, `EntropyCompositionRefusal::fmt`, `EntropyError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-CONSUMER-CONTRACT-ERROR-SOURCE-DELEGATE`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `std::error::Error::source` called on `FixturePreparation(inner)`, `UnexpectedCompositionRefusal(inner)`, `AcceptedSampleCall { error, .. }`, `AcceptedSampleReceiptDecode { error, .. }`, `UnexpectedBoundaryError { error, .. }`, or `UnexpectedMalformedDisposition { error, .. }`.
//!   Decision: exhaustive `match` borrows the carried `std::error::Error` source as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-CONSUMER-CONTRACT-ERROR-SOURCE-LOCAL`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `std::error::Error::source` called on `InteriorSampleCountExceedsMaximum`, `AcceptedSampleOutputFormMismatch`, `BoundaryAcceptedByFold`, `BoundaryAcceptedByMember`, or `MalformedEncodingAccepted`.
//!   Decision: exhaustive `match` identifies no lower `std::error::Error` cause.
//!   Dependency: none.
//!   Outcome: returns `None`.

#[cfg(any(test, feature = "test-support"))]
mod consumer_contract;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod producer_contract;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_contract_refusals;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_telemetry;

use std::fmt::Write;
use std::sync::Arc;
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use tracing::Instrument;

use crate::declaration::{
    EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInputForms, EntropyOutputForms,
    EntropyRequestFormDescriptor,
};
use crate::error::{EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams};
use crate::port::{
    EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::consumer_contract::run_entropy_consumer_contract;
pub use self::interface::{
    ENTROPY_CALL_SPAN_NAME, EntropyCallDeps, EntropyCallFn, EntropyCallParams, EntropyCallReturn,
    EntropyMemberMap,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    EntropyConsumerContractErrorReturn, EntropyConsumerContractFn, EntropyConsumerContractFuture,
    EntropyConsumerContractReturn, EntropyConsumerContractSuccessReturn, EntropyContractParams,
    EntropyContractPayload, EntropyProducerContractErrorReturn, EntropyProducerContractFn,
    EntropyProducerContractFuture, EntropyProducerContractReturn,
    EntropyProducerContractSuccessReturn, MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EntropyCallDepsOverrides, EntropyCallParamsOverrides,
    EntropyConsumerContractSuccessReturnOverrides, EntropyContractParamsOverrides,
    EntropyContractPayloadOverrides, EntropyProducerContractSuccessReturnOverrides,
    build_entropy_call_deps, build_entropy_call_params,
    build_entropy_consumer_contract_success_return, build_entropy_contract_params,
    build_entropy_contract_payload, build_entropy_producer_contract_success_return,
    mock_call_entropy, mock_run_entropy_consumer_contract, mock_run_entropy_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::producer_contract::run_entropy_producer_contract;

impl std::fmt::Debug for EntropyCallDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let registered_identifiers: Vec<EntropyIdentifier> = self.members.keys().copied().collect();
        f.debug_struct("EntropyCallDeps")
            .field("registered_identifiers", &registered_identifiers)
            .finish()
    }
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn build_entropy_call_span(
    idempotency_key: &StageIdempotencyKey,
    identifier: EntropyIdentifier,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    let stage_id = format!("{}:{stage_digest_hex}", idempotency_key.scope_kind().name());
    let member_id = identifier.name();
    tracing::info_span!(
        ENTROPY_CALL_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_id,
    )
}

const fn request_form_kind_name(form: EntropyRequestFormDescriptor) -> &'static str {
    match form {
        EntropyRequestFormDescriptor::FreshDraw { .. } => "fresh_draw",
    }
}

const fn output_form_kind_name(form: EntropyDrawFormDescriptor) -> &'static str {
    match form {
        EntropyDrawFormDescriptor::SecretRandomBytes { .. } => "secret_random_bytes",
    }
}

fn emit_entropy_call_ok_event(
    duration_micros: u64,
    input_forms: EntropyInputForms,
    output_forms: EntropyOutputForms,
) {
    let request_form = request_form_kind_name(input_forms.request);
    let request_draw_byte_length =
        u64::try_from(input_forms.request.draw_byte_length()).unwrap_or(u64::MAX);
    let output_form = output_form_kind_name(output_forms.random_bytes);
    let output_draw_byte_length =
        u64::try_from(output_forms.random_bytes.draw_byte_length()).unwrap_or(u64::MAX);
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        request_form = request_form,
        request_draw_byte_length = request_draw_byte_length,
        output_form = output_form,
        output_draw_byte_length = output_draw_byte_length,
    );
}

fn emit_entropy_call_error_event(
    error: &EntropyError,
    duration_micros: u64,
    input_forms: EntropyInputForms,
) {
    let request_form = request_form_kind_name(input_forms.request);
    let request_draw_byte_length =
        u64::try_from(input_forms.request.draw_byte_length()).unwrap_or(u64::MAX);
    let disposition = error.disposition().name();
    let refusal_detail = match error.refusal_detail() {
        Some(detail) => detail.kind_name(),
        None => error.cause_kind().name(),
    };
    let expected_slot = match error.refusal_detail() {
        Some(EntropyRefusalDetail::ReceiptFormRefusal { expected_slot }) => Some(*expected_slot),
        Some(
            EntropyRefusalDetail::UnselectedIdentifier { .. }
            | EntropyRefusalDetail::ReplayedFailure { .. }
            | EntropyRefusalDetail::LiveLeaseConflict
            | EntropyRefusalDetail::KeyPayloadMismatch
            | EntropyRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => None,
    };
    match expected_slot {
        Some(slot) => {
            tracing::warn!(
                outcome = "err",
                duration_micros = duration_micros,
                request_form = request_form,
                request_draw_byte_length = request_draw_byte_length,
                disposition = disposition,
                refusal_detail = refusal_detail,
                expected_slot = slot.name(),
            );
        }
        None => {
            tracing::warn!(
                outcome = "err",
                duration_micros = duration_micros,
                request_form = request_form,
                request_draw_byte_length = request_draw_byte_length,
                disposition = disposition,
                refusal_detail = refusal_detail,
            );
        }
    }
}

/// Dispatches an operating-system entropy draw request to the member registered under `params.identifier` inside an [`ENTROPY_CALL_SPAN_NAME`] `tracing` span, emitting secret-free structured outcome telemetry on every return path.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v2, BRANCH-CALL-DISPATCH-MEMBER-ERROR@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// // Contract: call_entropy forwards EntropyOutput intact on selected member success, forwards EntropyError intact on selected member refusal, and refuses missing member registrations with PreEffectFailure UnselectedIdentifier.
/// // Arrange: populated EntropyCallDeps registering an Os member that admits 32-byte requests and refuses other widths with ValueRefusal ReceiptFormRefusal, empty EntropyCallDeps, 32-byte and 16-byte EntropyCallParams, and built EntropyPortPayload instances.
/// // Act: poll call_entropy on 32-byte populated dispatch, 16-byte mismatched populated dispatch, and 32-byte empty-deps dispatch.
/// // Assert: 32-byte dispatch returns Ok(default EntropyOutput); 16-byte dispatch returns Err(ValueRefusal, ReceiptFormRefusal { expected_slot: Request }); empty-deps dispatch returns Err(PreEffectFailure, UnselectedIdentifier { identifier: Os }).
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use entropy_port::call::{
///     EntropyCallDepsOverrides, EntropyCallParamsOverrides, EntropyMemberMap,
///     build_entropy_call_deps, build_entropy_call_params, call_entropy,
/// };
/// use entropy_port::declaration::{
///     EntropyIdentifier, EntropyOutputOverrides, EntropyPlanParamsOverrides,
///     build_entropy_output, build_entropy_plan_params,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParamsOverrides,
///     EntropySlot, build_entropy_refusal_params,
/// };
/// use entropy_port::port::{
///     EntropyCallFuture, EntropyPortParams, EntropyPortPayload, EntropyPortPayloadOverrides,
///     IEntropyPort, build_entropy_port_payload,
/// };
///
/// struct ThirtyTwoByteOnlyMember;
///
/// impl IEntropyPort for ThirtyTwoByteOnlyMember {
///     fn invoke<'a>(
///         &'a self,
///         params: EntropyPortParams,
///         _payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         if params.plan_params.draw_byte_length != 32 {
///             return Box::pin(std::future::ready(Err(EntropyError::from_refusal_detail(
///                 build_entropy_refusal_params(EntropyRefusalParamsOverrides {
///                     disposition: Some(EntropyDisposition::ValueRefusal),
///                     detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: EntropySlot::Request,
///                     }),
///                 }),
///             ))));
///         }
///         Box::pin(std::future::ready(Ok(build_entropy_output(
///             EntropyOutputOverrides::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let mut members = EntropyMemberMap::new();
/// members.insert(EntropyIdentifier::Os, Arc::new(ThirtyTwoByteOnlyMember));
/// let populated_deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
/// let empty_deps =
///     build_entropy_call_deps(EntropyMemberMap::new(), EntropyCallDepsOverrides::default());
/// let params_32 = build_entropy_call_params(EntropyCallParamsOverrides::default());
/// let params_16 = build_entropy_call_params(EntropyCallParamsOverrides {
///     plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
///         draw_byte_length: Some(16),
///     })),
///     ..Default::default()
/// });
/// let payload_ok = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
/// let payload_refused = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
/// let payload_unselected = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let ok_poll = call_entropy(&populated_deps, params_32, payload_ok)
///     .as_mut()
///     .poll(&mut cx);
/// let refused_poll = call_entropy(&populated_deps, params_16, payload_refused)
///     .as_mut()
///     .poll(&mut cx);
/// let unselected_poll = call_entropy(&empty_deps, params_32, payload_unselected)
///     .as_mut()
///     .poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     ok_poll,
///     Poll::Ready(Ok(build_entropy_output(EntropyOutputOverrides::default())))
/// );
/// assert_eq!(
///     refused_poll,
///     Poll::Ready(Err(EntropyError::from_refusal_detail(
///         build_entropy_refusal_params(EntropyRefusalParamsOverrides {
///             disposition: Some(EntropyDisposition::ValueRefusal),
///             detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
///                 expected_slot: EntropySlot::Request,
///             }),
///         })
///     )))
/// );
/// assert_eq!(
///     unselected_poll,
///     Poll::Ready(Err(EntropyError::from_refusal_detail(
///         build_entropy_refusal_params(EntropyRefusalParamsOverrides {
///             disposition: Some(EntropyDisposition::PreEffectFailure),
///             detail: Some(EntropyRefusalDetail::UnselectedIdentifier {
///                 identifier: EntropyIdentifier::Os,
///             }),
///         })
///     )))
/// );
/// ```
#[must_use]
pub fn call_entropy<'a>(
    deps: &'a EntropyCallDeps,
    params: EntropyCallParams,
    payload: EntropyPortPayload,
) -> EntropyCallFuture<'a> {
    let span = build_entropy_call_span(&payload.idempotency_key, params.identifier);
    let EntropyInvocationEnvelope::Fresh(ref input) = payload.envelope;
    let input_forms = input.input_forms();
    let selected_member = deps.members.get(&params.identifier).map(Arc::as_ref);
    Box::pin(
        async move {
            let started_at = Instant::now();
            let outcome = match selected_member {
                None => Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
                    disposition: EntropyDisposition::PreEffectFailure,
                    detail: EntropyRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                })),
                Some(member) => {
                    let port_params = EntropyPortParams {
                        plan_params: params.plan_params,
                    };
                    member.invoke(port_params, payload).await
                }
            };
            let duration_micros =
                u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
            match &outcome {
                Ok(output) => {
                    emit_entropy_call_ok_event(duration_micros, input_forms, output.output_forms());
                }
                Err(error) => {
                    emit_entropy_call_error_event(error, duration_micros, input_forms);
                }
            }
            outcome
        }
        .instrument(span),
    )
}
