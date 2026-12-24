//! Single swarm object transport family call entrypoint and `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This folder sits at the family-entry layer of `transport-port`, above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`], holding zero concrete or vendor torrent-engine types and sharing zero engine handle with peer discovery.
//! It owns the sole production entry into the swarm transport family (`call_transport`), dispatching over an ordered `BTreeMap` of dynamically dispatchable `ITransportPort` handles keyed by `TransportIdentifier` while enforcing pre-decode input envelope form parity, structured span and outcome instrumentation with zero lock guards across `.await`, and post-call emitted output receipt and request-binding conformance (`SW-01`), alongside `#[cfg(any(test, feature = "test-support"))]` builders, function mocks, and reusable producer and consumer contract test runners.
//!
//! Requirements:
//! - `SW-01@v3`
//!
//! Architectural surface and owned types:
//! - Ordered member table, family call dependency, parameter, and payload records, named outcome and future aliases, and sole production family call entrypoint (`interface.rs` and `mod.rs`):
//!   - `TransportMemberMap` (`std::collections::BTreeMap<TransportIdentifier, SharedTransportPort>`):
//!     Ordered member table keyed by closed `TransportIdentifier` from [`crate::declaration`] and holding dynamically dispatchable `SharedTransportPort` (`std::sync::Arc<dyn ITransportPort>`) handles from [`crate::port`], using `BTreeMap` rather than `HashMap` so registered-member inspection and diagnostic rendering remain reproducible across runs.
//!   - `TransportCallDeps { pub members: TransportMemberMap }` (`Clone`, custom secret-free `std::fmt::Debug`):
//!     Holds only the constructed `ITransportPort` member handles wired by the composition root (or test target), implementing `std::fmt::Debug` over the ascending `TransportIdentifier::name()` spellings in `members` so `ITransportPort` requires no `Debug` supertrait bound and private adapter state never leaks into diagnostics, and omitting `Default` so production code never manufactures an unconfigured member table.
//!   - `TransportCallParams { pub identifier: TransportIdentifier, pub plan_params: TransportStagePlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Pairs the selected `TransportIdentifier` member key with the fold-admitted `TransportStagePlanParams` from [`crate::declaration`], deterministically projecting `expected_input_form()` (`TransportTransferEnvelopeForm`) and `computed_output_form()` (`TransportVerifiedOutputForm`) without reading runtime payload bytes.
//!   - `TransportCallPayload { pub execution_context: TransportExecutionContext, pub envelope: TransportTransferEnvelope }` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     Pairs `TransportExecutionContext` (`idempotency_key: StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]) with one per-object `TransportTransferEnvelope` from [`crate::declaration`] (`TranslateRootToLocator`, `AcquireVerifiedPieces`, or `StageVerifiedObjectForSeeding` over [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`]).
//!     Carries `TransportTransferEnvelope` directly with no `ResumeByKey` custody variant because `TransportFinalityProfile::NonIrreversible` holds zero single-use wrappers in durable store custody and `TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow` resumes interrupted transfers by submitting bounded missing-piece windows.
//!   - `TransportCallReturn` (`Result<TransportFamilyOutput, TransportError>`), `TransportCallFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = TransportCallReturn> + Send + 'a>>`), and `CallTransportFn` (`for<'a> fn(&'a TransportCallDeps, TransportCallParams, TransportCallPayload) -> TransportCallFuture<'a>`):
//!     Named direct two-arm family outcome, sendable future, and function-pointer aliases returning `TransportFamilyOutput` from [`crate::declaration`] or `TransportError` from [`crate::error`] with zero per-function return wrapper struct and static `Send` proof across `.await`.
//!   - `pub fn call_transport<'a>(deps: &'a TransportCallDeps, params: TransportCallParams, payload: TransportCallPayload) -> TransportCallFuture<'a>`:
//!     Sole swarm object transport family call entrypoint (`SW-01`). Clones the selected `SharedTransportPort` handle synchronously before entering the async body so no `BTreeMap` borrow or lock guard spans `.await`, checks only member presence and outer `TransportTransferEnvelopeForm` parity before calling `ITransportPort::invoke` so the selected member executes its own pre-decode `TransportHolderScope` and `TransportDeclaration` checks ahead of wrapper decoding, and validates emitted output form parity, streaming-Merkle receipt conformance, and request-to-output target, locator, and piece-selection binding at `TransportReceiptBoundary::EmittedOutput` before returning `Ok(output)`.
//!     Executes every invocation inside a `tracing::info_span!` (`"transport_port.call"`, target `"transport_port::call"`) attached across `.await` via `tracing::Instrument::instrument`, carrying the run key `correlation_id` (lowercase hex of `payload.execution_context.idempotency_key.correlation_id()`), the stage identifier `stage_identity_digest` (lowercase hex of `stage_identity_digest()`), `execution_scope` (`scope_kind().name()`), `member_identifier` (`params.identifier.name()`), and `operation_kind` (`params.plan_params.operation_kind().name()`).
//!     Emits exactly one structured outcome event in that span on every exit branch, carrying `member_identifier`, `operation_kind`, and write-only `elapsed_micros: u64` (the call's elapsed time: `#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant` with `0_u64` on `wasm32`, never influencing any branch decision, output, or error), plus the verified output form descriptors on `Ok(output)`.
//!     On `Err(error)` the event carries `disposition` (`error.disposition().name()`), `cause_kind` (closed refusal-detail or `"member_source"` label), and `refusal_detail` (the `Display` rendering of `error` for a family refusal detail, giving it as identifiers and form descriptors, or `"member_source"` for a member source, whose own `Display` text is never emitted) with zero raw secret bytes.
//!     When `error.refusal_detail()` is `TransportRefusalDetail::DeclarationValidation` over a reached declared bound, the event also carries `governing_setting`: `"MAX_TRANSPORT_LOCATOR_SET_COUNT"` (`LocatorSetExceedsMaximum`), `"MAX_TRANSPORT_CANDIDATE_PEERS"` (`CandidatePeerCountExceedsMaximum`), `"MAX_TRANSPORT_PIECE_BATCH_COUNT"` (`PieceBatchCountExceedsMaximum`, `MissingPieceSelectionExceedsMaximum`), `"MAX_VERIFIED_SLICES_PER_PIECE"` (`VerifiedSliceCountExceedsMaximum`), `"MAX_TRANSPORT_PIECE_PAYLOAD_BYTES"` (`PieceSizeExceedsTransportCeiling`, `VerifiedPiecePayloadExceedsMaximum`), or `"streaming_u64_extent_ceiling"` (`ExtentExceedsStreamingU64Ceiling`).
//!     `call_transport` holds no clock and applies no deadline, so a `TransportInterruptionReason::CallDeadlineElapsed` propagated from the selected member appears in `refusal_detail`, and the setting governing that deadline is named by the member that applies it.
//!     A call future dropped before completion returns nothing and reaches no exit branch.
//!   - `#[cfg(test)]` verification of the `"transport_port.call"` span and its outcome events is exclusively via `telemetry_capture::capture::arm` targeting `"transport_port::call"`, with zero local subscriber, warm-up loop, or harness.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` — reusable producer and consumer contract test runners, closed contract-phase identifiers, intact contract-violation error, builders, and function mocks:
//!   - Closed contract-runner identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved outside `ALL`), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`):
//!     - `TransportContractDomain` (`Domain`, `ContractPhase`; spellings `"domain"`, `"contract_phase"`, wire codes `1_u8`, `2_u8`, returning `TransportContractDomainAdmissionReturn = Result<TransportContractDomain, TransportContractViolation>`) typing unknown-spelling and unknown-wire-code refusals without holding domain names as text.
//!     - `TransportContractPhase` (`PreRunAcceptance`, `FixturePreparation`, `ProducerDispatch`, `ProducerOutputConformance`, `ConsumerAcceptedDispatch`, `ConsumerFingerprintDeterminism`, `ConsumerUnacceptedFormRefusal`, `ConsumerOutOfBoundsRefusal`, `ConsumerMalformedPayloadRefusal`; spellings `"pre_run_acceptance"`, `"fixture_preparation"`, `"producer_dispatch"`, `"producer_output_conformance"`, `"consumer_accepted_dispatch"`, `"consumer_fingerprint_determinism"`, `"consumer_unaccepted_form_refusal"`, `"consumer_out_of_bounds_refusal"`, `"consumer_malformed_payload_refusal"`, wire codes `1_u8..=9_u8`, returning `TransportContractPhaseAdmissionReturn = Result<TransportContractPhase, TransportContractViolation>`).
//!   - Reusable producer contract runner (`run_transport_producer_contract`):
//!     - `RunTransportProducerContractDeps { pub call_deps: TransportCallDeps, pub peer_seed_port: Option<SharedTransportPort> }` (`Clone`, custom secret-free `std::fmt::Debug`), pairing `TransportCallDeps` with an optional companion `SharedTransportPort` seeder handle from [`crate::port`] (with zero callbacks or concrete types) so both in-memory substitutes (`peer_seed_port: None`) and networked BitTorrent adapters (`peer_seed_port: Some(seeder_port)`) stage authenticated peer objects ahead of `AcquireVerifiedPieces`.
//!     - `RunTransportProducerContractParams { pub identifier: TransportIdentifier, pub declaration: TransportDeclaration, pub holder_scope: Option<TransportHolderScope>, pub sample_params: TransportFormSampleParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`crate::declaration`].
//!     - `RunTransportProducerContractPayload { pub execution_context: TransportExecutionContext, pub seed_peer_endpoints: Vec<CandidatePeerEndpoint> }` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying arrival-ordered dialable `CandidatePeerEndpoint` values from [`protocol_products::swarm_locators`] encoded into deduplicated `CandidatePeerProduct` entries for network operations.
//!     - `RunTransportProducerContractSuccessReturn { pub identifier: TransportIdentifier, pub verified_admitted_form_count: usize, pub verified_output_sample_count: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `RunTransportProducerContractReturn` (`Result<RunTransportProducerContractSuccessReturn, TransportContractViolation>`), `RunTransportProducerContractFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = RunTransportProducerContractReturn> + Send + 'a>>`), `RunTransportProducerContractFn` (`for<'a> fn(&'a RunTransportProducerContractDeps, RunTransportProducerContractParams, RunTransportProducerContractPayload) -> RunTransportProducerContractFuture<'a>`), and `pub fn run_transport_producer_contract<'a>(deps: &'a RunTransportProducerContractDeps, params: RunTransportProducerContractParams, payload: RunTransportProducerContractPayload) -> RunTransportProducerContractFuture<'a>`.
//!   - Reusable consumer contract runner (`run_transport_consumer_contract`):
//!     - `RunTransportConsumerContractDeps { pub call_deps: TransportCallDeps, pub peer_seed_port: Option<SharedTransportPort> }` (`Clone`, custom secret-free `std::fmt::Debug`).
//!     - `RunTransportConsumerContractParams { pub identifier: TransportIdentifier, pub declaration: TransportDeclaration, pub holder_scope: Option<TransportHolderScope>, pub sample_params: TransportFormSampleParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - `RunTransportConsumerContractPayload { pub execution_context: TransportExecutionContext, pub seed_peer_endpoints: Vec<CandidatePeerEndpoint>, pub fingerprint_digest_key: Vec<u8>, pub fingerprint_secret_context: Option<SecretWrapper> }` (`Clone`, `Debug`, `PartialEq`, `Eq`), carrying `Option<SecretWrapper>` from [`boundary_wrappers::secret_wrapper`] to verify secret-safe `TransportTransferEnvelope::compute_envelope_fingerprint` determinism (`InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]) and `DistinctInputFingerprints` separation without exposing raw secret bytes.
//!     - `RunTransportConsumerContractSuccessReturn { pub identifier: TransportIdentifier, pub verified_accepted_sample_count: usize, pub verified_exact_bound_sample_count: usize, pub verified_unaccepted_refusal_count: usize, pub verified_out_of_bounds_refusal_count: usize, pub verified_malformed_refusal_count: usize, pub verified_fingerprint_check_count: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - `RunTransportConsumerContractReturn` (`Result<RunTransportConsumerContractSuccessReturn, TransportContractViolation>`), `RunTransportConsumerContractFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = RunTransportConsumerContractReturn> + Send + 'a>>`), `RunTransportConsumerContractFn` (`for<'a> fn(&'a RunTransportConsumerContractDeps, RunTransportConsumerContractParams, RunTransportConsumerContractPayload) -> RunTransportConsumerContractFuture<'a>`), and `pub fn run_transport_consumer_contract<'a>(deps: &'a RunTransportConsumerContractDeps, params: RunTransportConsumerContractParams, payload: RunTransportConsumerContractPayload) -> RunTransportConsumerContractFuture<'a>`.
//!   - Uniquely owned thread-safe move-only contract violation error `TransportContractViolation` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero shared variant prefix or suffix):
//!     Enumerates `UnknownIdentifierName { domain: TransportContractDomain, unrecognized_name: String }`, `UnknownWireCode { domain: TransportContractDomain, wire_code: u8 }`, `DeclarationIdentifierMismatch { expected_identifier: TransportIdentifier, declared_identifier: TransportIdentifier }`, `ZeroSamplesPerFormConfigured { identifier: TransportIdentifier }`, `NoAdmittedStageForms { identifier: TransportIdentifier }`, `AdmittedFormRejectedByAcceptance { phase: TransportContractPhase, stage_plan_params: Box<TransportStagePlanParams>, refusal: Box<TransportCompositionRefusal> }`, `UnacceptedCompositionPermitted { phase: TransportContractPhase, identifier: TransportIdentifier, accepted: Box<TransportAcceptedComposition> }`,
//!     `AcceptedDispatchFailed { phase: TransportContractPhase, stage_plan_params: Box<TransportStagePlanParams>, error: Box<TransportError> }`, `EmittedOutputFormDisagreement { phase: TransportContractPhase, expected_form: TransportVerifiedOutputForm, actual_form: TransportVerifiedOutputForm }`, `OutputConformanceRejected { phase: TransportContractPhase, output_form: TransportVerifiedOutputForm, error: Box<TransportDeclarationError> }`, `InvalidPayloadAcceptedByPort { phase: TransportContractPhase, stage_plan_params: Box<TransportStagePlanParams>, output_form: TransportVerifiedOutputForm }`,
//!     `WrongRefusalDisposition { phase: TransportContractPhase, expected_disposition: TransportDisposition, actual_disposition: TransportDisposition, error: Box<TransportError> }`, `FingerprintComputationFailed { identifier: TransportIdentifier, error: Box<TransportDeclarationError> }`, `NonDeterministicEnvelopeFingerprint { identifier: TransportIdentifier, first_fingerprint: Box<InputFingerprint>, second_fingerprint: Box<InputFingerprint> }`, `CollidingFingerprintsAcrossPayloads { identifier: TransportIdentifier, colliding_fingerprint: Box<InputFingerprint> }`, and `CheckedCounterOverflow { phase: TransportContractPhase }`,
//!     carrying live `TransportError`, `TransportDeclarationError`, and `TransportCompositionRefusal` causes intact so `std::error::Error::source` and `TransportError::downcast_member_source_ref` preserve full type recovery.
//!   - Builders and function mocks (`mock.rs`):
//!     - Handed-collaborator `#[derive(Default)]` overrides and builders `TransportCallDepsOverrides` and `build_transport_call_deps(members: TransportMemberMap, overrides: TransportCallDepsOverrides) -> TransportCallDeps` (taking `members` as a handed leading parameter rather than manufacturing a stateless stub `ITransportPort`, while stateful `ITransportPort` simulation resides in the downstream port-substitute folder), plus `RunTransportProducerContractDepsOverrides { pub peer_seed_port: Option<Option<SharedTransportPort>> }`, `build_run_transport_producer_contract_deps(call_deps: TransportCallDeps, overrides: RunTransportProducerContractDepsOverrides) -> RunTransportProducerContractDeps`, `RunTransportConsumerContractDepsOverrides { pub peer_seed_port: Option<Option<SharedTransportPort>> }`, and `build_run_transport_consumer_contract_deps(call_deps: TransportCallDeps, overrides: RunTransportConsumerContractDepsOverrides) -> RunTransportConsumerContractDeps`.
//!     - Standard `#[derive(Default)]` `<Type>Overrides` and `build_<type>` builders for `TransportCallParams`, `TransportCallPayload` (composing [`crate::declaration`] builders so `build_transport_call_params(Default::default()).plan_params.expected_input_form() == build_transport_call_payload(Default::default()).envelope.form()`), `RunTransportProducerContractParams`, `RunTransportProducerContractPayload`, `RunTransportProducerContractSuccessReturn`, `RunTransportConsumerContractParams`, `RunTransportConsumerContractPayload` (composing `build_secret_wrapper` from [`boundary_wrappers::secret_wrapper`]), and `RunTransportConsumerContractSuccessReturn`.
//!     - Production-signature function mocks `mock_call_transport` (`CallTransportFn`), `mock_run_transport_producer_contract` (`RunTransportProducerContractFn`), and `mock_run_transport_consumer_contract` (`RunTransportConsumerContractFn`).
//!
//! Branches (`TransportCallDeps::fmt` for `std::fmt::Debug` and `TransportCallParams` canonical ordering):
//! - `BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS`: Condition: `TransportCallDeps` is formatted through `std::fmt::Debug` across empty or populated `members` tables.
//!   Decision: iterates `self.members.keys()` in deterministic ascending `TransportIdentifier` `Ord` order and renders only canonical `TransportIdentifier::name()` spellings without requiring `Debug` on `dyn ITransportPort` or exposing private adapter state.
//!   Dependency: `TransportIdentifier::name` from [`crate::declaration`], `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes a deterministic, secret-free debug summary and returns `std::fmt::Result`.
//! - `BRANCH-CALL-PARAMS-ORDER`: Condition: `TransportCallParams` values are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks `TransportCallParams` deterministically by `identifier` (in ascending `TransportIdentifier::wire_code` order) then `plan_params` (`TransportStagePlanParams`).
//!   Dependency: `Ord::cmp` on `TransportIdentifier` and `TransportStagePlanParams` from [`crate::declaration`].
//!   Outcome: returns deterministic `std::cmp::Ordering`.
//!
//! Branches (`call_transport`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` (`params.identifier` is absent from `deps.members`).
//!   Decision: refuses dispatch ahead of wrapper decoding or process-boundary activity, constructs `TransportError` infallibly via `TransportError::unselected_identifier` under `TransportUnselectedIdentifierDisposition::ValueRefusal` with `operation_kind: Some(params.plan_params.operation_kind())` and `idempotency_key: Some(payload.execution_context.idempotency_key)`, and emits a structured refusal event inside `"transport_port.call"`.
//!   Dependency: `TransportError::unselected_identifier`, `TransportDisposition::name` from [`crate::error`], `TransportStagePlanParams::operation_kind`, `TransportIdentifier::name`, `TransportOperationKind::name` from [`crate::declaration`], `StageIdempotencyKey::scope_kind`, `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal`, `member_identifier() == Some(params.identifier)`, and `refusal_detail() == Some(&TransportRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`, with the span's run key, stage identifier, and member identifier and the outcome event's duration, disposition, and refusal detail verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-INPUT-ENVELOPE-FORM-MISMATCH@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(port_handle)`, and `DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams { expected_form: params.plan_params.expected_input_form(), actual_form: payload.envelope.form() })` returns `InputEnvelopeFormComparison::Distinct(forms)`.
//!   Decision: refuses the mismatched input envelope form descriptor ahead of wrapper decoding or port invocation via infallible `TransportError::input_envelope_form_refusal` with `member_identifier: Some(params.identifier)` and `idempotency_key: Some(payload.execution_context.idempotency_key)`, and emits a structured refusal event inside `"transport_port.call"`.
//!   Dependency: `TransportStagePlanParams::expected_input_form`, `TransportTransferEnvelope::form` from [`crate::declaration`], `DistinctInputEnvelopeForms::compare`, `TransportError::input_envelope_form_refusal` from [`crate::error`].
//!   Outcome: returns `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal`, `member_identifier() == Some(params.identifier)`, `operation_kind() == Some(params.plan_params.operation_kind())`, `idempotency_key() == Some(payload.execution_context.idempotency_key)`, and `refusal_detail() == Some(&TransportRefusalDetail::ReceiptFormRefusal { mismatch: TransportReceiptFormMismatch::InputEnvelopeForm { expected_form, actual_form } })`, with the span's run key, stage identifier, and member identifier and the outcome event's duration, disposition, and refusal detail verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(port_handle)`, `payload.envelope.form() == params.plan_params.expected_input_form()`, `Arc::clone(port_handle)` is invoked with `TransportPortParams { plan_params: params.plan_params }` and `TransportPortPayload { execution_context: payload.execution_context, envelope: payload.envelope.clone() }` holding zero lock guard or `BTreeMap` borrow across `.await`, and `ITransportPort::invoke` resolves to `Err(port_error)`.
//!   Decision: surfaces `port_error` intact without wrapping, altering its `TransportDisposition`, losing its `TransportRefusalDetail`, or erasing its boxed `OpaqueTransportMemberError` (`downcast_member_source_ref`), and emits a structured failure event inside `"transport_port.call"`.
//!   Dependency: `ITransportPort::invoke` from [`crate::port`], `TransportError::disposition`, `TransportDisposition::name` from [`crate::error`].
//!   Outcome: returns `Err(port_error)` unchanged, with the span and the outcome event's duration, disposition, refusal detail (`"member_source"` for a member source), and any `governing_setting` verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-OUTPUT-ENVELOPE-FORM-MISMATCH@v2`: Condition: `ITransportPort::invoke` resolves to `Ok(output)`, and `DistinctOutputEnvelopeForms::compare(CompareOutputEnvelopeFormsParams { expected_form: params.plan_params.computed_output_form(), actual_form: output.form() })` returns `OutputEnvelopeFormComparison::Distinct(forms)`.
//!   Decision: refuses the member's emitted output ahead of output receipt decoding via infallible `TransportError::output_envelope_form_refusal` with `member_identifier: Some(params.identifier)` and `idempotency_key: Some(payload.execution_context.idempotency_key)` (`SW-01`), and emits a structured refusal event inside `"transport_port.call"`.
//!   Dependency: `ITransportPort::invoke` from [`crate::port`], `TransportStagePlanParams::computed_output_form`, `TransportFamilyOutput::form` from [`crate::declaration`], `DistinctOutputEnvelopeForms::compare`, `TransportError::output_envelope_form_refusal` from [`crate::error`].
//!   Outcome: returns `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal`, `member_identifier() == Some(params.identifier)`, `operation_kind() == Some(params.plan_params.operation_kind())`, `idempotency_key() == Some(payload.execution_context.idempotency_key)`, and `refusal_detail() == Some(&TransportRefusalDetail::ReceiptFormRefusal { mismatch: TransportReceiptFormMismatch::OutputEnvelopeForm { expected_form, actual_form } })`, with the span's run key, stage identifier, and member identifier and the outcome event's duration, disposition, and refusal detail verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-OUTPUT-CONFORMANCE-OR-BINDING-REFUSAL@v2`: Condition: `ITransportPort::invoke` resolves to `Ok(output)` with `output.form() == params.plan_params.computed_output_form()`, and either `output.validate_receipt(ValidateTransportFamilyOutputParams { accepted_form: computed_output_form })` fails, `LocatorTranslated(translated)` has `translated.target() != request.target()`, `VerifiedPiecesAcquired(acquired)` fails `acquired.validate_against_request(ValidateAcquisitionOutputAgainstRequestParams { accepted_form: computed_output_form, request })`, or `ObjectStagedForSeeding(staged)` fails `staged.validate_against_request(ValidateSeedStagingOutputAgainstRequestParams { accepted_form: computed_output_form, request })`.
//!   Decision: prevents unauthenticated pieces, malformed output wrappers, cross-target locator or output bindings, unrequested active locators, or mismatched piece selections from leaving `transport-port` (`SW-01`), wrapping the `TransportDeclarationError` (or `TransportDeclarationError::OutputTargetMismatch` on `LocatorTranslated` target disagreement) at `TransportReceiptBoundary::EmittedOutput` via infallible `TransportError::declaration_validation_refusal` with `member_identifier: Some(params.identifier)`, `operation_kind: Some(params.plan_params.operation_kind())`, and `idempotency_key: Some(payload.execution_context.idempotency_key)`, and emits a structured refusal event inside `"transport_port.call"`.
//!   Dependency: `ITransportPort::invoke` from [`crate::port`], `TransportFamilyOutput::validate_receipt`, `VerifiedPieceAcquisitionOutput::validate_against_request`, `VerifiedSeedStagingOutput::validate_against_request`, `TransportLocatorTranslationProduct::target`, `RootToLocatorTranslationEnvelope::target` from [`crate::declaration`], `TransportError::declaration_validation_refusal` from [`crate::error`].
//!   Outcome: returns `Err(TransportError)` with `disposition() == TransportDisposition::ValueRefusal`, `member_identifier() == Some(params.identifier)`, `operation_kind() == Some(params.plan_params.operation_kind())`, `idempotency_key() == Some(payload.execution_context.idempotency_key)`, and `refusal_detail() == Some(&TransportRefusalDetail::DeclarationValidation { boundary: TransportReceiptBoundary::EmittedOutput, error })`, with the span and the outcome event's duration, disposition, refusal detail, and any `governing_setting` verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-DISPATCH-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` resolves `Some(port_handle)`, `payload.envelope.form() == params.plan_params.expected_input_form()`, `ITransportPort::invoke` resolves to `Ok(output)` with `output.form() == params.plan_params.computed_output_form()`, and `output` passes both `validate_receipt` and request-to-output target, locator, and piece-selection verification (`SW-01`).
//!   Decision: emits a structured completion event inside `"transport_port.call"` recording elapsed duration, member identifier spelling, operation spelling, and verified output form, and returns the authenticated `TransportFamilyOutput` directly with zero per-function return wrapper.
//!   Dependency: `ITransportPort::invoke` from [`crate::port`], `TransportFamilyOutput::validate_receipt`, `VerifiedPieceAcquisitionOutput::validate_against_request`, `VerifiedSeedStagingOutput::validate_against_request` from [`crate::declaration`].
//!   Outcome: returns `Ok(output)`, with the span's run key, stage identifier, and member identifier and the completion event's duration and output form descriptors verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` closed contract-runner identifiers, canonical ordering, `Debug`, and `TransportContractViolation` `Display` and `std::error::Error::source`):
//! - `BRANCH-CONTRACT-IDENTIFIER-METADATA-AND-ORDER`: Condition: any closed variant of `TransportContractDomain` (`Domain`, `ContractPhase`) or `TransportContractPhase` (`PreRunAcceptance`, `FixturePreparation`, `ProducerDispatch`, `ProducerOutputConformance`, `ConsumerAcceptedDispatch`, `ConsumerFingerprintDeterminism`, `ConsumerUnacceptedFormRefusal`, `ConsumerOutOfBoundsRefusal`, `ConsumerMalformedPayloadRefusal`) is queried via `name(self)` or `wire_code(self)`, or compared via `PartialOrd` or `Ord` alongside `RunTransportProducerContractParams`, `RunTransportProducerContractSuccessReturn`, `RunTransportConsumerContractParams`, and `RunTransportConsumerContractSuccessReturn`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`), and derived `Ord` ranks every `ALL` slice strictly ascending and orders contract records deterministically by declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns the canonical `&'static str` spelling, nonzero `u8` wire code, or deterministic `std::cmp::Ordering`.
//! - `BRANCH-CONTRACT-IDENTIFIER-BOUNDARY-ADMISSION`: Condition: `try_from_name` (`TryFrom<&str>`) or `try_from_wire_code` (`TryFrom<u8>`) evaluates a known or unrecognized spelling or `u8` wire code on `TransportContractDomain` or `TransportContractPhase`.
//!   Decision: total scan across `ALL` admits exact matches and refuses unknown spellings or `0_u8` and out-of-range wire codes fail-closed.
//!   Dependency: `<Identifier>::name`, `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)` on match, or `Err(TransportContractViolation::UnknownIdentifierName { .. })` / `Err(TransportContractViolation::UnknownWireCode { .. })`.
//! - `BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE`: Condition: `TransportContractViolation` is formatted through `std::fmt::Display` or queried via `std::error::Error::source`, or `RunTransportProducerContractDeps` / `RunTransportConsumerContractDeps` is formatted through `std::fmt::Debug`.
//!   Decision: formats `RunTransportProducerContractDeps` and `RunTransportConsumerContractDeps` via `TransportCallDeps` identifier spellings and boolean `peer_seed_port.is_some()` presence without requiring `Debug` on `dyn ITransportPort`; exhaustive `match` on `TransportContractViolation` formats secret-free diagnostics using canonical `<Identifier>::name()` spellings and closed form descriptors, and exposes `Some(refusal.as_ref())` on `AdmittedFormRejectedByAcceptance`, `Some(error.as_ref())` on `AcceptedDispatchFailed`, `OutputConformanceRejected`, `WrongRefusalDisposition`, and `FingerprintComputationFailed`, and `None` on local contract-violation variants.
//!   Dependency: `TransportContractDomain::name`, `TransportContractPhase::name`, `TransportIdentifier::name`, `TransportDeclarationError::fmt` from [`crate::declaration`], `TransportDisposition::name`, `TransportError::fmt` from [`crate::error`], `TransportCompositionRefusal::fmt` from [`crate::acceptance`].
//!   Outcome: writes secret-free `Debug` or `Display` output (`std::fmt::Result`) and returns `Option<&(dyn std::error::Error + 'static)>` preserving downstream downcasting into `TransportError`, `TransportDeclarationError`, and `TransportCompositionRefusal`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_transport_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-PRECONDITION-REFUSAL`: Condition: `params.declaration.identifier() != params.identifier`, `params.sample_params.samples_per_form == 0`, or zero stage configurations across `TransportOperationKind::ALL`, `TransportObjectTargetForm::ALL`, `SwarmLocatorKind::ALL`, `SwarmCodecKind::ALL`, and `TransportPeerDialPolicy::ALL` are admitted by `(params.declaration, params.holder_scope)`.
//!   Decision: refuses mismatched member declarations, zero-sample configurations, or empty admitted stage matrices fail-closed before claiming producer conformance.
//!   Dependency: `TransportDeclaration::identifier`, `TransportHolderScope::permits_stage_plan_params` from [`crate::declaration`], `accept_transport_composition` from [`crate::acceptance`].
//!   Outcome: returns `Err(TransportContractViolation::DeclarationIdentifierMismatch { .. })`, `Err(TransportContractViolation::ZeroSamplesPerFormConfigured { .. })`, or `Err(TransportContractViolation::NoAdmittedStageForms { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-DISPATCH-OR-OUTPUT-VIOLATION@v2`: Condition: for any admitted stage configuration and seeded form-builder sample (`build_transport_transfer_envelope_form_samples` / `arb_transport_transfer_envelope_for_form` over `MerkleVerifiedSliceView` slices carrying `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`), pre-run `accept_transport_composition` returns `Err(refusal)`, translated-locator or seeded-peer fixture preparation (`TranslateRootToLocator` and `StageVerifiedObjectForSeeding` on `deps.peer_seed_port` or `call_transport`) or `call_transport` returns `Err(error)`, `output.form() != computed_output_form`, `output.validate_receipt` fails, request-to-output target, locator, or piece-selection conformance fails, or `usize::checked_add` overflows.
//!   Decision: halts at the offending sample carrying the intact typed refusal or `TransportError` under `TransportContractPhase` (`PreRunAcceptance`, `FixturePreparation`, `ProducerDispatch`, or `ProducerOutputConformance`).
//!   Dependency: `accept_transport_composition` from [`crate::acceptance`], `call_transport`, `ITransportPort::invoke` from [`crate::port`], `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `build_transport_transfer_envelope_form_samples`, `TransportFamilyOutput::validate_receipt`, `VerifiedPieceAcquisitionOutput::validate_against_request`, `VerifiedSeedStagingOutput::validate_against_request` from [`crate::declaration`].
//!   Outcome: returns `Err(TransportContractViolation::AdmittedFormRejectedByAcceptance { .. })`, `Err(TransportContractViolation::AcceptedDispatchFailed { .. })`, `Err(TransportContractViolation::EmittedOutputFormDisagreement { .. })`, `Err(TransportContractViolation::OutputConformanceRejected { .. })`, or `Err(TransportContractViolation::CheckedCounterOverflow { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-VERIFIED@v2`: Condition: `params.declaration.identifier() == params.identifier`, `params.sample_params.samples_per_form >= 1`, at least one stage form is admitted, and every seeded form-builder sample (carrying `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` boundary-leaf witnesses) across every admitted input form and multi-input combination succeeds through `call_transport` and passes `TransportFamilyOutput::validate_receipt` and request-to-output relational conformance for `computed_output_form` (`SW-01@v3`).
//!   Decision: accumulates verified admitted-form and output-sample totals using `usize::checked_add`.
//!   Dependency: `accept_transport_composition` from [`crate::acceptance`], `ITransportPort::invoke` from [`crate::port`], `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `build_transport_transfer_envelope_form_samples` from [`crate::declaration`], `call_transport`.
//!   Outcome: returns `Ok(RunTransportProducerContractSuccessReturn { identifier: params.identifier, verified_admitted_form_count, verified_output_sample_count })`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_transport_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-ACCEPTED-FAILURE@v2`: Condition: `params.declaration.identifier() != params.identifier`, `params.sample_params.samples_per_form == 0`, zero stage forms are admitted, or an admitted multi-input or exact-bound sample (`0`-byte `EmptyObjectRootLeaf`, single-piece, `MAX_TRANSPORT_LOCATOR_SET_COUNT`, `MAX_TRANSPORT_CANDIDATE_PEERS`, `MAX_TRANSPORT_PIECE_BATCH_COUNT`, `MAX_VERIFIED_SLICES_PER_PIECE`, or `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES` within the `u64` streaming extent ceiling, including slices with `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`) fails `accept_transport_composition` across `StageExecution` and `InnerFamilyCall`, translated-locator or seeded-peer fixture preparation (`TranslateRootToLocator` and `StageVerifiedObjectForSeeding` on `deps.peer_seed_port` via `ITransportPort::invoke` or `call_transport` using `payload.seed_peer_endpoints`), or `call_transport`.
//!   Also selected when `TransportTransferEnvelope::compute_envelope_fingerprint` (`Option<&SecretWrapper>` from [`boundary_wrappers::secret_wrapper`], framing boundary-leaf witness prefix and suffix bytes) fails, diverges on repeat evaluation, or collides (`InputFingerprintComparison::Identical` via `DistinctInputFingerprints::compare`) across distinct envelopes, or `usize::checked_add` overflows.
//!   Decision: refuses misconfigured contract parameters, broken pre-run acceptance, fixture staging, or accepted-form and exact-bound execution, or broken secret-safe envelope-fingerprint determinism and collision separation under `TransportContractPhase` (`PreRunAcceptance`, `FixturePreparation`, `ConsumerAcceptedDispatch`, or `ConsumerFingerprintDeterminism`).
//!   Dependency: `accept_transport_composition` from [`crate::acceptance`], `ITransportPort::invoke` from [`crate::port`], `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `build_transport_transfer_envelope_form_samples`, `TransportTransferEnvelope::compute_envelope_fingerprint` from [`crate::declaration`], `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`], `DistinctInputFingerprints::compare` from [`crate::error`], `call_transport`.
//!   Outcome: returns `Err(TransportContractViolation::DeclarationIdentifierMismatch { .. })`, `Err(TransportContractViolation::ZeroSamplesPerFormConfigured { .. })`, `Err(TransportContractViolation::NoAdmittedStageForms { .. })`, `Err(TransportContractViolation::AdmittedFormRejectedByAcceptance { .. })`, `Err(TransportContractViolation::AcceptedDispatchFailed { .. })`, `Err(TransportContractViolation::FingerprintComputationFailed { .. })`, `Err(TransportContractViolation::NonDeterministicEnvelopeFingerprint { .. })`, `Err(TransportContractViolation::CollidingFingerprintsAcrossPayloads { .. })`, or `Err(TransportContractViolation::CheckedCounterOverflow { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-BOUNDARY-OR-MALFORMED-LEAK`: Condition: any unaccepted closed form-descriptor variant across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`crate::declaration`], any disallowed `TransportHolderScope` capability, unsupported `IdempotencyScopeKind` (`SagaRun`, `SagaCompensation`, `SagaFinalizer`), unselected `TransportIdentifier`, or mismatched `TransportTransferEnvelopeForm` unexpectedly succeeds (or, on `call_transport`, fails outside `TransportDisposition::ValueRefusal`).
//!   Also selected when any count or extent just outside a declared bound (`0` or `MAX_TRANSPORT_LOCATOR_SET_COUNT + 1` locators, `MAX_TRANSPORT_CANDIDATE_PEERS + 1` peers, `0` or `MAX_TRANSPORT_PIECE_BATCH_COUNT + 1` pieces, `0` or `MAX_VERIFIED_SLICES_PER_PIECE + 1` slices, `> MAX_TRANSPORT_PIECE_PAYLOAD_BYTES`, or `ExtentWireWidth::TwoFiftySix` extent `> u128::from(u64::MAX)`), persisted malformed regression fixture (`malformed_transport_transfer_envelope_regression_fixtures`), or seeded malformed/invalid envelope (`arb_malformed_transport_transfer_envelope_for_form`, including bogon-permissive `CandidatePeerPolicy::ObservedUnfiltered`) unexpectedly succeeds or fails outside `TransportDisposition::ValueRefusal`.
//!   Decision: fails the consumer contract under `TransportContractPhase` (`ConsumerUnacceptedFormRefusal`, `ConsumerOutOfBoundsRefusal`, or `ConsumerMalformedPayloadRefusal`) whenever an unaccepted descriptor, out-of-bounds value, or malformed encoding is accepted or misclassified outside `TransportDisposition::ValueRefusal` (`SW-01`).
//!   Dependency: `accept_transport_composition` from [`crate::acceptance`], `malformed_transport_transfer_envelope_regression_fixtures`, `arb_malformed_transport_transfer_envelope_for_form` from [`crate::declaration`], `TransportError::disposition` from [`crate::error`], `call_transport`.
//!   Outcome: returns `Err(TransportContractViolation::UnacceptedCompositionPermitted { .. })`, `Err(TransportContractViolation::InvalidPayloadAcceptedByPort { .. })`, `Err(TransportContractViolation::WrongRefusalDisposition { .. })`, or `Err(TransportContractViolation::CheckedCounterOverflow { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-VERIFIED@v2`: Condition: every accepted form and multi-input combination succeeds (including at every exact declared bound and across `MerkleVerifiedSliceView` boundary-leaf witness prefix and suffix bytes) with deterministic secret-safe `InputFingerprint` separation, every unaccepted closed descriptor variant and holder-scope, execution-scope, or unselected-identifier violation is refused, every input just outside each declared bound fails with `TransportDisposition::ValueRefusal`, and every persisted regression fixture and seeded malformed or invalid envelope under an accepted form descriptor fails with `TransportDisposition::ValueRefusal` (`SW-01@v3`).
//!   Decision: accumulates checked totals across accepted samples, exact-bound samples, unaccepted refusals, out-of-bounds refusals, malformed refusals, and fingerprint checks via `usize::checked_add`.
//!   Dependency: `accept_transport_composition` from [`crate::acceptance`], `ITransportPort::invoke` from [`crate::port`], `CandidatePeerProduct::try_new` from [`protocol_products::swarm_locators`], `build_transport_transfer_envelope_form_samples`, `malformed_transport_transfer_envelope_regression_fixtures`, `arb_malformed_transport_transfer_envelope_for_form`, `TransportTransferEnvelope::compute_envelope_fingerprint` from [`crate::declaration`], `DistinctInputFingerprints::compare` from [`crate::error`], `call_transport`.
//!   Outcome: returns `Ok(RunTransportConsumerContractSuccessReturn { identifier: params.identifier, verified_accepted_sample_count, verified_exact_bound_sample_count, verified_unaccepted_refusal_count, verified_out_of_bounds_refusal_count, verified_malformed_refusal_count, verified_fingerprint_check_count })`.

#[cfg(any(test, feature = "test-support"))]
mod consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod consumer_malformed_refusals;
#[cfg(any(test, feature = "test-support"))]
mod consumer_refusals;
#[cfg(any(test, feature = "test-support"))]
mod contract_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod contract_identifiers;
#[cfg(any(test, feature = "test-support"))]
mod contract_staging;
#[cfg(any(test, feature = "test-support"))]
mod contract_synthesis;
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
mod test_call_refusals;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_identifiers;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_telemetry_harness;

use std::fmt::{Debug, Formatter};
use std::time::Instant;

use tracing::Instrument;

use crate::declaration::{
    TransportDeclarationError, TransportFamilyOutput, TransportIdentifier,
    TransportTransferEnvelope, TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    ValidateAcquisitionOutputAgainstRequestParams, ValidateSeedStagingOutputAgainstRequestParams,
    ValidateTransportFamilyOutputParams,
};
use crate::error::{
    CompareInputEnvelopeFormsParams, CompareOutputEnvelopeFormsParams, DistinctInputEnvelopeForms,
    DistinctOutputEnvelopeForms, InputEnvelopeFormComparison, OutputEnvelopeFormComparison,
    TransportDeclarationValidationRefusalParams, TransportError, TransportErrorCauseView,
    TransportInputEnvelopeFormRefusalParams, TransportOutputEnvelopeFormRefusalParams,
    TransportReceiptBoundary, TransportReceiptFormMismatch, TransportRefusalDetail,
    TransportUnselectedIdentifierDisposition, TransportUnselectedIdentifierErrorParams,
};
use crate::port::{TransportPortParams, TransportPortPayload};

use self::interface::InternalOutputValidationReturn;

#[cfg(any(test, feature = "test-support"))]
pub use self::consumer_contract::run_transport_consumer_contract;
pub use self::interface::{
    CallTransportFn, TransportCallDeps, TransportCallFuture, TransportCallParams,
    TransportCallPayload, TransportCallReturn, TransportMemberMap,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    RunTransportConsumerContractDeps, RunTransportConsumerContractFn,
    RunTransportConsumerContractFuture, RunTransportConsumerContractParams,
    RunTransportConsumerContractPayload, RunTransportConsumerContractReturn,
    RunTransportConsumerContractSuccessReturn, RunTransportProducerContractDeps,
    RunTransportProducerContractFn, RunTransportProducerContractFuture,
    RunTransportProducerContractParams, RunTransportProducerContractPayload,
    RunTransportProducerContractReturn, RunTransportProducerContractSuccessReturn,
    TransportContractDomain, TransportContractDomainAdmissionReturn, TransportContractPhase,
    TransportContractPhaseAdmissionReturn, TransportContractViolation,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    RunTransportConsumerContractDepsOverrides, RunTransportConsumerContractParamsOverrides,
    RunTransportConsumerContractPayloadOverrides,
    RunTransportConsumerContractSuccessReturnOverrides, RunTransportProducerContractDepsOverrides,
    RunTransportProducerContractParamsOverrides, RunTransportProducerContractPayloadOverrides,
    RunTransportProducerContractSuccessReturnOverrides, TransportCallDepsOverrides,
    TransportCallParamsOverrides, TransportCallPayloadOverrides,
    build_run_transport_consumer_contract_deps, build_run_transport_consumer_contract_params,
    build_run_transport_consumer_contract_payload,
    build_run_transport_consumer_contract_success_return,
    build_run_transport_producer_contract_deps, build_run_transport_producer_contract_params,
    build_run_transport_producer_contract_payload,
    build_run_transport_producer_contract_success_return, build_transport_call_deps,
    build_transport_call_params, build_transport_call_payload, mock_call_transport,
    mock_run_transport_consumer_contract, mock_run_transport_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::producer_contract::run_transport_producer_contract;

impl Debug for TransportCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(TransportIdentifier::name)
            .collect();
        f.debug_struct("TransportCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

impl TransportCallParams {
    /// Deterministically projects the expected [`TransportTransferEnvelopeForm`] without reading runtime payload bytes.
    #[must_use]
    pub const fn expected_input_form(self) -> TransportTransferEnvelopeForm {
        self.plan_params.expected_input_form()
    }

    /// Deterministically projects the computed [`TransportVerifiedOutputForm`] without reading runtime payload bytes.
    #[must_use]
    pub const fn computed_output_form(self) -> TransportVerifiedOutputForm {
        self.plan_params.computed_output_form()
    }
}

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn format_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = LOWERCASE_HEX_DIGITS[usize::from(byte.wrapping_shr(4))];
        let lo = LOWERCASE_HEX_DIGITS[usize::from(byte & 0x0F_u8)];
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}

fn secret_free_error_cause_label(error: &TransportError) -> &'static str {
    match error.cause() {
        TransportErrorCauseView::MemberSource { .. } => "member_source",
        TransportErrorCauseView::RefusalDetail { detail, .. } => match detail {
            TransportRefusalDetail::ReceiptFormRefusal { mismatch } => match mismatch {
                TransportReceiptFormMismatch::InputEnvelopeForm { .. } => {
                    "receipt_form_input_envelope"
                }
                TransportReceiptFormMismatch::InputSlotCapability { .. } => {
                    "receipt_form_input_slot_capability"
                }
                TransportReceiptFormMismatch::SlotRelation { .. } => "receipt_form_slot_relation",
                TransportReceiptFormMismatch::OutputEnvelopeForm { .. } => {
                    "receipt_form_output_envelope"
                }
            },
            TransportRefusalDetail::HolderScopeRefusal { .. } => "holder_scope_refusal",
            TransportRefusalDetail::DeclarationValidation { boundary, .. } => match boundary {
                TransportReceiptBoundary::InputEnvelope => "declaration_validation_input_envelope",
                TransportReceiptBoundary::InputSlot => "declaration_validation_input_slot",
                TransportReceiptBoundary::EmittedOutput => "declaration_validation_emitted_output",
            },
            TransportRefusalDetail::PieceMerkleVerificationRefusal { .. } => {
                "piece_merkle_verification_refusal"
            }
            TransportRefusalDetail::ResumableTransferInterrupted { .. } => {
                "resumable_transfer_interrupted"
            }
            TransportRefusalDetail::UnselectedIdentifier { .. } => "unselected_identifier",
            TransportRefusalDetail::ReplayedFailure { .. } => "replayed_failure",
            TransportRefusalDetail::LiveLeaseConflict { .. } => "live_lease_conflict",
            TransportRefusalDetail::KeyPayloadMismatch { .. } => "key_payload_mismatch",
            TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {
                "already_claimed_single_use_output"
            }
        },
    }
}

fn emit_call_failure_event(
    started_at: Instant,
    params: TransportCallParams,
    error: &TransportError,
) {
    let elapsed_micros = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
    let cause_label = secret_free_error_cause_label(error);
    let reported_member = error
        .member_identifier()
        .map_or(params.identifier.name(), TransportIdentifier::name);
    tracing::warn!(
        elapsed_micros,
        member_identifier = reported_member,
        operation_kind = params.plan_params.operation_kind().name(),
        disposition = error.disposition().name(),
        cause_kind = cause_label,
        "transport family call failed"
    );
}

fn emit_call_completion_event(
    started_at: Instant,
    params: TransportCallParams,
    output: &TransportFamilyOutput,
) {
    let elapsed_micros = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
    let verified_form = output.form();
    tracing::info!(
        elapsed_micros,
        member_identifier = params.identifier.name(),
        operation_kind = params.plan_params.operation_kind().name(),
        verified_output_operation = verified_form.operation_kind().name(),
        verified_output_object_kind = verified_form.target_form().object_kind.name(),
        verified_output_commitment_scheme = verified_form.target_form().commitment_scheme_id.name(),
        verified_output_locator_kind = verified_form.locator_form().locator_kind().name(),
        verified_output_swarm_codec = verified_form.locator_form().codec_kind().name(),
        "transport family call completed"
    );
}

fn validate_emitted_output_against_request(
    output: &TransportFamilyOutput,
    request_envelope: &TransportTransferEnvelope,
    computed_output_form: TransportVerifiedOutputForm,
) -> InternalOutputValidationReturn {
    let _ = output.validate_receipt(ValidateTransportFamilyOutputParams {
        accepted_form: computed_output_form,
    })?;
    match (output, request_envelope) {
        (
            TransportFamilyOutput::LocatorTranslated(translated),
            TransportTransferEnvelope::TranslateRootToLocator(request),
        ) => {
            if translated.target() != request.target() {
                return Err(TransportDeclarationError::OutputTargetMismatch);
            }
            Ok(())
        }
        (
            TransportFamilyOutput::VerifiedPiecesAcquired(acquired),
            TransportTransferEnvelope::AcquireVerifiedPieces(request),
        ) => acquired
            .validate_against_request(ValidateAcquisitionOutputAgainstRequestParams {
                accepted_form: computed_output_form,
                request,
            })
            .map(|_| ()),
        (
            TransportFamilyOutput::ObjectStagedForSeeding(staged),
            TransportTransferEnvelope::StageVerifiedObjectForSeeding(request),
        ) => staged
            .validate_against_request(ValidateSeedStagingOutputAgainstRequestParams {
                accepted_form: computed_output_form,
                request,
            })
            .map(|_| ()),
        (
            TransportFamilyOutput::LocatorTranslated(_),
            TransportTransferEnvelope::AcquireVerifiedPieces(_)
            | TransportTransferEnvelope::StageVerifiedObjectForSeeding(_),
        )
        | (
            TransportFamilyOutput::VerifiedPiecesAcquired(_),
            TransportTransferEnvelope::TranslateRootToLocator(_)
            | TransportTransferEnvelope::StageVerifiedObjectForSeeding(_),
        )
        | (
            TransportFamilyOutput::ObjectStagedForSeeding(_),
            TransportTransferEnvelope::TranslateRootToLocator(_)
            | TransportTransferEnvelope::AcquireVerifiedPieces(_),
        ) => Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: computed_output_form,
            actual_form: output.form(),
        }),
    }
}

/// Sole swarm object transport family-call entrypoint dispatching over [`TransportCallDeps`] with pre-decode input form parity, lock-free `.await` span instrumentation, and post-call output receipt and request-binding conformance (`SW-01`).
pub fn call_transport<'a>(
    deps: &'a TransportCallDeps,
    params: TransportCallParams,
    payload: TransportCallPayload,
) -> TransportCallFuture<'a> {
    let selected_port = deps.members.get(&params.identifier).cloned();
    let idempotency_key = payload.execution_context.idempotency_key;
    let correlation_id_hex = format_lowercase_hex(idempotency_key.correlation_id());
    let stage_digest_hex = format_lowercase_hex(idempotency_key.stage_identity_digest());
    let span = tracing::info_span!(
        "transport_port.call",
        correlation_id = %correlation_id_hex,
        stage_identity_digest = %stage_digest_hex,
        execution_scope = idempotency_key.scope_kind().name(),
        member_identifier = params.identifier.name(),
        operation_kind = params.plan_params.operation_kind().name(),
    );

    Box::pin(
        async move {
            let started_at = Instant::now();
            let Some(port_handle) = selected_port else {
                let error = TransportError::unselected_identifier(
                    TransportUnselectedIdentifierErrorParams {
                        disposition: TransportUnselectedIdentifierDisposition::ValueRefusal,
                        identifier: params.identifier,
                        operation_kind: Some(params.plan_params.operation_kind()),
                        idempotency_key: Some(idempotency_key),
                    },
                );
                emit_call_failure_event(started_at, params, &error);
                return Err(error);
            };

            if let InputEnvelopeFormComparison::Distinct(forms) =
                DistinctInputEnvelopeForms::compare(CompareInputEnvelopeFormsParams {
                    expected_form: params.plan_params.expected_input_form(),
                    actual_form: payload.envelope.form(),
                })
            {
                let error = TransportError::input_envelope_form_refusal(
                    TransportInputEnvelopeFormRefusalParams {
                        member_identifier: Some(params.identifier),
                        idempotency_key: Some(idempotency_key),
                        forms,
                    },
                );
                emit_call_failure_event(started_at, params, &error);
                return Err(error);
            }

            let output = match port_handle
                .invoke(
                    TransportPortParams {
                        plan_params: params.plan_params,
                    },
                    TransportPortPayload {
                        execution_context: payload.execution_context,
                        envelope: payload.envelope.clone(),
                    },
                )
                .await
            {
                Ok(emitted) => emitted,
                Err(port_error) => {
                    emit_call_failure_event(started_at, params, &port_error);
                    return Err(port_error);
                }
            };

            let computed_output_form = params.plan_params.computed_output_form();
            if let OutputEnvelopeFormComparison::Distinct(forms) =
                DistinctOutputEnvelopeForms::compare(CompareOutputEnvelopeFormsParams {
                    expected_form: computed_output_form,
                    actual_form: output.form(),
                })
            {
                let error = TransportError::output_envelope_form_refusal(
                    TransportOutputEnvelopeFormRefusalParams {
                        member_identifier: Some(params.identifier),
                        idempotency_key: Some(idempotency_key),
                        forms,
                    },
                );
                emit_call_failure_event(started_at, params, &error);
                return Err(error);
            }

            if let Err(declaration_error) = validate_emitted_output_against_request(
                &output,
                &payload.envelope,
                computed_output_form,
            ) {
                let error = TransportError::declaration_validation_refusal(
                    TransportDeclarationValidationRefusalParams {
                        member_identifier: Some(params.identifier),
                        operation_kind: Some(params.plan_params.operation_kind()),
                        idempotency_key: Some(idempotency_key),
                        boundary: TransportReceiptBoundary::EmittedOutput,
                        error: declaration_error,
                    },
                );
                emit_call_failure_event(started_at, params, &error);
                return Err(error);
            }

            emit_call_completion_event(started_at, params, &output);
            Ok(output)
        }
        .instrument(span),
    )
}
