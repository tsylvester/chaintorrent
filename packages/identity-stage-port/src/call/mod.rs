//! Single `identity-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus `test-support` producer and consumer contract runners (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`) over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This family-call folder owns the sole production entrypoint (`call_identity_stage`) and collaborator map (`IdentityStageCallDeps`) into the write-path irreversible in-process `identity-stage-port` application stage family alongside reusable `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract test runners (`run_identity_stage_producer_contract` and `run_identity_stage_consumer_contract`), with zero concrete, adapter, vendor, or OS/outside-service process-boundary dependencies and zero `port_substitute`.
//! Callers never receive a concrete implementation, adapter, or callback: every stage invocation enters `call_identity_stage` over dynamically dispatchable `IIdentityStagePort` handles from [`crate::port`] keyed by closed `IdentityStageIdentifier` in `IdentityStageCallDeps`, accepts `IdentityStageCallParams` and move-only `IdentityStagePayload` (`Fresh` or key-only `ResumeByKey`) from [`crate::declaration`], returns `IdentityStageCallFuture<'a>` resolving directly to `IdentityStageOutput` or concrete-independent `IdentityStageError` from [`crate::error`] with zero per-function return wrapper, returns all unconsumed single-use `SignedIntent` or `Q17g` `PairwisePairing` wrappers intact by move on pre-effect refusal, and instruments every call, bound refusal, lease-conflict observation, and outcome through the direct `tracing` facade without formatting raw secret bytes or reading wall-clock time for domain decisions.
//!
//! Coupled: `crate::reconcile`
//!
//! Requirements:
//! - `IW-01@v2`
//! - `IW-02@v2`
//! - `IW-03@v2`
//! - `IW-04@v2`
//! - `IW-05@v2`
//! - `IW-06@v2`
//! - `IW-07@v2`
//! - `EC-04@v2`
//! - `LC-13@v2`
//! - `X33@v2`
//!
//! Architectural surface — production family call entrypoint (zero concrete types, zero vendor types, zero per-function return wrappers, zero production `Default` implementations):
//! - Production collaborator map `IdentityStageCallDeps` (`Clone`, custom metadata-only `std::fmt::Debug`, `Send + Sync + 'static`, zero production `Default`):
//!   - Holds `pub members: BTreeMap<IdentityStageIdentifier, Arc<dyn IIdentityStagePort>>` keyed by the totally ordered closed `IdentityStageIdentifier` (`AccountLifecycle` = `"account_lifecycle"`) from [`crate::declaration`] over dynamically dispatchable `IIdentityStagePort` handles from [`crate::port`].
//!   - Holds solely the constructed member ports invoked by `call_identity_stage`, with zero declarations, zero logger or metrics adapters, zero concrete or adapter types, and zero unused collaborators.
//!   - Custom `std::fmt::Debug` formats only the sorted registered `IdentityStageIdentifier::name()` spellings without inspecting collaborator internals or secret material (`IW-04`, `IW-05`).
//!   - Rationale (`BTreeMap` and `Arc<dyn IIdentityStagePort>`): `BTreeMap` guarantees deterministic ordered membership over closed `IdentityStageIdentifier` keys without hash-order nondeterminism, while `Arc<dyn IIdentityStagePort>` lets composition roots share one constructed `Send + Sync` concrete port handle across orchestrator stages and lapsed-lease reconciliation without leaking concrete types or requiring concrete state to implement `Clone`.
//! - Reused boundary parameter, payload, output, and return types (zero duplicate structs or builders):
//!   - Reuses `IdentityStageCallParams { pub identifier: IdentityStageIdentifier, pub plan_params: IdentityStagePlanParameters }`, `IdentityStagePortParams { pub plan_params: IdentityStagePlanParameters }`, move-only `IdentityStagePayload { pub idempotency_key: ExecutionStageIdempotencyKey, pub envelope: IdentityStageInvocationEnvelope }` (`Fresh(Box<IdentityStageFreshInput>)` and key-only `ResumeByKey`), and secret-free `IdentityStageOutput` from [`crate::declaration`], `IdentityStageError` from [`crate::error`], and `IdentityStageCallReturn` (`Result<IdentityStageOutput, IdentityStageError>`) and `IdentityStageCallFuture<'a>` (`Pin<Box<dyn Future<Output = IdentityStageCallReturn> + Send + 'a>>`) from [`crate::port`].
//!   - Rationale (reused `IdentityStageCallParams` and zero `port_substitute`): [`crate::declaration`] already owns `IdentityStageCallParams`, `IdentityStagePayload`, `IdentityStageOutput`, and their `test-support` builders, and `identity-stage-port` is an in-process application plan-stage family wrapping zero OS or outside-service process boundary, so this folder declares zero duplicate parameter structs and zero `port_substitute` (and zero mock variants on production `IdentityStageIdentifier`).
//! - Uniquely owned secret-free post-invoke boundary-mismatch error `IdentityStageCallOutputMismatchError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, zero shared variant prefix or suffix):
//!   - Enumerates `DescriptorOperation { expected_operation: IdentityStageOperationKind, actual_output_form: IdentityStageOutputFormDescriptor }`, `BundleOperation { expected_operation: IdentityStageOperationKind, actual_bundle_operation: IdentityStageOperationKind }`, and `PrincipalForm { expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`.
//!   - Wrapped as the opaque member source inside `IdentityStageError::from_post_effect_member_source` (`SettledPostEffectFailure`, `InspectSettledOutcomeAndReplan`, `IdentityStageUnconsumedInputs::None`) whenever `IIdentityStagePort::invoke` resolves to `Ok(output)` violating operation or principal-form parity, so an already-settled irreversible write-path stage is never misclassified as a pre-effect `ValueRefusal`.
//! - Sole exported production function and named function-pointer alias:
//!   - `pub type IdentityStageCallFn = for<'a> fn(&'a IdentityStageCallDeps, IdentityStageCallParams, IdentityStagePayload) -> IdentityStageCallFuture<'a>;`
//!   - `pub fn call_identity_stage<'a>(deps: &'a IdentityStageCallDeps, params: IdentityStageCallParams, payload: IdentityStagePayload) -> IdentityStageCallFuture<'a>`
//!   - Performs zero branching on `IdentityStageIdentifier` variants, so adding a further concrete member changes nothing in `identity-stage-port/call`.
//!   - Supports both `IdentityStageInvocationEnvelope::Fresh(Box<IdentityStageFreshInput>)` (verifying member registration, operation parity against `params.plan_params.operation_kind()`, and plan-to-input bounds `revocation_view_age_seconds <= max_view_age_seconds` on `PurgeRevokedDeviceLocalState` and `previous_adapter_version < target_adapter_version` on `UpgradeCustodyInPlace` ahead of member dispatch while moving all unconsumed single-use `SignedIntent` or `Q17g` `PairwisePairing` wrappers intact into `IdentityStageError` on pre-effect refusal) and key-only `IdentityStageInvocationEnvelope::ResumeByKey` (resuming, settling, finalizing, or compensating an in-flight irreversible execution strictly by `payload.idempotency_key` without re-supplying moved single-use wrappers).
//!   - Direct `tracing` instrumentation and cancel safety: runs every invocation inside a `tracing::info_span!("identity_stage_call", ...)` carrying non-secret run-key metadata from [`boundary_wrappers::idempotency_primitives`] (`execution_scope_kind = payload.idempotency_key.execution_scope_kind().name()`, `correlation_id`, `issued_at_unix_millis`), stage identifier metadata (`stage_identity_digest`, `operation = params.plan_params.operation_kind().name()`, `chain_forms = params.plan_params.chain_forms().name()`, `envelope_kind`), and member identifier (`member_id = params.identifier.name()`).
//!   - `duration_micros` is the call's elapsed time by `std::time::Instant` (`u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)`) under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`, strictly for observability telemetry and never influencing any branch decision, return value, or error payload.
//!   - Enters the span around synchronous non-await steps and attaches it to the future that awaits `IIdentityStagePort::invoke` via `tracing::Instrument::instrument`, so the port call runs inside the span without ever holding a `tracing` span-entry guard or any lock guard across an `.await` point; dropping the returned `IdentityStageCallFuture<'a>` drops any delegated `IIdentityStagePort::invoke` future cleanly with zero executor blocking.
//!   - Emits a secret-free structured outcome event inside that span on every exit carrying `duration_micros`, plus on `Ok(output)` the closed `operation`, `output_form`, `principal_form`, and `member_id`, and on `Err(error)` the closed `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind`, `has_member_source`, and `unconsumed_input_form` rendered strictly as closed identifiers and form descriptors (never logging raw secret bytes, single-use payload bytes, opaque member error text, or concrete type names; `IW-04`, `IW-05`).
//!   - `refusal_detail_kind` is `IdentityStageError::refusal_detail_label` from [`crate::error`], and a member source's own `Display` text is never emitted.
//!   - Emits a structured bound event naming the governing setting whenever a pre-dispatch bound is reached, and emits a structured lease-conflict event whenever a member returns `IdentityStageRefusalDetail::LiveLeaseConflict`.
//!     The bounds `call_identity_stage` governs, each reported by the `IdentityStageRefusalDetail::ReceiptFormRefusal` it raises ahead of member dispatch, are `max_view_age_seconds` (`PurgeRevokedDevicePlanParams::max_view_age_seconds`, `expected_slot: RevocationStateView`, `EC-04`) and `target_adapter_version` (`UpgradeCustodyInPlacePlanParams::target_adapter_version`, `expected_slot: CustodySecret`, `IW-02`).
//!     A member governs and reports the bounds behind every error it returns, which this entrypoint forwards without a setting event, and this entrypoint governs no deadline, retry, or lapsed lease of its own.
//!
//! Architectural surface — `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract runners, builders, and function mocks (zero producer-consumer stage pairs, zero `port_substitute`, zero shared variant prefix or suffix across closed enums):
//! - Sample-budget constants: `pub const MIN_CONTRACT_SAMPLES_PER_SLOT: u16 = 1;` and `pub const MAX_CONTRACT_SAMPLES_PER_SLOT: u16 = 64;` bounding seeded `proptest` malformed-encoding execution inside test cost budgets while exercising every owning product's shrinking malformed-encoding generator.
//! - Closed contract check and conformance-defect enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`):
//!   - `IdentityStageContractCheck` (`ALL: [Self; 9]`): `AcceptedOperationCoverage`, `ProducerAcceptanceAdmission`, `ProducerOutputFormConformance`, `ProducerOutputReceiptDecoding`, `ProducerSecretFreeDiagnostics`, `ConsumerAcceptedCaseExecution`, `ConsumerUnacceptedVariantRefusal`, `ConsumerDeclaredBoundEnforcement`, and `ConsumerMalformedEncodingAndSingleUseRecovery`.
//!   - `IdentityStageConformanceDefect` (`ALL: [Self; 12]`): `OutputOperationMismatch`, `OutputFormBundleMismatch`, `PrincipalReceiptDecodeFailed`, `HandshakeCommitmentReceiptDecodeFailed`, `PqKeyCommitmentReceiptDecodeFailed`, `DidAnchorReceiptDecodeFailed`, `EnvelopePublicKeyReceiptDecodeFailed`, `PairwiseSyncEnvelopeReceiptDecodeFailed`, `PreservedAuthorityBindingReceiptDecodeFailed`, `DeviceMutationInvariantMismatch`, `CustodyUpgradeOrPurgeInvariantMismatch`, and `DiagnosticSecretLeak`.
//! - Shared contract collaborator and invocation case structs (zero production `Default`):
//!   - `IdentityStageContractDeps<'a>` (`Clone`, `Copy`, custom metadata-only `std::fmt::Debug` rendering `declaration.identifier().name()` and registered member keys): `{ pub call_deps: &'a IdentityStageCallDeps, pub declaration: &'a IdentityStageMemberDeclaration }`.
//!   - `IdentityStageContractCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `std::fmt::Debug`): `{ pub plan_params: IdentityStagePlanParameters, pub payload: IdentityStagePayload }`.
//! - Reusable four-slot producer-contract runner (`run_identity_stage_producer_contract`, returning a `Send` future directly without pulling an async runtime crate):
//!   - `IdentityStageProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub identifier: IdentityStageIdentifier }`.
//!   - `IdentityStageProducerContractPayload` (move-only `!Clone`, `!Copy`, form-descriptor-only `std::fmt::Debug`): `{ pub fresh_cases: Vec<IdentityStageContractCase>, pub resume_cases: Vec<IdentityStageContractCase> }`.
//!   - `IdentityStageProducerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub fresh_cases_verified: usize, pub resume_cases_verified: usize, pub verified_operations: BTreeSet<IdentityStageOperationKind> }`.
//!   - `pub type IdentityStageProducerContractReturn = Result<IdentityStageProducerContractSuccessReturn, IdentityStageContractError>;`
//!   - `pub type IdentityStageProducerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = IdentityStageProducerContractReturn> + Send + 'a>>;`
//!   - `pub type IdentityStageProducerContractFn = for<'a> fn(&'a IdentityStageContractDeps<'a>, IdentityStageProducerContractParams, IdentityStageProducerContractPayload) -> IdentityStageProducerContractFuture<'a>;`
//!   - `pub fn run_identity_stage_producer_contract<'a>(deps: &'a IdentityStageContractDeps<'a>, params: IdentityStageProducerContractParams, payload: IdentityStageProducerContractPayload) -> IdentityStageProducerContractFuture<'a>`
//! - Reusable four-slot consumer-contract runner (`run_identity_stage_consumer_contract`, returning a `Send` future directly):
//!   - Cloneable non-single-use baseline templates (zero `Default`) supplying accepted outer forms for seeded `proptest` malformed-encoding substitution alongside freshly generated matched control and probe single-use inputs (`SignedIntentProduct`, `WrapCoinsProduct`, and `PresenceConfirmationNonce` `SingleUseWrapper`) for constant-time move-recovery verification (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`):
//!     - `IdentityStageBindBaseline` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub plan_params: IdentityStagePlanParameters, pub idempotency_key: ExecutionStageIdempotencyKey, pub principal: PrincipalId, pub handshake_key_commitment: HandshakeKeyCommitment, pub pq_key_commitment: PqKeyCommitment, pub did_document_anchor: DidDocumentAnchor }`.
//!     - `IdentityStageRegisterEnvelopeBaseline` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub plan_params: IdentityStagePlanParameters, pub idempotency_key: ExecutionStageIdempotencyKey, pub principal: PrincipalId, pub envelope_public_key: EnvelopePublicKeyProduct, pub pop_statement: PopStatementProduct, pub compatibility_statement: CompatibilityStatementProduct }`.
//!     - `IdentityStagePairingBaseline` (`Clone`, custom form-descriptor-only `std::fmt::Debug` exposing zero secret bytes): `{ pub plan_params: IdentityStagePlanParameters, pub idempotency_key: ExecutionStageIdempotencyKey, pub principal: PrincipalId, pub pairwise_public_key: EnvelopePublicKeyProduct, pub pairwise_pop: PopStatementProduct, pub recipient_envelope_secret: EnvelopeSecretKeyProduct }`.
//!     - `IdentityStageRotateAuthorityBaseline` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub plan_params: IdentityStagePlanParameters, pub idempotency_key: ExecutionStageIdempotencyKey, pub current_authority: PrincipalId, pub successor_authority: PrincipalId, pub successor_pq_key_commitment: PqKeyCommitment, pub preserved_parameter_set: ParameterSetDigest, pub preserved_suite: CompatibilitySuiteId, pub preserved_deployment: DeploymentId }`.
//!     - `IdentityStageConsumerBaselines` (`Clone`, form-descriptor-only `std::fmt::Debug`): `{ pub bind_identity: Option<IdentityStageBindBaseline>, pub register_envelope_keys: Option<IdentityStageRegisterEnvelopeBaseline>, pub coordinate_q17g_pairing: Option<IdentityStagePairingBaseline>, pub rotate_authority: Option<IdentityStageRotateAuthorityBaseline> }`.
//!   - `IdentityStageConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub identifier: IdentityStageIdentifier, pub seed: u64, pub malformed_samples_per_slot: u16 }`.
//!   - `IdentityStageConsumerContractPayload` (move-only `!Clone`, `!Copy`, form-descriptor-only `std::fmt::Debug`): `{ pub accepted_cases: Vec<IdentityStageContractCase>, pub accepted_resume_cases: Vec<IdentityStageContractCase>, pub baselines: IdentityStageConsumerBaselines }`.
//!   - `IdentityStageConsumerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub accepted_cases_verified: usize, pub resume_cases_verified: usize, pub unaccepted_variants_refused: usize, pub bound_checks_verified: usize, pub malformed_samples_refused: usize, pub single_use_recoveries_verified: usize }`.
//!   - `pub type IdentityStageConsumerContractReturn = Result<IdentityStageConsumerContractSuccessReturn, IdentityStageContractError>;`
//!   - `pub type IdentityStageConsumerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = IdentityStageConsumerContractReturn> + Send + 'a>>;`
//!   - `pub type IdentityStageConsumerContractFn = for<'a> fn(&'a IdentityStageContractDeps<'a>, IdentityStageConsumerContractParams, IdentityStageConsumerContractPayload) -> IdentityStageConsumerContractFuture<'a>;`
//!   - `pub fn run_identity_stage_consumer_contract<'a>(deps: &'a IdentityStageContractDeps<'a>, params: IdentityStageConsumerContractParams, payload: IdentityStageConsumerContractPayload) -> IdentityStageConsumerContractFuture<'a>`
//! - Uniquely owned secret-free contract runner error `IdentityStageContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, delegating `std::error::Error::source` to `Some(refusal)` on `ProducerInputRejectedByAcceptance` and `ConsumerBaselineRejectedByAcceptance`, and `None` on every other variant):
//!   - Setup, envelope, and coverage variants: `EmptyFreshCases`, `UnexpectedEnvelopeKind { case_index: usize, expected_resume: bool }`, `InvalidSampleCount { actual_samples: u16, min_samples: u16, max_samples: u16 }`, `MissingAcceptedOperationCoverage { missing_operation: IdentityStageOperationKind }`, `MissingConsumerBaseline { operation: IdentityStageOperationKind }`, and `UnselectedContractIdentifier { identifier: IdentityStageIdentifier }`.
//!   - Acceptance, call, and output-conformance variants: `ProducerInputRejectedByAcceptance { case_index: usize, refusal: IdentityStageCompositionRefusal }`, `ConsumerBaselineRejectedByAcceptance { operation: IdentityStageOperationKind, refusal: IdentityStageCompositionRefusal }`, `ProducerCallFailed { case_index: usize, disposition: IdentityStageDisposition, refusal_detail: Option<IdentityStageRefusalDetail>, has_member_source: bool }`, `ResumeCallFailed { case_index: usize, disposition: IdentityStageDisposition, refusal_detail: Option<IdentityStageRefusalDetail>, has_member_source: bool }`, and `OutputConformanceViolation { case_index: usize, check: IdentityStageContractCheck, defect: IdentityStageConformanceDefect }`.
//!   - Consumer acceptance and bound variants: `ConsumerAcceptedCaseFailed { case_index: usize, disposition: IdentityStageDisposition, refusal_detail: Option<IdentityStageRefusalDetail>, has_member_source: bool }`, `UnacceptedVariantAdmitted { check: IdentityStageContractCheck, slot: IdentityStageInputSlot }`, `DeclaredBoundAdmittanceViolation { check: IdentityStageContractCheck, slot: IdentityStageInputSlot }`, and `DeclaredBoundRefusalViolation { check: IdentityStageContractCheck, slot: IdentityStageInputSlot }`.
//!   - Malformed-encoding, single-use recovery, operation-mismatch, and diagnostic variants: `MalformedEncodingAccepted { slot: IdentityStageInputSlot, sample_index: u16 }`, `MalformedEncodingWrongDisposition { slot: IdentityStageInputSlot, sample_index: u16, actual_disposition: IdentityStageDisposition }`, `SingleUseMoveRecoveryViolation { slot: IdentityStageInputSlot, expected_form: IdentityStageUnconsumedInputForm, actual_form: IdentityStageUnconsumedInputForm }`, `OperationMismatchAccepted { expected_operation: IdentityStageOperationKind }`, and `DiagnosticSecretLeakDetected { check: IdentityStageContractCheck }`.
//! - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders plus exact-signature function mocks (zero enum builders on closed or error enums `IdentityStageCallOutputMismatchError`, `IdentityStageContractCheck`, `IdentityStageConformanceDefect`, or `IdentityStageContractError`; zero duplicate builders for `IdentityStageCallParams`, `IdentityStagePayload`, or `IdentityStageOutput` owned by [`crate::declaration`]):
//!   - Production and shared contract-deps builders: `IdentityStageCallDepsOverrides` (defaulting omitted `members` to an empty `BTreeMap::new()`) and `build_identity_stage_call_deps`; `IdentityStageContractDepsOverrides` and `build_identity_stage_contract_deps<'a>(call_deps: &'a IdentityStageCallDeps, declaration: &'a IdentityStageMemberDeclaration, overrides: IdentityStageContractDepsOverrides) -> IdentityStageContractDeps<'a>` (taking handed borrows ahead of `overrides`).
//!   - Producer-contract builders: `<Type>Overrides` and `build_<type>` for `IdentityStageContractCase`, `IdentityStageProducerContractParams`, `IdentityStageProducerContractPayload`, and `IdentityStageProducerContractSuccessReturn`, composing upstream builders from [`crate::declaration`], [`crate::acceptance`], and [`boundary_wrappers::idempotency_primitives`].
//!   - Consumer-contract and baseline builders: `<Type>Overrides` and `build_<type>` for `IdentityStageBindBaseline`, `IdentityStageRegisterEnvelopeBaseline`, `IdentityStagePairingBaseline`, `IdentityStageRotateAuthorityBaseline`, `IdentityStageConsumerBaselines`, `IdentityStageConsumerContractParams`, `IdentityStageConsumerContractPayload`, and `IdentityStageConsumerContractSuccessReturn`, composing upstream builders from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   - Exact-signature function mocks (zero extra parameters, zero configuration bags, zero call-recording state): `mock_call_identity_stage` matching `IdentityStageCallFn` (returning an immediately ready future resolving to `Ok(IdentityStageOutput::BoundIdentity(build_bound_identity_output(Default::default())))`), `mock_run_identity_stage_producer_contract` matching `IdentityStageProducerContractFn`, and `mock_run_identity_stage_consumer_contract` matching `IdentityStageConsumerContractFn`.
//!
//! Branches (`IdentityStageCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-SECRET-FREE`: Condition: `IdentityStageCallDeps` is formatted via `std::fmt::Debug`.
//!   Decision: renders a `debug_struct` listing only the ordered `IdentityStageIdentifier::name()` spellings of registered keys in `self.members`, exposing zero member internals or secret material (`IW-04`, `IW-05`).
//!   Dependency: `IdentityStageIdentifier::name` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free collaborator-key diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`IdentityStageCallOutputMismatchError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-CALL-OUTPUT-MISMATCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any `IdentityStageCallOutputMismatchError` variant (`DescriptorOperation`, `BundleOperation`, or `PrincipalForm`) is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` writes secret-free diagnostic text using closed `.name()` spellings (`IdentityStageOperationKind::name`, `IdentityStageOutputFormDescriptor::name`, and `PrincipalIdFormDescriptor::name`) without emitting raw secret bytes and returns `None` from `source(&self)` (`IW-04`, `IW-05`).
//!   Dependency: `IdentityStageOperationKind::name`, `IdentityStageOutputFormDescriptor::name`, `PrincipalIdFormDescriptor::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result` on `fmt` and returns `None` on `source`.
//!
//! Branches (`call_identity_stage`; every branch's `"identity_stage_call"` `INFO` span and its one in-span `"identity_stage_call_success"` or `"identity_stage_call_error"` outcome event, plus the `"identity_stage_call_bound_refusal"` event naming `"max_view_age_seconds"` or `"target_adapter_version"` and the `"identity_stage_call_live_lease_conflict"` event on the branches that state them, are verified under `#[cfg(test)]` exclusively through `telemetry_capture::capture::arm` (target `"identity_stage_port::call"`, bounded `max_records`), with zero local subscriber, lock, or harness):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` (on either `IdentityStageInvocationEnvelope::Fresh(input)` or `IdentityStageInvocationEnvelope::ResumeByKey`).
//!   Decision: refuses dispatch ahead of any member invocation inside the `identity_stage_call` `tracing` span carrying run-key, stage-identifier, and member-identifier metadata; moves any single-use `SignedIntent` or `Q17g` `PairwisePairing` wrappers out of `Fresh(input)` via `input.into_unconsumed_single_use_inputs()` (or uses `IdentityStageUnconsumedInputs::None` on `ResumeByKey`); constructs `IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams { detail: IdentityStagePreEffectRefusalDetail::UnselectedIdentifier { identifier: params.identifier }, unconsumed_inputs })` (`ValueRefusal`, `StageDispatch`, `FixPlanOrReceiptForm`); and emits a secret-free structured outcome event carrying monotonic `duration_micros`, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind`, `has_member_source`, and `unconsumed_input_form` (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `BTreeMap::get`, `IdentityStageFreshInput::into_unconsumed_single_use_inputs`, `IdentityStageError::pre_effect_refusal`, `std::time::Instant::now`, and `tracing` span/event macros.
//!   Outcome: returns `IdentityStageCallFuture<'a>` resolving directly to `Err(IdentityStageError)` with `IdentityStageDisposition::ValueRefusal`, `IdentityStageRefusalDetail::UnselectedIdentifier`, zero member source, and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-FRESH-OPERATION-INPUT-MISMATCH@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)`, `payload.envelope` is `IdentityStageInvocationEnvelope::Fresh(input)`, and `input.operation_kind() != params.plan_params.operation_kind()`.
//!   Decision: refuses mismatched operation/input pairs fail-closed ahead of `IIdentityStagePort::invoke` inside the `identity_stage_call` span; moves all carried single-use inputs out via `input.into_unconsumed_single_use_inputs()`; constructs `IdentityStageError::pre_effect_refusal` (`ValueRefusal`, `from_operation_kind(operation)`, `FixPlanOrReceiptForm`, `ReceiptFormRefusal { operation: params.plan_params.operation_kind(), expected_slot: IdentityStageInputSlot::Principal }`); and emits a secret-free structured outcome event carrying monotonic `duration_micros`, `disposition`, and refusal detail (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageFreshInput::operation_kind`, `IdentityStagePlanParameters::operation_kind`, `IdentityStageFreshInput::into_unconsumed_single_use_inputs`, `IdentityStageError::pre_effect_refusal`, `std::time::Instant::now`, and `tracing` span/event macros.
//!   Outcome: returns `IdentityStageCallFuture<'a>` resolving directly to `Err(IdentityStageError)` with `ValueRefusal`, `ReceiptFormRefusal`, and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-FRESH-PLAN-BOUND-VIOLATION@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)`, `payload.envelope` is `IdentityStageInvocationEnvelope::Fresh(input)` matching `params.plan_params.operation_kind()`, and either `PurgeRevokedDeviceLocalState` carries `purge_input.revocation_view_age_seconds() > purge_params.max_view_age_seconds` (`EC-04`) OR `UpgradeCustodyInPlace` carries `upgrade_input.previous_adapter_version() >= upgrade_params.target_adapter_version` (`IW-02`, `IW-04`).
//!   Decision: refuses plan-bound violations ahead of member invocation inside the `identity_stage_call` span; emits a structured bound event naming the governing setting (`max_view_age_seconds` or `target_adapter_version`); drops and zeroizes non-single-use secret inputs with `IdentityStageUnconsumedInputs::None`; constructs `IdentityStageError::pre_effect_refusal` (`ValueRefusal`, `ReceiptFormRefusal { operation, expected_slot }` using `RevocationStateView` on `PurgeRevokedDeviceLocalState` and `CustodySecret` on `UpgradeCustodyInPlace`); and emits a secret-free structured outcome event carrying monotonic `duration_micros`, `disposition`, and refusal detail.
//!   Dependency: `PurgeRevokedDeviceFreshInput::revocation_view_age_seconds`, `UpgradeCustodyInPlaceFreshInput::previous_adapter_version`, `IdentityStageError::pre_effect_refusal`, `std::time::Instant::now`, and `tracing` span/event macros.
//!   Outcome: returns `IdentityStageCallFuture<'a>` resolving directly to `Err(IdentityStageError)` with `ValueRefusal`, `ReceiptFormRefusal`, and `IdentityStageUnconsumedInputs::None`.
//! - `BRANCH-CALL-MEMBER-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, pre-dispatch `Fresh` checks pass (or `payload.envelope` is key-only `IdentityStageInvocationEnvelope::ResumeByKey`), `member.invoke(IdentityStagePortParams { plan_params: params.plan_params }, payload).await` resolves to `Ok(output)`, and `output.form_descriptor().operation_kind() == expected_operation`, `output.output_form_bundle().operation_kind() == expected_operation`, and `output.output_form_bundle().principal_form() == expected_principal_form`.
//!   Decision: delegates to `IIdentityStagePort::invoke` without branching on `IdentityStageIdentifier` variants and without holding any `tracing` span-entry guard or lock guard across `.await`, verifies operation and principal-form parity at the family boundary, and emits a secret-free structured outcome event inside the `identity_stage_call` span carrying monotonic `duration_micros`, `operation`, `output_form`, `principal_form`, and `member_id`, with `IIdentityStagePort::invoke` awaited inside that span through `tracing::Instrument::instrument` (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageOutput::form_descriptor`, `IdentityStageOutput::output_form_bundle`, `std::time::Instant::now`, `tracing::Instrument::instrument`, and `tracing` span/event macros.
//!   Outcome: returns `IdentityStageCallFuture<'a>` resolving directly to `Ok(output)` with zero per-function return wrapper.
//! - `BRANCH-CALL-MEMBER-OUTPUT-MISMATCH@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, pre-dispatch checks pass, `member.invoke(...).await` resolves to `Ok(output)`, and either `output.form_descriptor().operation_kind() != expected_operation`, `output.output_form_bundle().operation_kind() != expected_operation`, or `output.output_form_bundle().principal_form() != expected_principal_form`.
//!   Decision: refuses mismatched operation or principal-form outputs fail-closed at the family boundary after member execution has already settled, constructing the matching `IdentityStageCallOutputMismatchError` (`DescriptorOperation`, `BundleOperation`, or `PrincipalForm`, checked in that order) and wrapping `Box::new(mismatch_error)` via `IdentityStageError::from_post_effect_member_source` (`IdentityStagePostEffectMemberOutcome::SettledPostEffect { recovery_action: IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan }`, `IdentityStageFailedCapability::from_operation_kind(expected_operation)`, `IdentityStageUnconsumedInputs::None`), and emits a secret-free structured outcome event inside the `identity_stage_call` span carrying monotonic `duration_micros`, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind` (`"member_source"`), `has_member_source`, and `unconsumed_input_form` (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageOutput::form_descriptor`, `IdentityStageOutput::output_form_bundle`, `IdentityStageError::from_post_effect_member_source`, `std::time::Instant::now`, and `tracing` span/event macros.
//!   Outcome: returns `IdentityStageCallFuture<'a>` resolving directly to `Err(IdentityStageError)` with `IdentityStageDisposition::SettledPostEffectFailure`, `IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan`, `IdentityStageUnconsumedInputs::None`, and opaque source recoverable via `downcast_member_source_ref::<IdentityStageCallOutputMismatchError>()`.
//! - `BRANCH-CALL-MEMBER-ERROR@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, pre-dispatch checks pass, and `member.invoke(...).await` resolves to `Err(error)` whose `refusal_detail()` is not `Some(IdentityStageRefusalDetail::LiveLeaseConflict)`.
//!   Decision: emits a secret-free structured outcome event inside the `identity_stage_call` span carrying monotonic `duration_micros`, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind` (`"member_source"` on a member-source error), `has_member_source`, and `unconsumed_input_form` (never formatting raw secret bytes or opaque member error text), and forwards `error` unchanged preserving opaque member-source downcasting (`downcast_member_source_ref`) and moved single-use inputs (`into_unconsumed_inputs`) (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageError` accessors, `std::time::Instant::now`, and `tracing` span/event macros.
//!   Outcome: returns `IdentityStageCallFuture<'a>` resolving directly to `Err(error)` unchanged.
//! - `BRANCH-CALL-MEMBER-LIVE-LEASE-CONFLICT@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, pre-dispatch checks pass, and `member.invoke(...).await` resolves to `Err(error)` with `error.refusal_detail()` equal to `Some(IdentityStageRefusalDetail::LiveLeaseConflict)` (either `PreEffectFailure` returning `Fresh` single-use inputs by move or `AmbiguousInFlightFailure` on `ResumeByKey`).
//!   Decision: emits a structured lease-conflict event naming active lease contention under the stage's idempotency key alongside the secret-free outcome event carrying monotonic `duration_micros`, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind`, and `unconsumed_input_form` inside the `identity_stage_call` span, and forwards `error` unchanged (`IW-02`, `IW-03`, `IW-05`, `LC-13`, `X33`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageError::refusal_detail`, `std::time::Instant::now`, and `tracing` span/event macros.
//!   Outcome: returns `IdentityStageCallFuture<'a>` resolving directly to `Err(error)` unchanged.
//!
//! Branches (`IdentityStageContractCheck`, `IdentityStageConformanceDefect`, and `IdentityStageContractError`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER`: Condition: `ALL` on `IdentityStageContractCheck` and `IdentityStageConformanceDefect` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed identifier variant in strictly ascending `ALL` order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-CONTRACT-IDENTIFIER-SPELLING`: Condition: any `IdentityStageContractCheck` or `IdentityStageConformanceDefect` variant is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant onto its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any `IdentityStageContractError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: formats secret-free diagnostic text from closed identifiers and counts alone, returning `Some(refusal)` from `source()` on `ProducerInputRejectedByAcceptance` and `ConsumerBaselineRejectedByAcceptance`, and `None` on every other variant (`IW-04`, `IW-05`).
//!   Dependency: closed identifier `name()` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns the exact `Option<&(dyn std::error::Error + 'static)>` source.
//!
//! Branches (`run_identity_stage_producer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE`: Condition: `payload.fresh_cases.is_empty()`, any case in `payload.fresh_cases` carries `ResumeByKey`, any case in `payload.resume_cases` carries `Fresh(_)`, or `payload.fresh_cases` omits an operation in `deps.declaration.accepted_operations()`.
//!   Decision: refuses vacuous, envelope-misplaced, or partial producer-contract runs before invoking any member, reporting `EmptyFreshCases`, `UnexpectedEnvelopeKind`, or the lowest uncovered `IdentityStageOperationKind` in ascending `Ord` order (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_operations` and `BTreeSet::difference`.
//!   Outcome: resolves to `Err(IdentityStageContractError)` (`EmptyFreshCases`, `UnexpectedEnvelopeKind`, or `MissingAcceptedOperationCoverage`).
//! - `BRANCH-PRODUCER-CONTRACT-UNSELECTED-IDENTIFIER`: Condition: envelope and coverage checks pass and `params.identifier != deps.declaration.identifier()` or `!deps.call_deps.members.contains_key(&params.identifier)`.
//!   Decision: refuses running producer contracts against a declaration-mismatched or unregistered identifier (`IW-01`).
//!   Dependency: `IdentityStageMemberDeclaration::identifier` and `BTreeMap::contains_key`.
//!   Outcome: resolves to `Err(IdentityStageContractError::UnselectedContractIdentifier { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-INPUT-REJECTED-BY-ACCEPTANCE`: Condition: coverage and identifier checks pass and `admit_identity_stage_composition(IdentityStageAcceptanceParams { declaration: deps.declaration, plan_params: &case.plan_params, input_forms: fresh.input_form_bundle() })` returns `Err(refusal)` for some case at `case_index`.
//!   Decision: refuses producer cases whose input forms or plan parameters are not admitted by `deps.declaration` ahead of member execution (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageFreshInput::input_form_bundle` and `admit_identity_stage_composition` from [`crate::acceptance`].
//!   Outcome: resolves to `Err(IdentityStageContractError::ProducerInputRejectedByAcceptance { case_index, refusal })`.
//! - `BRANCH-PRODUCER-CONTRACT-CALL-FAILED`: Condition: acceptance admits the fresh case and `call_identity_stage` returns `Err(error)` whose `downcast_member_source_ref::<IdentityStageCallOutputMismatchError>()` is `None`, or a `ResumeByKey` case in `payload.resume_cases` fails `call_identity_stage` without an `IdentityStageCallOutputMismatchError` source.
//!   Decision: captures secret-free failure metadata (`disposition`, cloned `refusal_detail`, `has_member_source`) and fails the producer contract (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `call_identity_stage` and `IdentityStageError` accessors (`downcast_member_source_ref`).
//!   Outcome: resolves to `Err(IdentityStageContractError::ProducerCallFailed { .. })` or `Err(IdentityStageContractError::ResumeCallFailed { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-VIOLATION`: Condition: `call_identity_stage` returns `Err(error)` carrying an `IdentityStageCallOutputMismatchError` source (`DescriptorOperation` or `BundleOperation` -> `OutputOperationMismatch`; `PrincipalForm` -> `OutputFormBundleMismatch`), OR returns `Ok(output)` disagreeing with the `IdentityStageOutputFormBundle` computed by `admit_identity_stage_composition`, failing any owning product `decode_receipt` check, or violating operation invariants.
//!   Verified receipt decoders: `PrincipalId::decode_receipt`, `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, `DidDocumentAnchor::decode_receipt`, `EnvelopePublicKeyProduct::decode_receipt`, `EnvelopeProduct::decode_receipt`, `ParameterSetDigest::decode_receipt`, `CompatibilitySuiteId::decode_receipt`, and `DeploymentId::decode_receipt`.
//!   Verified operation invariants: role/permission parity excluding `ControlBranch` on `Reader` (`IW-05`, `LC-13`), mandatory `PersistedEnvelopes` and `RecipientEnvelopeSecrets` purge (`EC-04`), strictly advancing `active_adapter_version == target_adapter_version > retired_previous_adapter_version >= MIN_CUSTODY_ADAPTER_VERSION` (`IW-02`), and `previous_authority != successor_authority` with exact preserved `ParameterSetDigest`/`CompatibilitySuiteId`/`DeploymentId` (`IW-06`).
//!   Decision: fails closed on the exact conformance check and defect without bypassing receipt decoding (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `admit_identity_stage_composition`, `IdentityStageError::downcast_member_source_ref`, and owning product `decode_receipt` conformance checks across [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: resolves to `Err(IdentityStageContractError::OutputConformanceViolation { case_index, check, defect })`.
//! - `BRANCH-PRODUCER-CONTRACT-SECRET-LEAK-IN-DIAGNOSTICS`: Condition: output conformance passes and `format!("{output:?}")` leaks raw bytes of any carried secret input from the fresh case (`IW-04`, `IW-05`).
//!   Decision: fails closed whenever raw secret bytes appear in diagnostic rendering.
//!   Dependency: `std::fmt::Debug` and `SecretWrapper` / `EnvelopeSecretKeyProduct` test-support inspection.
//!   Outcome: resolves to `Err(IdentityStageContractError::OutputConformanceViolation { case_index, check: ProducerSecretFreeDiagnostics, defect: DiagnosticSecretLeak })`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`: Condition: every fresh case is admitted by `admit_identity_stage_composition`, covers every operation in `deps.declaration.accepted_operations()`, succeeds through `call_identity_stage` alongside every `ResumeByKey` case in `payload.resume_cases`, passes all receipt-decoder and domain-invariant conformance checks, and keeps diagnostics secret-free (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Decision: tallies verified fresh cases, verified resume cases, and the ordered `BTreeSet<IdentityStageOperationKind>` of verified operations via saturating arithmetic (`usize::saturating_add`).
//!   Dependency: `admit_identity_stage_composition`, `call_identity_stage`, product `decode_receipt` checks, and `usize::saturating_add`.
//!   Outcome: resolves to `Ok(IdentityStageProducerContractSuccessReturn { fresh_cases_verified, resume_cases_verified, verified_operations })`.
//!
//! Branches (`run_identity_stage_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-COVERAGE`: Condition: `params.malformed_samples_per_slot` lies outside `MIN_CONTRACT_SAMPLES_PER_SLOT..=MAX_CONTRACT_SAMPLES_PER_SLOT` (`1..=64`), `payload.accepted_cases.is_empty()`, any case carries the wrong envelope kind (`ResumeByKey` in `accepted_cases` or `Fresh(_)` in `accepted_resume_cases`), `payload.accepted_cases` omits an operation in `deps.declaration.accepted_operations()`, an accepted baseline operation (`BindIdentity`, `RegisterEnvelopeKeys`, `CoordinateQ17gPairing`, or `RotateAuthority`) is absent from `payload.baselines`, or a supplied baseline fails `admit_identity_stage_composition`.
//!   Decision: refuses invalid sample budgets, misplaced envelopes, empty/incomplete accepted coverage, missing required baselines, or unadmitted baselines before running probes (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `IdentityStageMemberDeclaration::accepted_operations` and `admit_identity_stage_composition`.
//!   Outcome: resolves to `Err(IdentityStageContractError)` (`InvalidSampleCount`, `EmptyFreshCases`, `UnexpectedEnvelopeKind`, `MissingAcceptedOperationCoverage`, `MissingConsumerBaseline`, or `ConsumerBaselineRejectedByAcceptance`).
//! - `BRANCH-CONSUMER-CONTRACT-UNSELECTED-IDENTIFIER`: Condition: parameter, coverage, and baseline checks pass and `params.identifier != deps.declaration.identifier()` or `!deps.call_deps.members.contains_key(&params.identifier)`.
//!   Decision: refuses running consumer contracts against a declaration-mismatched or unregistered identifier (`IW-01`).
//!   Dependency: `IdentityStageMemberDeclaration::identifier` and `BTreeMap::contains_key`.
//!   Outcome: resolves to `Err(IdentityStageContractError::UnselectedContractIdentifier { identifier: params.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILED`: Condition: any accepted `Fresh` case in `payload.accepted_cases` or `ResumeByKey` case in `payload.accepted_resume_cases` fails `call_identity_stage` or output receipt conformance.
//!   Decision: fails the consumer contract when an accepted form combination or key-only resume does not succeed cleanly (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `call_identity_stage`, product `decode_receipt` checks, and `IdentityStageError` accessors.
//!   Outcome: resolves to `Err(IdentityStageContractError)` (`ConsumerAcceptedCaseFailed`, `ResumeCallFailed`, or `OutputConformanceViolation`).
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-VARIANT-VIOLATION`: Condition: any variant outside `deps.declaration`'s accepted sets across the closed `ALL` sets of `IdentityStageOperationKind`, `SuiteChainFormsIdentifier`, `SignedIntentFormDescriptor`, `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, `DidDocumentAnchorFormDescriptor`, `EnvelopePublicKeyFormDescriptor` (including recipient vs `Q17g` pairwise segregation), `PopStatementFormDescriptor` (including recipient vs pairwise segregation), `WrapCoinsFormDescriptor`, `IdentitySigningOrigin` (including `ExternalWalletEip1193` on `ChainPq`), `IdentityDeviceRole`, `IdentityCustodyCapability`, and `IdentitySubmissionMode`, or any `MemoryOnly` secret kind on `UpgradeCustodyInPlace` (`IW-04`) or non-`PresenceConfirmationNonce` single-use form on `CoordinateQ17gPairing` (`IW-05`), is admitted by `admit_identity_stage_composition`.
//!   Decision: fails closed when an unaccepted closed descriptor variant is admitted rather than refused (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `admit_identity_stage_composition` and closed descriptor `ALL` slices.
//!   Outcome: resolves to `Err(IdentityStageContractError::UnacceptedVariantAdmitted { check: ConsumerUnacceptedVariantRefusal, slot })`.
//! - `BRANCH-CONSUMER-CONTRACT-BOUND-ENFORCEMENT-VIOLATION`: Condition: acceptance or pre-dispatch call validation fails at a declared bound (`revocation_view_age_seconds == max_view_age_seconds`, `revocation_tier == minimum_revocation_tier`, `previous_adapter_version == MIN_CUSTODY_ADAPTER_VERSION` with `target_adapter_version == previous_adapter_version.saturating_add(1)`, `PresenceConfirmationNonce` byte length at `MIN_SINGLE_USE_BYTE_LENGTH` and `MAX_SINGLE_USE_BYTE_LENGTH`) OR fails to refuse just outside a declared bound (via `saturating_add(1)` / `saturating_sub(1)` on `revocation_view_age_seconds`, shallower `SettlementTierIdentifier`, non-advancing `previous_adapter_version >= target_adapter_version`, or out-of-range `PresenceConfirmationNonce` byte length) (`IW-02`, `IW-04`, `IW-05`, `EC-04`).
//!   Decision: fails closed whenever a declared bound is rejected at the boundary or admitted one step outside it.
//!   Dependency: `admit_identity_stage_composition`, `call_identity_stage`, and saturating integer arithmetic (`saturating_add`, `saturating_sub`).
//!   Outcome: resolves to `Err(IdentityStageContractError::DeclaredBoundAdmittanceViolation { .. })` or `Err(IdentityStageContractError::DeclaredBoundRefusalViolation { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-MALFORMED-ENCODING-VIOLATION`: Condition: any seeded `proptest` sample from the owning `protocol-products` shrinking malformed-encoding generators injected under a valid accepted form descriptor into the corresponding baseline (`arb_malformed_principal_id`, `arb_malformed_parameter_set_digest`, `arb_malformed_compatibility_suite_id`, `arb_malformed_deployment_id`, `arb_malformed_handshake_key_commitment`, `arb_malformed_pq_key_commitment`, `arb_malformed_did_document_anchor`, `arb_malformed_envelope_public_key_product`, `arb_malformed_pop_statement_product`, `arb_malformed_envelope_secret_key_product`, `arb_malformed_wrap_coins_product`, `arb_malformed_signed_intent_product`, and `arb_malformed_compatibility_statement_product`) succeeds or returns a disposition other than `IdentityStageDisposition::ValueRefusal` (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Decision: fails closed when malformed wire bytes under an accepted form descriptor do not yield `IdentityStageDisposition::ValueRefusal`.
//!   Dependency: `proptest::test_runner::TestRunner`, `protocol-products` `arb_malformed_*` generators, and `call_identity_stage`.
//!   Outcome: resolves to `Err(IdentityStageContractError::MalformedEncodingAccepted { slot, sample_index })` or `Err(IdentityStageContractError::MalformedEncodingWrongDisposition { slot, sample_index, actual_disposition })`.
//! - `BRANCH-CONSUMER-CONTRACT-SINGLE-USE-RECOVERY-VIOLATION`: Condition: any `ValueRefusal` raised during malformed-encoding or operation-mismatch probes fails to return the exact unconsumed `IdentityStageUnconsumedInputs` (`SignedIntent` or `PairwisePairing { pairwise_wrap_coins, presence_confirmation }`) intact by move matching the freshly constructed control copy under test-support constant-time equality (`IW-05`, `LC-13`, `X33`).
//!   Decision: fails closed whenever a single-use intent, pairwise wrap-coins product, or `PresenceConfirmationNonce` wrapper is dropped, altered, or omitted on pre-effect refusal.
//!   Dependency: `IdentityStageError::into_unconsumed_inputs`, `IdentityStageUnconsumedInputForm::from_unconsumed_inputs`, and test-support constant-time `PartialEq` (`subtle::ConstantTimeEq`).
//!   Outcome: resolves to `Err(IdentityStageContractError::SingleUseMoveRecoveryViolation { slot, expected_form, actual_form })`.
//! - `BRANCH-CONSUMER-CONTRACT-OPERATION-MISMATCH-VIOLATION`: Condition: a mismatched `(plan_params.operation_kind(), fresh.operation_kind())` probe succeeds or returns a disposition other than `IdentityStageDisposition::ValueRefusal`.
//!   Decision: fails closed when operation separation between `BindIdentity`, `RegisterEnvelopeKeys`, `RotatePqKeyCommitment`, `CoordinateQ17gPairing`, device mutations, purge, custody upgrade, recovery, and authority rotation is breached (`IW-01`, `IW-03`, `IW-05`, `IW-06`, `EC-04`, `LC-13`, `X33`).
//!   Dependency: `call_identity_stage`.
//!   Outcome: resolves to `Err(IdentityStageContractError::OperationMismatchAccepted { expected_operation })`.
//! - `BRANCH-CONSUMER-CONTRACT-DIAGNOSTIC-SECRET-LEAK`: Condition: any error `Debug` or `Display` output produced during consumer-contract probes contains raw bytes of any carried secret or single-use input (`IW-04`, `IW-05`).
//!   Decision: fails closed whenever raw secret bytes appear in diagnostic formatting.
//!   Dependency: `std::fmt::Debug` and `std::fmt::Display`.
//!   Outcome: resolves to `Err(IdentityStageContractError::DiagnosticSecretLeakDetected { check: ConsumerMalformedEncodingAndSingleUseRecovery })`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`: Condition: every accepted `Fresh` and `ResumeByKey` case succeeds with valid receipt decoding, every unaccepted closed descriptor variant is refused, every declared bound holds at the bound and fails just outside it, every seeded malformed-encoding and operation-mismatch probe fails with `ValueRefusal`, every carried single-use input returns unchanged by move under constant-time equality, and all diagnostics remain secret-free (`IW-01` to `IW-07`, `EC-04`, `LC-13`, `X33`).
//!   Decision: tallies verified accepted fresh cases, resume cases, unaccepted variant refusals, bound checks, malformed samples, and single-use move recoveries via saturating arithmetic (`usize::saturating_add`).
//!   Dependency: `admit_identity_stage_composition`, `call_identity_stage`, `protocol-products` generators, and `usize::saturating_add`.
//!   Outcome: resolves to `Ok(IdentityStageConsumerContractSuccessReturn { accepted_cases_verified, resume_cases_verified, unaccepted_variants_refused, bound_checks_verified, malformed_samples_refused, single_use_recoveries_verified })`.

#[cfg(any(test, feature = "test-support"))]
mod consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod consumer_malformed_suites;
#[cfg(any(test, feature = "test-support"))]
mod consumer_probes;
#[cfg(any(test, feature = "test-support"))]
mod consumer_unaccepted_and_bounds;
#[cfg(any(test, feature = "test-support"))]
mod consumer_unaccepted_policy;
#[cfg(any(test, feature = "test-support"))]
mod contract_checks;
mod diagnostics;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_baselines;
#[cfg(any(test, feature = "test-support"))]
mod producer_contract;
#[cfg(any(test, feature = "test-support"))]
mod secret_scan;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call;
#[cfg(test)]
mod test_call_outcomes;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_probes;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod test_support_cases;
#[cfg(test)]
mod test_support_outputs;

use crate::declaration::{IdentityStageCallParams, IdentityStagePayload};
use crate::port::IdentityStageCallFuture;

pub use self::interface::{
    IdentityStageCallDeps, IdentityStageCallFn, IdentityStageCallOutputMismatchError,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    IdentityStageBindBaseline, IdentityStageConformanceDefect, IdentityStageConsumerBaselines,
    IdentityStageConsumerContractFn, IdentityStageConsumerContractFuture,
    IdentityStageConsumerContractParams, IdentityStageConsumerContractPayload,
    IdentityStageConsumerContractReturn, IdentityStageConsumerContractSuccessReturn,
    IdentityStageContractCase, IdentityStageContractCheck, IdentityStageContractDeps,
    IdentityStageContractError, IdentityStagePairingBaseline, IdentityStageProducerContractFn,
    IdentityStageProducerContractFuture, IdentityStageProducerContractParams,
    IdentityStageProducerContractPayload, IdentityStageProducerContractReturn,
    IdentityStageProducerContractSuccessReturn, IdentityStageRegisterEnvelopeBaseline,
    IdentityStageRotateAuthorityBaseline, MAX_CONTRACT_SAMPLES_PER_SLOT,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdentityStageBindBaselineOverrides, IdentityStageCallDepsOverrides,
    IdentityStageConsumerBaselinesOverrides, IdentityStageConsumerContractParamsOverrides,
    IdentityStageConsumerContractPayloadOverrides,
    IdentityStageConsumerContractSuccessReturnOverrides, IdentityStageContractCaseOverrides,
    IdentityStageContractDepsOverrides, IdentityStagePairingBaselineOverrides,
    IdentityStageProducerContractParamsOverrides, IdentityStageProducerContractPayloadOverrides,
    IdentityStageProducerContractSuccessReturnOverrides,
    IdentityStageRegisterEnvelopeBaselineOverrides, IdentityStageRotateAuthorityBaselineOverrides,
    build_identity_stage_bind_baseline, build_identity_stage_call_deps,
    build_identity_stage_consumer_baselines, build_identity_stage_consumer_contract_params,
    build_identity_stage_consumer_contract_payload,
    build_identity_stage_consumer_contract_success_return, build_identity_stage_contract_case,
    build_identity_stage_contract_deps, build_identity_stage_pairing_baseline,
    build_identity_stage_producer_contract_params, build_identity_stage_producer_contract_payload,
    build_identity_stage_producer_contract_success_return,
    build_identity_stage_register_envelope_baseline,
    build_identity_stage_rotate_authority_baseline, mock_call_identity_stage,
    mock_run_identity_stage_consumer_contract, mock_run_identity_stage_producer_contract,
};

/// Sole production family call entrypoint into `identity-stage-port` supporting `Fresh` and key-only `ResumeByKey` envelopes (`IW-01`..`IW-07`, `EC-04`, `LC-13`, `X33`).
///
/// Looks up the member port handle in `deps.members` without branching on `IdentityStageIdentifier` variants, verifies pre-dispatch operation parity and plan-to-input bounds on `Fresh` payloads while moving unconsumed single-use inputs intact into `IdentityStageError` on pre-effect refusal, delegates to `IIdentityStagePort::invoke` without holding any `tracing` span guard or lock across `.await`, verifies post-invoke operation and principal-form parity, and emits secret-free `tracing` events.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-04, IW-05, LC-13, X33, BRANCH-CALL-DEPS-DEBUG-SECRET-FREE, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-MEMBER-SUCCESS
/// // Contract: call_identity_stage refuses unselected identifiers with intact SignedIntent move recovery and dispatches registered members over Fresh and ResumeByKey envelopes with secret-free IdentityStageCallDeps Debug.
/// // Arrange: an empty IdentityStageCallDeps and a wired IdentityStageCallDeps holding a local IIdentityStagePort implementer, plus a Fresh BindIdentity payload and a ResumeByKey payload.
/// // Act: inspect Debug on wired deps, call call_identity_stage on empty deps (Fresh) and wired deps (Fresh and ResumeByKey), polling each returned Send future to completion.
/// // Assert: Debug lists "account_lifecycle"; empty deps returns the exact ValueRefusal UnselectedIdentifier IdentityStageError with zero Error::source() and recovers the exact SignedIntentProduct; wired deps returns BoundIdentity on both Fresh and ResumeByKey.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::error::Error;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
/// };
/// use identity_stage_port::call::{IdentityStageCallDeps, call_identity_stage};
/// use identity_stage_port::declaration::{
///     BindIdentityFreshInput, BindIdentityPlanParams, BoundIdentityOutput, IdentityCustodyCapability,
///     IdentityDeviceRole, IdentitySigningOrigin, IdentityStageCallParams,
///     IdentityStageFieldInheritance, IdentityStageFreshInput, IdentityStageIdentifier,
///     IdentityStageInputSlot, IdentityStageInvocationEnvelope, IdentityStageOperationPlanParams,
///     IdentityStageOutput, IdentityStageOutputField, IdentityStageOutputFormBundle,
///     IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormDescriptor,
///     IdentityStagePayload, IdentityStagePlanParameters,
///     IdentityStagePlanParametersConstructorParams, IdentityStagePortParams,
///     IdentityStageUnconsumedInputs, IdentitySubmissionMode,
/// };
/// use identity_stage_port::error::{
///     IdentityStageError, IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
/// };
/// use identity_stage_port::port::{IIdentityStagePort, IdentityStageCallFuture};
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::deployment_identity::{
///     PrincipalIdConstructorParamsOverrides, build_principal_id,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
///     SignedIntentConstructorParamsOverrides, build_signed_intent_product,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
///     HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentConstructorParamsOverrides, build_did_document_anchor,
///     build_handshake_key_commitment, build_pq_key_commitment,
/// };
///
/// struct ExamplePort;
///
/// impl IIdentityStagePort for ExamplePort {
///     fn invoke<'a>(
///         &'a self,
///         params: IdentityStagePortParams,
///         _payload: IdentityStagePayload,
///     ) -> IdentityStageCallFuture<'a> {
///         Box::pin(async move {
///             let bundle = IdentityStageOutputFormBundle::try_new(
///                 IdentityStageOutputFormBundleConstructorParams {
///                     operation_kind: params.plan_params.operation_kind(),
///                     output_form: IdentityStageOutputFormDescriptor::from_operation_kind(
///                         params.plan_params.operation_kind(),
///                     ),
///                     principal_form: params.plan_params.expected_principal_form(),
///                     inherited_fields: BTreeSet::from([IdentityStageFieldInheritance {
///                         output_field: IdentityStageOutputField::PrincipalForm,
///                         inherited_from_slot: IdentityStageInputSlot::Principal,
///                     }]),
///                 },
///             )
///             .expect("valid output bundle");
///             Ok(IdentityStageOutput::BoundIdentity(BoundIdentityOutput {
///                 principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
///                 handshake_key_commitment: build_handshake_key_commitment(
///                     HandshakeKeyCommitmentConstructorParamsOverrides::default(),
///                 ),
///                 pq_key_commitment: build_pq_key_commitment(
///                     PqKeyCommitmentConstructorParamsOverrides::default(),
///                 ),
///                 did_document_anchor: build_did_document_anchor(
///                     DidDocumentAnchorConstructorParamsOverrides::default(),
///                 ),
///                 output_form_bundle: bundle,
///             }))
///         })
///     }
/// }
///
/// // Arrange
/// let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8453,
/// })?;
/// let plan_params = IdentityStagePlanParameters::try_new(
///     IdentityStagePlanParametersConstructorParams {
///         chain_forms: SuiteChainFormsIdentifier::Evm,
///         caip2_chain_id: caip2,
///         signing_origin: IdentitySigningOrigin::LocalCustodyKey,
///         acting_device_role: IdentityDeviceRole::Root,
///         required_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///         admit_crash_repetition: false,
///         operation_params: IdentityStageOperationPlanParams::BindIdentity(BindIdentityPlanParams {
///             handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///             submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///         }),
///     },
/// )?;
/// let make_fresh = || {
///     IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
///         principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
///         signed_intent: build_signed_intent_product(
///             SignedIntentConstructorParamsOverrides::default(),
///         ),
///         handshake_key_commitment: build_handshake_key_commitment(
///             HandshakeKeyCommitmentConstructorParamsOverrides::default(),
///         ),
///         pq_key_commitment: build_pq_key_commitment(
///             PqKeyCommitmentConstructorParamsOverrides::default(),
///         ),
///         did_document_anchor: build_did_document_anchor(
///             DidDocumentAnchorConstructorParamsOverrides::default(),
///         ),
///     })
/// };
/// let expected_intent =
///     build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
/// let empty_deps = IdentityStageCallDeps { members: BTreeMap::new() };
/// let wired_deps = IdentityStageCallDeps {
///     members: BTreeMap::from([(
///         IdentityStageIdentifier::AccountLifecycle,
///         Arc::new(ExamplePort) as Arc<dyn IIdentityStagePort>,
///     )]),
/// };
/// let key = build_execution_stage_idempotency_key(
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
/// );
/// let call_params = IdentityStageCallParams {
///     identifier: IdentityStageIdentifier::AccountLifecycle,
///     plan_params,
/// };
/// let expected_unselected_err =
///     IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
///         detail: IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
///             identifier: IdentityStageIdentifier::AccountLifecycle,
///         },
///         unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
///             build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
///         )),
///     });
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let debug_text = format!("{wired_deps:?}");
/// let mut unselected = call_identity_stage(
///     &empty_deps,
///     call_params.clone(),
///     IdentityStagePayload {
///         idempotency_key: key,
///         envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(make_fresh())),
///     },
/// );
/// let Poll::Ready(unselected_res) = unselected.as_mut().poll(&mut cx) else {
///     return Err("unexpected pending future".into());
/// };
/// let mut fresh_fut = call_identity_stage(
///     &wired_deps,
///     call_params.clone(),
///     IdentityStagePayload {
///         idempotency_key: key,
///         envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(make_fresh())),
///     },
/// );
/// let Poll::Ready(fresh_res) = fresh_fut.as_mut().poll(&mut cx) else {
///     return Err("unexpected pending future".into());
/// };
/// let mut resume_fut = call_identity_stage(
///     &wired_deps,
///     call_params,
///     IdentityStagePayload {
///         idempotency_key: key,
///         envelope: IdentityStageInvocationEnvelope::ResumeByKey,
///     },
/// );
/// let Poll::Ready(resume_res) = resume_fut.as_mut().poll(&mut cx) else {
///     return Err("unexpected pending future".into());
/// };
///
/// // Assert
/// assert!(debug_text.contains("account_lifecycle"));
/// let err = unselected_res.expect_err("empty deps must refuse");
/// assert_eq!(err, expected_unselected_err);
/// assert!(err.source().is_none());
/// match err.into_unconsumed_inputs() {
///     IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
///         assert_eq!(*recovered, expected_intent);
///     }
///     IdentityStageUnconsumedInputs::None
///     | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
///         return Err("expected SignedIntent recovery".into());
///     }
/// }
/// assert_eq!(
///     fresh_res?.form_descriptor(),
///     IdentityStageOutputFormDescriptor::BoundIdentity
/// );
/// assert_eq!(
///     resume_res?.form_descriptor(),
///     IdentityStageOutputFormDescriptor::BoundIdentity
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn call_identity_stage<'a>(
    deps: &'a IdentityStageCallDeps,
    params: IdentityStageCallParams,
    payload: IdentityStagePayload,
) -> IdentityStageCallFuture<'a> {
    dispatch::execute_call_identity_stage(deps, params, payload)
}

const _: IdentityStageCallFn = call_identity_stage;

/// Reusable `test-support` four-slot producer-contract runner verifying complete accepted-operation coverage, acceptance admission, output form-bundle parity, owning product `decode_receipt` conformance, domain invariants, and secret-free output diagnostics (`IW-01`..`IW-07`, `EC-04`, `LC-13`, `X33`).
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn run_identity_stage_producer_contract<'a>(
    deps: &'a IdentityStageContractDeps<'a>,
    params: IdentityStageProducerContractParams,
    payload: IdentityStageProducerContractPayload,
) -> IdentityStageProducerContractFuture<'a> {
    producer_contract::execute_producer_contract(deps, params, payload)
}

#[cfg(any(test, feature = "test-support"))]
const _: IdentityStageProducerContractFn = run_identity_stage_producer_contract;

/// Reusable `test-support` four-slot consumer-contract runner verifying accepted fresh and resume execution, unaccepted closed descriptor refusals, declared bound admittance and outside-bound refusals, seeded `proptest` malformed-encoding refusals across all 13 `protocol-products` generators, constant-time single-use move recovery, operation-mismatch refusal, and secret-free error diagnostics (`IW-01`..`IW-07`, `EC-04`, `LC-13`, `X33`).
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn run_identity_stage_consumer_contract<'a>(
    deps: &'a IdentityStageContractDeps<'a>,
    params: IdentityStageConsumerContractParams,
    payload: IdentityStageConsumerContractPayload,
) -> IdentityStageConsumerContractFuture<'a> {
    consumer_contract::execute_consumer_contract(deps, params, payload)
}

#[cfg(any(test, feature = "test-support"))]
const _: IdentityStageConsumerContractFn = run_identity_stage_consumer_contract;
