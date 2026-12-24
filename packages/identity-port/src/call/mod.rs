//! Single `identity-port` family call entrypoint and `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port call folder owns the sole production entrypoint `call_identity` into the non-irreversible in-process `identity-port` family alongside reusable `test-support` producer-contract (`run_identity_producer_contract`) and consumer-contract (`run_identity_consumer_contract`) test runners consumed by concrete `identity-port` packages (`publisher_authority`, `escrow`, and any further concrete member).
//! Callers never receive a concrete implementation, adapter, or callback: every invocation enters `call_identity` over dynamically dispatchable `IIdentityPort` handles from [`crate::port`] keyed by `IdentityIdentifier` in `IdentityCallDeps`, propagates `IdentityPortOutput` from [`crate::declaration`] or concrete-independent `IdentityError` from [`crate::error`] directly with zero per-function return wrapper, instruments every call and outcome through the direct `tracing` facade without formatting raw secret bytes, and preserves move-only `SingleUseWrapper` invariants from [`boundary_wrappers::single_use_wrapper`] alongside custody-protected capability separation from [`boundary_wrappers::secret_wrapper`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `IW-01@v2`
//! - `IW-03@v2`
//! - `PC-01@v2`
//! - `PC-02@v2`
//! - `S42@v2`
//!
//! Architectural surface — production family call entrypoint (zero concrete types, zero vendor types, zero per-function return wrappers):
//! - `IdentityCallDeps` (`Clone`, custom `std::fmt::Debug`, `Send + Sync + 'static`):
//!   - Holds `pub members: BTreeMap<IdentityIdentifier, Arc<dyn IIdentityPort>>` keyed by the totally ordered closed `IdentityIdentifier` from [`crate::declaration`] over dynamically dispatchable `IIdentityPort` handles from [`crate::port`].
//!   - Holds zero declarations, zero logger/metrics adapters, zero concrete handles, and zero unused collaborators (`deps` carries strictly the member map that `call_identity` dispatches into).
//!   - Custom `std::fmt::Debug` renders solely the sorted registered `IdentityIdentifier` keys without inspecting concrete state or secrets.
//!   - Rationale (`BTreeMap` and `Arc<dyn IIdentityPort>`): `BTreeMap` gives deterministic ordered membership over closed `IdentityIdentifier` keys without hash-order nondeterminism, while `Arc<dyn IIdentityPort>` lets composition roots share one constructed `Send + Sync` port handle across stages without leaking concrete types or forcing concrete state to implement `Clone`.
//! - Family call return, future, function-type, and primary entrypoint:
//!   - `pub type IdentityCallReturn = IdentityPortCallReturn;` (direct `Result<IdentityPortOutput, IdentityError>` returning `IdentityPortOutput` from [`crate::declaration`] or `IdentityError` from [`crate::error`] with zero per-function return wrapper).
//!   - `pub type IdentityCallFuture<'a> = IdentityPortCallFuture<'a>;` (`Pin<Box<dyn Future<Output = IdentityCallReturn> + Send + 'a>>` from [`crate::port`]).
//!   - `pub type IdentityCallFn = for<'a> fn(&'a IdentityCallDeps, IdentityCallParams, IdentityCallPayload) -> IdentityCallFuture<'a>;`
//!   - `pub fn call_identity<'a>(deps: &'a IdentityCallDeps, params: IdentityCallParams, payload: IdentityCallPayload) -> IdentityCallFuture<'a>`:
//!     - Accepts `deps: &'a IdentityCallDeps`, `params: IdentityCallParams` (`identifier: IdentityIdentifier`, `plan_params: IdentityPlanParams` from [`crate::declaration`]), and `payload: IdentityCallPayload` (`idempotency_key: StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] plus fresh `input: IdentityPortInput` from [`crate::declaration`]).
//!     - Performs zero branching on `IdentityIdentifier` variants, so adding a further `identity-port` concrete member changes nothing in `identity-port/call`.
//!     - Runs every invocation inside a direct `tracing` span carrying the run key (`payload.idempotency_key.scope_kind().name()`, `payload.idempotency_key.issued_at_unix_millis()`, correlation and stage identity digests), stage operation (`params.plan_params.operation.name()`), authority posture (`params.plan_params.authority_posture.name()`), chain forms (`params.plan_params.chain_forms.name()`), and member identifier (`params.identifier.name()`), emitting a secret-free structured `tracing` outcome event inside that span with elapsed instrumentation duration plus either the emitted output operation and product form descriptor or the error's `IdentityDisposition`, failed capability (`operation`, `capability_layer`), `IdentityRecoveryAction`, `has_member_source`, and closed refusal-detail/form-descriptor summary (never formatting raw secret bytes and never reading OS wall-clock time for domain logic).
//!     - `#[cfg(test)]` verification of `"identity_port.call_identity"` spans and `WARN`/`INFO` structured outcome events uses exclusively `telemetry_capture::capture::arm` (target `"identity_port::call"`, bounded `max_records`, zero local subscriber or harness).
//!     - Holds zero lock guards across `.await` points and performs zero blocking work inside the returned future.
//!     - Rationale (no `ResumeByKey`, no `reconcile`, no `port_substitute`): `identity-port` is strictly non-irreversible (`IdentityFinalityMode::NonIrreversible`) and in-process, performing zero irreversible side effects and wrapping zero OS or outside-service boundaries; `IdentityCallPayload` therefore carries fresh `IdentityPortInput` directly without a `ResumeByKey` arm, and the package carries neither `reconcile` nor `port_substitute` (nor any mock variant on `IdentityIdentifier`).
//!
//! Architectural surface — `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract runners, builders, and function mocks:
//! - Closed contract check, expected-refusal, and unaccepted-form-variant sets (each deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` with zero shared prefix or suffix across variants):
//!   - `IdentityContractCheck` (`ALL: [Self; 8]` in strictly ascending derived `Ord` order; total snake-case `const fn name(self) -> &'static str`): `ProducerCaseAdmitted`, `ProducerOutputReceiptDecoded`, `ProducerDeclaredCoverageComplete`, `ConsumerAcceptedSucceeded`, `ConsumerUnacceptedFormRefused`, `ConsumerBoundAdmitted`, `ConsumerOutsideBoundRefused`, and `ConsumerMalformedEncodingValueRefusal`.
//!   - `IdentityConsumerExpectedRefusalKind` (`ALL: [Self; 2]` in strictly ascending derived `Ord` order; total snake-case `const fn name(self) -> &'static str`): `OutsideDeclaredBound` (`"outside_declared_bound"`) and `MalformedEncoding` (`"malformed_encoding"`), narrowing `BoundOrMalformedCase*` errors to the two accepted-outer-form refusal buckets so an unaccepted-form tag on those variants is structurally unrepresentable.
//!   - `IdentityUnacceptedFormVariant` (parameterized closed set exposing total `const fn name(self) -> &'static str` delegating to the carried closed descriptor's `name()`): `PublisherBinding(PublisherAuthorityBindingFormDescriptor)`, `Principal(PrincipalIdFormDescriptor)` from [`protocol_products::deployment_identity`], `Handshake(HandshakeKeyCommitmentFormDescriptor)`, `PqAnchor(PqKeyCommitmentFormDescriptor)`, `DidAnchor(DidDocumentAnchorFormDescriptor)`, `ReplayKeyingMode(ReplayKeyingModeIdentifier)` from [`protocol_products::key_commitment`], `EnvelopePublicKey(EnvelopePublicKeyFormDescriptor)`, `PopStatement(PopStatementFormDescriptor)` from [`protocol_products::envelope_and_pop_forms`], `Escrow(EscrowIdentityCommitmentFormDescriptor)` from [`crate::declaration`], and `UpstreamAttestation(UpstreamAttestationPresence)` from [`protocol_products::compatibility_suite`].
//! - Shared invocation case struct `IdentityContractCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub plan_params: IdentityPlanParams, pub call_payload: IdentityCallPayload }`):
//!   - Rationale (shared case shape without redundant expected-refusal tags): placing accepted, bound-admitted, unaccepted-form, outside-bound, and malformed-encoding cases in distinct `IdentityConsumerContractPayload` fields makes a mismatch between a case's bucket and its expected disposition structurally unrepresentable.
//! - Reusable producer-contract runner types and four-slot function:
//!   - `IdentityProducerContractDeps` (`Clone`, `Debug`; `{ pub call_deps: IdentityCallDeps }`).
//!   - `IdentityProducerContractParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `{ pub declaration: &'a IdentityMemberDeclaration }`).
//!   - `IdentityProducerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub cases: Vec<IdentityContractCase> }`).
//!   - `IdentityProducerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub identifier: IdentityIdentifier, pub cases_verified: usize, pub covered_operations: BTreeSet<IdentityOperationKind>, pub covered_chain_forms: BTreeSet<SuiteChainFormsIdentifier>, pub checks_passed: BTreeSet<IdentityContractCheck> }`).
//!   - `pub type IdentityProducerContractReturn = Result<IdentityProducerContractReport, IdentityContractError>;`
//!   - `pub type IdentityProducerContractFuture<'a> = Pin<Box<dyn Future<Output = IdentityProducerContractReturn> + Send + 'a>>;`
//!   - `pub type IdentityProducerContractFn = for<'a> fn(&'a IdentityProducerContractDeps, IdentityProducerContractParams<'a>, IdentityProducerContractPayload) -> IdentityProducerContractFuture<'a>;`
//!   - `pub fn run_identity_producer_contract<'a>(deps: &'a IdentityProducerContractDeps, params: IdentityProducerContractParams<'a>, payload: IdentityProducerContractPayload) -> IdentityProducerContractFuture<'a>`:
//!     - Validates every case against `admit_identity_composition` from [`crate::acceptance`], invokes the concrete exclusively through `call_identity` under `params.declaration.identifier()`, verifies `output.operation()` equality and owning product receipt decoding (`PublisherAuthorityBindingProduct::decode_receipt`, `EscrowIdentityCommitmentProduct::decode_receipt`, or `DidAnchorRecordProduct::decode_receipt`) against the output form computed by `admit_identity_composition`, and verifies full coverage of every `supported_operations`, `accepted_chain_forms`, `accepted_publisher_binding_forms`, `accepted_escrow_forms`, and admitted `(chain_forms, did_anchor_form)` `DidAnchorRecordFormDescriptor` declared on `params.declaration` without branching on `IdentityIdentifier`.
//! - Reusable consumer-contract runner types and four-slot function:
//!   - `IdentityConsumerContractDeps` (`Clone`, `Debug`; `{ pub call_deps: IdentityCallDeps }`).
//!   - `IdentityConsumerContractParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `{ pub declaration: &'a IdentityMemberDeclaration }`).
//!   - `IdentityConsumerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub accepted_cases: Vec<IdentityContractCase>, pub bound_admitted_cases: Vec<IdentityContractCase>, pub unaccepted_form_cases: Vec<IdentityContractCase>, pub outside_bound_cases: Vec<IdentityContractCase>, pub malformed_encoding_cases: Vec<IdentityContractCase> }`).
//!   - `IdentityConsumerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub identifier: IdentityIdentifier, pub accepted_cases_verified: usize, pub bound_admitted_cases_verified: usize, pub unaccepted_form_cases_verified: usize, pub outside_bound_cases_verified: usize, pub malformed_encoding_cases_verified: usize, pub covered_operations: BTreeSet<IdentityOperationKind>, pub covered_chain_forms: BTreeSet<SuiteChainFormsIdentifier>, pub checks_passed: BTreeSet<IdentityContractCheck> }`).
//!   - `pub type IdentityConsumerContractReturn = Result<IdentityConsumerContractReport, IdentityContractError>;`
//!   - `pub type IdentityConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = IdentityConsumerContractReturn> + Send + 'a>>;`
//!   - `pub type IdentityConsumerContractFn = for<'a> fn(&'a IdentityConsumerContractDeps, IdentityConsumerContractParams<'a>, IdentityConsumerContractPayload) -> IdentityConsumerContractFuture<'a>;`
//!   - `pub fn run_identity_consumer_contract<'a>(deps: &'a IdentityConsumerContractDeps, params: IdentityConsumerContractParams<'a>, payload: IdentityConsumerContractPayload) -> IdentityConsumerContractFuture<'a>`:
//!     - Proves all four consumer-contract pillars across `IW-01`, `IW-03`, `PC-01`, `PC-02`, and `S42`: every accepted form and multi-input combination succeeds and passes `decode_receipt` via `run_identity_producer_contract`; every boundary-exact case in `bound_admitted_cases` succeeds and passes `decode_receipt`; every unaccepted operation, chain form, authority posture, and per-supported-operation unaccepted closed descriptor variant in `unaccepted_form_cases` fails both `admit_identity_composition` and `call_identity` with `IdentityDisposition::ValueRefusal` and `ReceiptFormRefusal` or `SlotRelationRefusal`; and every case in `outside_bound_cases` and `malformed_encoding_cases` passes `admit_identity_composition` (accepted outer form descriptor) and fails `call_identity` with `IdentityDisposition::ValueRefusal` while `into_unconsumed_single_use_inputs()` returns empty on non-irreversible `identity-port`.
//! - Uniquely owned secret-free contract runner error `IdentityContractError` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, boxing `IdentityError` to avoid oversized error variants, zero shared prefix or suffix across variants):
//!   - Input-presence and producer-contract variants: `EmptyCaseList`, `EmptyBoundCases`, `EmptyMalformedEncodingCases`, `ProducerCaseNotAdmitted { case_index: usize, refusal: IdentityCompositionRefusal }`, `ProducerCallFailed { case_index: usize, error: Box<IdentityError> }`, `ProducerOutputOperationMismatch { case_index: usize, expected_operation: IdentityOperationKind, actual_operation: IdentityOperationKind }`, and `ProducerOutputReceiptDecodeFailed { case_index: usize, error: IdentityDeclarationError }`.
//!   - Declared producer-coverage variants: `MissingSupportedOperationCoverage { operation: IdentityOperationKind }`, `MissingAcceptedChainCoverage { chain_forms: SuiteChainFormsIdentifier }`, `MissingAcceptedPublisherBindingFormCoverage { binding_form: PublisherAuthorityBindingFormDescriptor }`, `MissingAcceptedEscrowFormCoverage { escrow_form: EscrowIdentityCommitmentFormDescriptor }`, and `MissingAcceptedDidRecordFormCoverage { operation: IdentityOperationKind, did_record_form: DidAnchorRecordFormDescriptor }`.
//!   - Unaccepted-form consumer variants: `UnacceptedCaseUnexpectedlyAdmitted { case_index: usize, output_forms: IdentityOutputSlotForms }`, `UnacceptedCaseUnexpectedlySucceeded { case_index: usize, output_operation: IdentityOperationKind }`, `UnacceptedCaseWrongDisposition { case_index: usize, actual_disposition: IdentityDisposition }`, `UnacceptedCaseWrongRefusalDetail { case_index: usize, error: Box<IdentityError> }`, `MissingUnacceptedOperationCoverage { operation: IdentityOperationKind }`, `MissingUnacceptedChainCoverage { chain_forms: SuiteChainFormsIdentifier }`, `MissingUnacceptedPostureCoverage { posture: DeploymentAuthorityPosture }`, and `MissingUnacceptedFormCoverage { variant: IdentityUnacceptedFormVariant }`.
//!   - Bound, malformed-encoding, and single-use recovery variants: `BoundOrMalformedCaseNotAdmitted { case_index: usize, expected_refusal_kind: IdentityConsumerExpectedRefusalKind, refusal: IdentityCompositionRefusal }`, `BoundOrMalformedCaseUnexpectedlySucceeded { case_index: usize, expected_refusal_kind: IdentityConsumerExpectedRefusalKind, output_operation: IdentityOperationKind }`, `BoundOrMalformedCaseWrongDisposition { case_index: usize, expected_refusal_kind: IdentityConsumerExpectedRefusalKind, actual_disposition: IdentityDisposition }`, and `UnexpectedSingleUseInputRetained { case_index: usize, retained_count: usize }`.
//! - Owned-object `Overrides` (`#[derive(Default)]`) and `build_*` builders plus exact-signature function mocks:
//!   - Production builder and mock: `IdentityCallDepsOverrides` (`members: Option<BTreeMap<IdentityIdentifier, Arc<dyn IIdentityPort>>>`, defaulting to an empty `BTreeMap`) and `build_identity_call_deps`; `mock_call_identity` matching `IdentityCallFn` with zero extra parameters and returning `Ok(IdentityPortOutput::PublisherBound(build_publisher_authority_binding_product(Default::default())))`.
//!   - Producer-contract builders and mock: `IdentityContractCaseOverrides` and `build_identity_contract_case`; `IdentityProducerContractDepsOverrides` and `build_identity_producer_contract_deps`; `IdentityProducerContractParamsOverrides` and `build_identity_producer_contract_params<'a>(declaration: &'a IdentityMemberDeclaration, overrides: IdentityProducerContractParamsOverrides) -> IdentityProducerContractParams<'a>` (taking borrowed `declaration` as leading handed parameter ahead of `overrides`); `IdentityProducerContractPayloadOverrides` and `build_identity_producer_contract_payload`; `IdentityProducerContractReportOverrides` and `build_identity_producer_contract_report`; plus `mock_run_identity_producer_contract` matching `IdentityProducerContractFn` with zero extra parameters.
//!   - Consumer-contract builders and mock: `IdentityConsumerContractDepsOverrides` and `build_identity_consumer_contract_deps`; `IdentityConsumerContractParamsOverrides` and `build_identity_consumer_contract_params<'a>(declaration: &'a IdentityMemberDeclaration, overrides: IdentityConsumerContractParamsOverrides) -> IdentityConsumerContractParams<'a>` (taking borrowed `declaration` as leading handed parameter ahead of `overrides`); `IdentityConsumerContractPayloadOverrides` and `build_identity_consumer_contract_payload`; `IdentityConsumerContractReportOverrides` and `build_identity_consumer_contract_report`; plus `mock_run_identity_consumer_contract` matching `IdentityConsumerContractFn` with zero extra parameters.
//!
//! Branches (`call_identity`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` is `None`.
//!   Decision: enters the direct `tracing` family-call span carrying `payload.idempotency_key` (`scope_kind().name()`, `issued_at_unix_millis()`, correlation and stage identity digests), `params.plan_params.operation.name()`, `params.plan_params.authority_posture.name()`, `params.plan_params.chain_forms.name()`, and `params.identifier.name()`, constructs `IdentityError::from_recoverable_refusal` with `IdentityRecoverableDisposition::ValueRefusal`, `operation: params.plan_params.operation`, `capability_layer: IdentityCapabilityLayer::PrincipalAccount`, `recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember`, `detail: IdentityRecoverableRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and empty `unconsumed_single_use_inputs`, and emits a secret-free structured `tracing` outcome event carrying elapsed instrumentation duration, disposition, and refusal identifier.
//!   Dependency: `IdentityError::from_recoverable_refusal` from [`crate::error`], `IdentityPlanParams` / `IdentityIdentifier` / `IdentityCapabilityLayer` from [`crate::declaration`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and `tracing`.
//!   Outcome: returns `IdentityCallFuture<'a>` resolving directly to `Err(IdentityError)` (`ValueRefusal`, `UnselectedIdentifier { identifier: params.identifier }`, zero unconsumed single-use inputs).
//! - `BRANCH-CALL-MEMBER-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` is `Some(member)` and `member.invoke(IdentityPortParams { plan_params: params.plan_params }, payload)` resolves to `Ok(output)`.
//!   Decision: enters the direct `tracing` family-call span holding zero lock guards across `.await`, constructs `IdentityPortParams { plan_params: params.plan_params }` from `params` without branching on `IdentityIdentifier` variants, delegates to `IIdentityPort::invoke`, and emits a secret-free structured `tracing` outcome event carrying elapsed instrumentation duration, `output.operation().name()`, and the emitted product's `form_descriptor().name()`.
//!   Dependency: `IIdentityPort::invoke` from [`crate::port`], `IdentityPortOutput::operation` and product `form_descriptor` accessors from [`crate::declaration`], and `tracing`.
//!   Outcome: returns `IdentityCallFuture<'a>` resolving directly to `Ok(output)` unchanged with zero per-function return wrapper.
//! - `BRANCH-CALL-MEMBER-ERROR@v2`: Condition: `deps.members.get(&params.identifier)` is `Some(member)` and `member.invoke(IdentityPortParams { plan_params: params.plan_params }, payload)` resolves to `Err(error)`.
//!   Decision: enters the direct `tracing` family-call span holding zero lock guards across `.await`, delegates to `IIdentityPort::invoke`, and emits a secret-free structured `tracing` outcome event carrying elapsed instrumentation duration, `error.disposition().name()`, `error.operation().name()`, `error.capability_layer().name()`, `error.recovery_action().name()`, `error.has_member_source()`, and form-descriptor-only refusal/single-use summaries without reading raw secret bytes.
//!   Dependency: `IIdentityPort::invoke` from [`crate::port`], `IdentityError` accessors from [`crate::error`], and `tracing`.
//!   Outcome: returns `IdentityCallFuture<'a>` resolving directly to `Err(error)` unchanged, preserving `IdentityDisposition`, uniquely owned opaque `member_source` for reference downcasting, closed `IdentityRefusalDetail`, and any moved unconsumed `SingleUseWrapper` inputs.
//!
//! Branches (`IdentityCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG`: Condition: `IdentityCallDeps` is formatted via `std::fmt::Debug`.
//!   Decision: writes struct diagnostic output containing strictly the sorted registered `IdentityIdentifier` keys from `self.members.keys()` without inspecting concrete port internals or secret state.
//!   Dependency: `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free registered-member diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`test-support` closed-set ordering and spellings — `IdentityContractCheck`, `IdentityConsumerExpectedRefusalKind`, and `IdentityUnacceptedFormVariant`):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING`: Condition: `ALL`, derived `Ord`, and `name(self)` are evaluated on `IdentityContractCheck` and `IdentityConsumerExpectedRefusalKind`, and derived `Ord` and `name(self)` are evaluated across variants and carried descriptors of `IdentityUnacceptedFormVariant`.
//!   Decision: derived `Ord` ranks `ALL` in strictly ascending order matching `BTreeSet` iteration on unit closed sets and orders `IdentityUnacceptedFormVariant` by variant then carried descriptor; exhaustive `match` in `name(self)` returns each variant's distinct canonical snake-case `&'static str` spelling (delegating `IdentityUnacceptedFormVariant::name` to its carried closed descriptor's `name()`).
//!   Dependency: `Ord::cmp` and closed descriptor `name()` methods from [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order and `name(self)` returns the exact canonical `&'static str`.
//!
//! Branches (`test-support` `run_identity_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-EMPTY-CASES`: Condition: `payload.cases.is_empty()`.
//!   Decision: refuses empty producer case sets ahead of invocation so no concrete passes a producer contract vacuously.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityContractError::EmptyCaseList)`.
//! - `BRANCH-PRODUCER-CONTRACT-CASE-NOT-ADMITTED`: Condition: `admit_identity_composition` returns `Err(refusal)` for a case at `case_index` in `payload.cases` against `params.declaration`.
//!   Decision: evaluates `admit_identity_composition` over `case.plan_params` and `case.call_payload.input.input_slot_forms()` ahead of invocation and fails closed before calling `call_identity`.
//!   Dependency: `admit_identity_composition` from [`crate::acceptance`] and `IdentityPortInput::input_slot_forms` from [`crate::declaration`].
//!   Outcome: returns `Err(IdentityContractError::ProducerCaseNotAdmitted { case_index, refusal })`.
//! - `BRANCH-PRODUCER-CONTRACT-CALL-OR-OUTPUT-FAILURE`: Condition: for an admitted producer case at `case_index`, `call_identity` returns `Err(error)`, returns `Ok(output)` whose `output.operation()` disagrees with `expected_output_slot_forms.operation()`, or returns `Ok(output)` whose owning `decode_receipt` against the computed output form descriptor returns `Err(declaration_error)`.
//!   Decision: invokes the concrete exclusively through `call_identity` using `params.declaration.identifier()`, checks `output.operation()` equality, and runs `PublisherAuthorityBindingProduct::decode_receipt`, `EscrowIdentityCommitmentProduct::decode_receipt`, or `DidAnchorRecordProduct::decode_receipt` against the output form descriptor computed by `admit_identity_composition`.
//!   Dependency: `call_identity`, `IdentityPortOutput::operation`, and owning product `decode_receipt` methods from [`crate::declaration`].
//!   Outcome: returns `Err(IdentityContractError::ProducerCallFailed { case_index, error: Box::new(error) })`, `Err(IdentityContractError::ProducerOutputOperationMismatch { case_index, expected_operation, actual_operation })`, or `Err(IdentityContractError::ProducerOutputReceiptDecodeFailed { case_index, error: declaration_error })`.
//! - `BRANCH-PRODUCER-CONTRACT-INCOMPLETE-COVERAGE`: Condition: every submitted case succeeds and decodes, yet at least one `operation` in `declaration.supported_operations()`, `chain_forms` in `declaration.accepted_chain_forms()`, `binding_form` in `declaration.accepted_publisher_binding_forms()` (when `BindPublisherAuthority` is supported), `escrow_form` in `declaration.accepted_escrow_forms()` (when `CommitZeroMaintainerEscrow` is supported), or admitted `(chain_forms, did_anchor_form)` `DidAnchorRecordFormDescriptor` (when `ConstructDidAnchor` or `VerifyDidAnchor` is supported) was not covered.
//!   Decision: compares covered `BTreeSet`s against `params.declaration`'s declared sets in canonical `BTreeSet` order without branching on `IdentityIdentifier` and fails closed on the missing obligation.
//!   Dependency: `IdentityMemberDeclaration` getters and `DidAnchorRecordFormDescriptor::from_chain_and_did_form` from [`crate::declaration`].
//!   Outcome: returns `Err(IdentityContractError::MissingSupportedOperationCoverage { .. })`, `Err(IdentityContractError::MissingAcceptedChainCoverage { .. })`, `Err(IdentityContractError::MissingAcceptedPublisherBindingFormCoverage { .. })`, `Err(IdentityContractError::MissingAcceptedEscrowFormCoverage { .. })`, or `Err(IdentityContractError::MissingAcceptedDidRecordFormCoverage { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-PASSED`: Condition: every case in `payload.cases` is admitted by `admit_identity_composition`, succeeds through `call_identity`, passes its computed output form's `decode_receipt` conformance check, and collectively covers every declared supported operation, accepted chain form, and accepted output form descriptor on `params.declaration`.
//!   Decision: assembles `IdentityProducerContractReport` recording `params.declaration.identifier()`, `cases_verified`, `covered_operations`, `covered_chain_forms`, and `checks_passed` (`ProducerCaseAdmitted`, `ProducerOutputReceiptDecoded`, `ProducerDeclaredCoverageComplete`).
//!   Dependency: `admit_identity_composition` from [`crate::acceptance`], `call_identity`, and product `decode_receipt` methods from [`crate::declaration`].
//!   Outcome: returns `Ok(IdentityProducerContractReport)`.
//!
//! Branches (`test-support` `run_identity_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-EMPTY-REQUIRED-CASES`: Condition: `payload.accepted_cases.is_empty()`, `payload.bound_admitted_cases.is_empty()`, `payload.outside_bound_cases.is_empty()`, or `payload.malformed_encoding_cases.is_empty()`.
//!   Decision: refuses empty accepted, boundary-admitted, outside-bound, or malformed-encoding case collections before invocation so consumer contracts never pass with omitted verification pillars.
//!   Dependency: none.
//!   Outcome: returns `Err(IdentityContractError::EmptyCaseList)`, `Err(IdentityContractError::EmptyBoundCases)`, or `Err(IdentityContractError::EmptyMalformedEncodingCases)`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-BOUND-FAILURE`: Condition: `run_identity_producer_contract` fails on `payload.accepted_cases`, or any case in `payload.bound_admitted_cases` is rejected by `admit_identity_composition`, fails through `call_identity`, mismatches `output.operation()`, or fails `decode_receipt`.
//!   Decision: delegates accepted-form and declared-coverage verification to `run_identity_producer_contract` over `payload.accepted_cases`, then verifies every boundary-exact case in `payload.bound_admitted_cases` through `admit_identity_composition`, `call_identity`, and `decode_receipt`.
//!   Dependency: `run_identity_producer_contract`, `admit_identity_composition` from [`crate::acceptance`], `call_identity`, and product `decode_receipt` methods from [`crate::declaration`].
//!   Outcome: returns the matching `Err(IdentityContractError)` (`ProducerCaseNotAdmitted`, `ProducerCallFailed`, `ProducerOutputOperationMismatch`, `ProducerOutputReceiptDecodeFailed`, or `Missing*Coverage`).
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-VIOLATION-OR-GAP`: Condition: any case in `payload.unaccepted_form_cases` is admitted by `admit_identity_composition`, succeeds through `call_identity`, returns a non-`ValueRefusal` disposition, returns an `IdentityRefusalDetail` other than `ReceiptFormRefusal` or `SlotRelationRefusal` (or carries an opaque member source instead of a closed form/relation refusal), retains any unconsumed `SingleUseWrapper` input on non-irreversible `identity-port`, or omits any unaccepted closed operation, chain form, authority posture, or per-supported-operation unaccepted slot-form descriptor variant relative to `params.declaration`.
//!   Decision: verifies every unaccepted case fails both `admit_identity_composition` and `call_identity` with `IdentityDisposition::ValueRefusal`, `ReceiptFormRefusal` or `SlotRelationRefusal`, and empty `into_unconsumed_single_use_inputs()`, then verifies complete coverage of every unaccepted closed variant in canonical `ALL` order.
//!   Dependency: `admit_identity_composition` from [`crate::acceptance`], `call_identity`, `IdentityError` accessors and `into_unconsumed_single_use_inputs` from [`crate::error`], and closed `ALL` sets from [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Err(IdentityContractError::UnacceptedCaseUnexpectedlyAdmitted { .. })`, `Err(IdentityContractError::UnacceptedCaseUnexpectedlySucceeded { .. })`, `Err(IdentityContractError::UnacceptedCaseWrongDisposition { .. })`, `Err(IdentityContractError::UnacceptedCaseWrongRefusalDetail { .. })`, `Err(IdentityContractError::UnexpectedSingleUseInputRetained { .. })`, `Err(IdentityContractError::MissingUnacceptedOperationCoverage { .. })`, `Err(IdentityContractError::MissingUnacceptedChainCoverage { .. })`, `Err(IdentityContractError::MissingUnacceptedPostureCoverage { .. })`, or `Err(IdentityContractError::MissingUnacceptedFormCoverage { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-OUTSIDE-BOUND-OR-MALFORMED-VIOLATION`: Condition: any case in `payload.outside_bound_cases` (`OutsideDeclaredBound`) or `payload.malformed_encoding_cases` (`MalformedEncoding`) is refused by `admit_identity_composition` (showing its outer form descriptor was not accepted), succeeds through `call_identity`, returns a disposition other than `IdentityDisposition::ValueRefusal`, or unexpectedly retains unconsumed `SingleUseWrapper` inputs.
//!   Decision: confirms each outside-bound and malformed-encoding case passes `admit_identity_composition` under an accepted outer form descriptor and fails closed through `call_identity` with `IdentityDisposition::ValueRefusal` and empty `into_unconsumed_single_use_inputs()`.
//!   Dependency: `admit_identity_composition` from [`crate::acceptance`], `call_identity`, and `IdentityError` accessors and `into_unconsumed_single_use_inputs` from [`crate::error`].
//!   Outcome: returns `Err(IdentityContractError::BoundOrMalformedCaseNotAdmitted { .. })`, `Err(IdentityContractError::BoundOrMalformedCaseUnexpectedlySucceeded { .. })`, `Err(IdentityContractError::BoundOrMalformedCaseWrongDisposition { .. })`, or `Err(IdentityContractError::UnexpectedSingleUseInputRetained { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-PASSED`: Condition: all `accepted_cases`, `bound_admitted_cases`, `unaccepted_form_cases`, `outside_bound_cases`, and `malformed_encoding_cases` satisfy every acceptance, conformance, unaccepted-variant coverage, bound-refusal, malformed-encoding `ValueRefusal`, and single-use recovery invariant.
//!   Decision: assembles `IdentityConsumerContractReport` recording `identifier`, verified counts per case bucket, `covered_operations`, `covered_chain_forms`, and `checks_passed` across all eight `IdentityContractCheck` variants.
//!   Dependency: `run_identity_producer_contract`, `admit_identity_composition` from [`crate::acceptance`], `call_identity`, `IdentityError` from [`crate::error`], and product `decode_receipt` methods from [`crate::declaration`].
//!   Outcome: returns `Ok(IdentityConsumerContractReport)`.
//!
//! Branches (`test-support` `IdentityContractError::fmt` for `std::fmt::Display` and `IdentityContractError::source` for `std::error::Error`):
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any `IdentityContractError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders secret-free diagnostic text using closed identifier `name()` spellings and case indices (never `Debug` output of identifiers and never raw secret bytes), and `source()` returns `Some(refusal)` on `ProducerCaseNotAdmitted`/`BoundOrMalformedCaseNotAdmitted`, `Some(error.as_ref())` on `ProducerCallFailed`/`UnacceptedCaseWrongRefusalDetail`, `Some(error)` on `ProducerOutputReceiptDecodeFailed`, and `None` on all remaining self-contained variants (`Empty*`, `ProducerOutputOperationMismatch`, `Missing*Coverage`, `UnacceptedCaseUnexpectedlyAdmitted`, `*UnexpectedlySucceeded`, `*WrongDisposition`, and `UnexpectedSingleUseInputRetained`).
//!   Dependency: closed identifier `name()` methods, `IdentityCompositionRefusal::fmt`, `IdentityError::fmt`, `IdentityDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text or returns the exact chained `Option<&(dyn std::error::Error + 'static)>`.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_fixtures;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_producer_contract;

use std::fmt::{Debug, Formatter};
use std::time::Instant;

use tracing::Instrument as _;

use crate::declaration::{
    IdentityCallParams, IdentityCallPayload, IdentityCapabilityLayer, IdentityIdentifier,
    IdentityPortParams,
};
use crate::error::{
    IdentityError, IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail,
    IdentityRecoverableRefusalErrorParams, IdentityRecoveryAction,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_identity_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_identity_producer_contract;
pub use self::interface::{
    IdentityCallDeps, IdentityCallFn, IdentityCallFuture, IdentityCallReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    IdentityConsumerContractDeps, IdentityConsumerContractFn, IdentityConsumerContractFuture,
    IdentityConsumerContractParams, IdentityConsumerContractPayload,
    IdentityConsumerContractReport, IdentityConsumerContractReturn,
    IdentityConsumerExpectedRefusalKind, IdentityContractCase, IdentityContractCheck,
    IdentityContractError, IdentityProducerContractDeps, IdentityProducerContractFn,
    IdentityProducerContractFuture, IdentityProducerContractParams,
    IdentityProducerContractPayload, IdentityProducerContractReport,
    IdentityProducerContractReturn, IdentityUnacceptedFormVariant,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdentityCallDepsOverrides, IdentityConsumerContractDepsOverrides,
    IdentityConsumerContractParamsOverrides, IdentityConsumerContractPayloadOverrides,
    IdentityConsumerContractReportOverrides, IdentityContractCaseOverrides,
    IdentityProducerContractDepsOverrides, IdentityProducerContractParamsOverrides,
    IdentityProducerContractPayloadOverrides, IdentityProducerContractReportOverrides,
    build_identity_call_deps, build_identity_consumer_contract_deps,
    build_identity_consumer_contract_params, build_identity_consumer_contract_payload,
    build_identity_consumer_contract_report, build_identity_contract_case,
    build_identity_producer_contract_deps, build_identity_producer_contract_params,
    build_identity_producer_contract_payload, build_identity_producer_contract_report,
    mock_call_identity, mock_run_identity_consumer_contract, mock_run_identity_producer_contract,
};
use self::telemetry::{
    HexBytes, RefusalDetailSummary, SingleUseFormSummary, elapsed_micros, output_form_name,
};

impl Debug for IdentityCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let registered_members: Vec<IdentityIdentifier> = self.members.keys().copied().collect();
        f.debug_struct("IdentityCallDeps")
            .field("members", &registered_members)
            .finish()
    }
}

/// Sole production family call entrypoint into the non-irreversible in-process `identity-port` family.
///
/// Dispatches exclusively over [`crate::port::IIdentityPort`] handles registered in [`IdentityCallDeps`]
/// keyed by [`IdentityIdentifier`] with zero branching on member variants, emits secret-free structured
/// `tracing` span and outcome events, and propagates [`crate::declaration::IdentityPortOutput`] or [`IdentityError`] directly
/// with zero per-function return wrapper.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, PC-02, S42, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-MEMBER-SUCCESS, BRANCH-CALL-MEMBER-ERROR, BRANCH-CALL-DEPS-DEBUG
/// // Contract: call_identity refuses unselected identifiers with ValueRefusal/UnselectedIdentifier, dispatches registered members returning IdentityPortOutput directly, propagates IdentityError unchanged, and IdentityCallDeps::fmt renders strictly sorted keys.
/// // Arrange: an in-memory Escrow IIdentityPort registered in IdentityCallDeps alongside an empty IdentityCallDeps and valid CommitEscrow call payload.
/// // Act: inspect Debug on IdentityCallDeps, invoke call_identity against an unselected identifier, invoke call_identity on the registered Escrow member for both a valid CommitEscrow request and an invalid zero-asset-root request, and poll each future.
/// // Assert: Debug lists Escrow, absent member returns UnselectedIdentifier ValueRefusal, valid Escrow call returns receipt-decodable EscrowCommitted, and invalid Escrow call returns ValueRefusal Declaration(ZeroAssetRoot).
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use identity_port::call::{IdentityCallDeps, call_identity};
/// use identity_port::declaration::{
///     EscrowIdentityCommitmentConstructorParams, EscrowIdentityCommitmentFormDescriptor,
///     EscrowIdentityCommitmentProduct, EscrowIdentityCommitmentReceiptParams,
///     EscrowIdentityCommitmentView, IdentityCallParams, IdentityCallPayload,
///     IdentityCapabilityLayer, IdentityDeclarationError, IdentityIdentifier,
///     IdentityOperationKind, IdentityPlanParams, IdentityPortInput, IdentityPortOutput,
///     IdentityPortParams, ZeroMaintainerEscrowRequest,
/// };
/// use identity_port::error::{
///     IdentityError, IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail,
///     IdentityRecoverableRefusalErrorParams, IdentityRecoveryAction,
/// };
/// use identity_port::port::{IIdentityPort, IdentityPortCallFuture};
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
///
/// struct ExampleEscrowPort;
///
/// impl IIdentityPort for ExampleEscrowPort {
///     fn invoke<'a>(
///         &'a self,
///         params: IdentityPortParams,
///         payload: IdentityCallPayload,
///     ) -> IdentityPortCallFuture<'a> {
///         Box::pin(async move {
///             match payload.input {
///                 IdentityPortInput::CommitEscrow(req) => EscrowIdentityCommitmentProduct::try_new(
///                     EscrowIdentityCommitmentConstructorParams {
///                         form_descriptor: req.escrow_form,
///                         view: EscrowIdentityCommitmentView {
///                             authority_posture: params.plan_params.authority_posture,
///                             chain_forms: params.plan_params.chain_forms,
///                             deployment_id: req.deployment_id,
///                             asset_root: req.asset_root,
///                             escrow_parameter_set: req.escrow_parameter_set,
///                             source_provenance: req.source_provenance,
///                             upstream_attestation: req.upstream_attestation,
///                             superseded_dead_root: req.superseded_dead_root,
///                         },
///                     },
///                 )
///                 .map(IdentityPortOutput::EscrowCommitted)
///                 .map_err(|err| {
///                     IdentityError::from_recoverable_refusal(
///                         IdentityRecoverableRefusalErrorParams {
///                             disposition: IdentityRecoverableDisposition::ValueRefusal,
///                             operation: params.plan_params.operation,
///                             capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///                             recovery_action: IdentityRecoveryAction::RecordZeroMaintainerEscrow,
///                             detail: IdentityRecoverableRefusalDetail::Declaration(err),
///                             unconsumed_single_use_inputs: Vec::new(),
///                         },
///                     )
///                 }),
///                 IdentityPortInput::BindPublisher(_)
///                 | IdentityPortInput::ConstructDid(_)
///                 | IdentityPortInput::VerifyDid(_) => Err(IdentityError::from_recoverable_refusal(
///                     IdentityRecoverableRefusalErrorParams {
///                         disposition: IdentityRecoverableDisposition::ValueRefusal,
///                         operation: params.plan_params.operation,
///                         capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///                         recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
///                         detail: IdentityRecoverableRefusalDetail::Declaration(
///                             IdentityDeclarationError::ZeroAssetRoot,
///                         ),
///                         unconsumed_single_use_inputs: Vec::new(),
///                     },
///                 )),
///             }
///         })
///     }
/// }
///
/// fn poll_now(mut fut: identity_port::call::IdentityCallFuture<'_>) -> identity_port::call::IdentityCallReturn {
///     let mut cx = Context::from_waker(Waker::noop());
///     match fut.as_mut().poll(&mut cx) {
///         Poll::Ready(out) => out,
///         Poll::Pending => panic!("in-memory future unexpectedly pending"),
///     }
/// }
///
/// // Arrange
/// let escrow_port: Arc<dyn IIdentityPort> = Arc::new(ExampleEscrowPort);
/// let deps = IdentityCallDeps {
///     members: BTreeMap::from([(IdentityIdentifier::Escrow, escrow_port)]),
/// };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let escrow_parameter_set = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView {
///         bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let plan_params = IdentityPlanParams {
///     operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     require_distinct_layer_keys: true,
///     allow_launch_stage_ed25519_handshake: false,
/// };
/// let valid_payload = IdentityCallPayload {
///     idempotency_key,
///     input: IdentityPortInput::CommitEscrow(ZeroMaintainerEscrowRequest {
///         escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///         deployment_id: deployment_id.clone(),
///         asset_root: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         escrow_parameter_set: escrow_parameter_set.clone(),
///         source_provenance: "registry:pkg@1.0.0".to_owned(),
///         upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
///         superseded_dead_root: None,
///     }),
/// };
/// let invalid_payload = IdentityCallPayload {
///     idempotency_key,
///     input: IdentityPortInput::CommitEscrow(ZeroMaintainerEscrowRequest {
///         escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///         deployment_id,
///         asset_root: [0_u8; BYTES64_IDENTIFIER_BYTES],
///         escrow_parameter_set,
///         source_provenance: "registry:pkg@1.0.0".to_owned(),
///         upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
///         superseded_dead_root: None,
///     }),
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let unselected_err = poll_now(call_identity(
///     &deps,
///     IdentityCallParams {
///         identifier: IdentityIdentifier::PublisherAuthority,
///         plan_params,
///     },
///     valid_payload.clone(),
/// ))
/// .unwrap_err();
/// let ok_output = poll_now(call_identity(
///     &deps,
///     IdentityCallParams {
///         identifier: IdentityIdentifier::Escrow,
///         plan_params,
///     },
///     valid_payload,
/// ))?;
/// let member_err = poll_now(call_identity(
///     &deps,
///     IdentityCallParams {
///         identifier: IdentityIdentifier::Escrow,
///         plan_params,
///     },
///     invalid_payload,
/// ))
/// .unwrap_err();
///
/// // Assert
/// assert!(debug_text.contains("Escrow"));
/// assert_eq!(
///     unselected_err,
///     IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///         capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///         recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember,
///         detail: IdentityRecoverableRefusalDetail::UnselectedIdentifier {
///             identifier: IdentityIdentifier::PublisherAuthority,
///         },
///         unconsumed_single_use_inputs: Vec::new(),
///     })
/// );
/// match ok_output {
///     IdentityPortOutput::EscrowCommitted(product) => {
///         let view = product.decode_receipt(EscrowIdentityCommitmentReceiptParams {
///             accepted_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///         })?;
///         assert_eq!(view.authority_posture, DeploymentAuthorityPosture::FirstFinderEscrow);
///     }
///     IdentityPortOutput::PublisherBound(_)
///     | IdentityPortOutput::DidConstructed(_)
///     | IdentityPortOutput::DidVerified(_) => panic!("expected EscrowCommitted"),
/// }
/// assert_eq!(
///     member_err,
///     IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///         capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///         recovery_action: IdentityRecoveryAction::RecordZeroMaintainerEscrow,
///         detail: IdentityRecoverableRefusalDetail::Declaration(
///             IdentityDeclarationError::ZeroAssetRoot,
///         ),
///         unconsumed_single_use_inputs: Vec::new(),
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_identity<'a>(
    deps: &'a IdentityCallDeps,
    params: IdentityCallParams,
    payload: IdentityCallPayload,
) -> IdentityCallFuture<'a> {
    let span = tracing::info_span!(
        "identity_port.call_identity",
        idempotency_scope = payload.idempotency_key.scope_kind().name(),
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        correlation_id = %HexBytes(payload.idempotency_key.correlation_id()),
        stage_identity_digest = %HexBytes(payload.idempotency_key.stage_identity_digest()),
        operation = params.plan_params.operation.name(),
        authority_posture = params.plan_params.authority_posture.name(),
        chain_forms = params.plan_params.chain_forms.name(),
        member = params.identifier.name(),
    );
    let member = deps.members.get(&params.identifier);

    Box::pin(
        async move {
            let started_at = Instant::now();
            match member {
                None => {
                    let error = IdentityError::from_recoverable_refusal(
                        IdentityRecoverableRefusalErrorParams {
                            disposition: IdentityRecoverableDisposition::ValueRefusal,
                            operation: params.plan_params.operation,
                            capability_layer: IdentityCapabilityLayer::PrincipalAccount,
                            recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember,
                            detail: IdentityRecoverableRefusalDetail::UnselectedIdentifier {
                                identifier: params.identifier,
                            },
                            unconsumed_single_use_inputs: Vec::new(),
                        },
                    );
                    tracing::warn!(
                        elapsed_micros = elapsed_micros(started_at),
                        disposition = error.disposition().name(),
                        operation = error.operation().name(),
                        capability_layer = error.capability_layer().name(),
                        recovery_action = error.recovery_action().name(),
                        has_member_source = error.has_member_source(),
                        unselected_identifier = params.identifier.name(),
                        refusal_detail = %RefusalDetailSummary(error.refusal_detail()),
                        "identity family call refused: unselected identifier"
                    );
                    Err(error)
                }
                Some(port) => {
                    let outcome = port
                        .invoke(
                            IdentityPortParams {
                                plan_params: params.plan_params,
                            },
                            payload,
                        )
                        .await;
                    match outcome {
                        Ok(output) => {
                            tracing::info!(
                                elapsed_micros = elapsed_micros(started_at),
                                output_operation = output.operation().name(),
                                output_form = output_form_name(&output),
                                "identity family call succeeded"
                            );
                            Ok(output)
                        }
                        Err(error) => {
                            let single_use_forms = error.unconsumed_single_use_forms();
                            tracing::warn!(
                                elapsed_micros = elapsed_micros(started_at),
                                disposition = error.disposition().name(),
                                operation = error.operation().name(),
                                capability_layer = error.capability_layer().name(),
                                recovery_action = error.recovery_action().name(),
                                has_member_source = error.has_member_source(),
                                refusal_detail = %RefusalDetailSummary(error.refusal_detail()),
                                unconsumed_single_use_count = error.unconsumed_single_use_input_count(),
                                unconsumed_single_use_forms = %SingleUseFormSummary(&single_use_forms),
                                "identity family call returned member error"
                            );
                            Err(error)
                        }
                    }
                }
            }
        }
        .instrument(span),
    )
}

const _: IdentityCallFn = call_identity;
