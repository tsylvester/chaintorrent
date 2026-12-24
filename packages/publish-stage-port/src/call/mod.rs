//! Single `publish-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus `test-support` producer and consumer contract runners (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Coupled: `crate::reconcile`
//!
//! This folder sits in the write-path irreversible in-process application plan-stage package `publish-stage-port` (carrying `reconcile` over `idempotency-store-port` and zero `port_substitute` because it is an in-process application stage rather than an OS or outside-service process boundary), owns the sole production family call entrypoint (`call_publish_stage`) over `PublishStageCallDeps` (`BTreeMap` keyed by `PublishStageIdentifier`) together with reusable `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract test runners consumed by `concrete-publish-stage`, and depends solely on [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], `boundary-wrappers`, and `protocol-products` with zero dependency on `idempotency-store-port`, concrete packages, adapter packages, algebraic capabilities, or vendor types.
//! Callers never receive a concrete implementation or callback: `call_publish_stage` resolves the selected `IPublishStagePort` member by `PublishStageIdentifier`, verifies receipt composition via `admit_composition` and non-decoding slot-form alignment on `PublishInvocationEnvelope::Fresh` inputs ahead of member dispatch, moves every unconsumed single-use input into `PublishStageError` on every pre-dispatch `ValueRefusal`, and returns `PublishStageCallFuture<'a>` directly with zero per-function return wrapper, zero `Arc` or `Rc` sharing, zero production `Default` implementations, and zero raw secret exposure in `Debug` or `Display`.
//!
//! Requirements:
//! - `CR-05@v2`
//! - `FF-09@v2`
//! - `LC-03@v2`
//! - `LI-01@v2`
//! - `PC-01@v2`
//! - `PC-02@v2`
//! - `PC-03@v2`
//! - `R10@v2`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across any multi-variant closed enum, zero production `Default` implementations, zero `Arc` or `Rc` sharing, and zero concrete, adapter, algebraic, or vendor types):
//! - Sole production family call entrypoint and named signature alias (returning `PublishStageCallFuture<'a>` from [`crate::port`] directly with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrappers):
//!   - `pub type CallPublishStageFn = for<'a> fn(&'a PublishStageCallDeps, PublishStageCallParams, PublishStagePayload) -> PublishStageCallFuture<'a>;`
//!   - `pub fn call_publish_stage<'a>(deps: &'a PublishStageCallDeps, params: PublishStageCallParams, payload: PublishStagePayload) -> PublishStageCallFuture<'a>`
//!   - `PublishStageMemberBinding` (omits `Clone`, `Copy`, and production `Default`; `Send + Sync`; custom metadata-only `Debug` rendering `declaration.member_id()` and `"<dyn IPublishStagePort>"` without exposing secret or concrete internals): `{ pub declaration: PublishStageMemberDeclaration, pub port: BoxedPublishStagePort }` pairing each constructed `BoxedPublishStagePort` from [`crate::port`] with its static `PublishStageMemberDeclaration` from [`crate::declaration`].
//!     Rationale: pairing the member declaration and port handle inside one entry makes registering a port without a declaration (or a declaration without a port) unrepresentable by construction, and because `PublishStageIdentifier` holds one closed variant (`ExplicitPublisher`), `declaration.member_id()` aligns with its map key by construction without an unreachable mismatch branch.
//!   - `PublishStageCallDeps` (omits `Clone`, `Copy`, and production `Default`; `Send + Sync`; custom metadata-only `Debug` listing registered `PublishStageIdentifier` keys without exposing secret or concrete internals): `{ pub members: BTreeMap<PublishStageIdentifier, PublishStageMemberBinding>, pub admit_composition: AdmitPublishStageCompositionFn }` storing constructed port bindings in deterministic `BTreeMap` order keyed by `PublishStageIdentifier` alongside the pure acceptance collaborator `AdmitPublishStageCompositionFn` from [`crate::acceptance`] (`admit_publish_stage_composition` in production).
//!     Rationale: `deps` holds solely the two collaborators invoked by `call_publish_stage` (`members` for `IPublishStagePort::invoke` dispatch and `admit_composition` for pre-dispatch receipt acceptance), letting unit tests inject `mock_admit_publish_stage_composition` or a refusing acceptance stub without widening `params` or adding unused handles.
//!   - `PublishStageCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`): `{ pub identifier: PublishStageIdentifier, pub plan_params: PublishStagePlanParams, pub input_forms: PublishStageInputForms }` carrying the fold-admitted member identifier, stage plan parameters, and declared input-slot form descriptors from [`crate::declaration`].
//!     Rationale: `PublishStageInput` is operation-partitioned so no single operation payload carries all 31 input-slot descriptors simultaneously; carrying the fold-admitted `Copy` `PublishStageInputForms` in `params` allows `call_publish_stage` to run `admit_composition` on receipt ahead of port dispatch and compare every carried `PublishInvocationEnvelope::Fresh` slot directly against `(plan_params, input_forms, output_forms)` without decoding payload bytes.
//!   - Pre-dispatch refusal mapping: every refusal returned by `call_publish_stage` ahead of `IPublishStagePort::invoke` constructs `PublishStageError` via `PublishStageError::from_pre_effect_refusal` from [`crate::error`] under `PublishStagePreEffectDisposition::ValueRefusal`, moves all caller-held single-use wrappers via `payload.into_unconsumed_single_use_inputs()` (yielding an empty vector on `PublishInvocationEnvelope::ResumeByKey`), and returns `Box::pin(std::future::ready(Err(error)))` without invoking the member port.
//! - Direct workspace `tracing` instrumentation of `call_publish_stage` (event and span target beneath `"publish_stage_port::call"`):
//!   - Span: the whole returned future runs inside one `"publish_stage_port.call"` `INFO` span attached by `tracing::Instrument::instrument`, so member lookup, receipt acceptance, slot verification, and `IPublishStagePort::invoke` run inside it, carrying `run_key` (lowercase hex of `payload.idempotency_key.correlation_id()`), `stage_id` (lowercase hex of `payload.idempotency_key.stage_identity_digest()`), `member_id` (`params.identifier.name()`), `operation`, `envelope_operation` (absent on `ResumeByKey`), `idempotency_scope`, and `issued_at_unix_millis`.
//!   - Outcome event: every exit branch emits one outcome event in that span repeating those fields with `duration_micros`; `INFO` on `Ok` with `outcome = "ok"`, `disposition = "ok"`, and `emitted_operation`; `WARN` on `Err` with `outcome = "err"`, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail`, `has_member_source`, and `unconsumed_single_use_count`.
//!   - `refusal_detail` is the `Display` of the `PublishStageRefusalDetail` (closed identifiers and form descriptors) on a refusal cause and the closed identifier `"none"` on a member-source cause; the member source's own `Display` text is never emitted.
//!   - `duration_micros` is elapsed time by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`; the reading feeds telemetry alone.
//!   - Setting event: `PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity`, the one composition refusal reporting a reached bound, emits a `WARN` event in the span with `setting = "declaration.max_closure_dependencies"` (the member declaration's capacity, itself bounded by `MAX_DEPENDENCY_CLOSURE_ENTRIES`), `declared_count`, and `declaration_max_count`. This entrypoint holds no deadline, retry, or lease of its own.
//! - Reusable producer-contract test runner behind `#[cfg(any(test, feature = "test-support"))]` (excluded from production binaries; zero `port_substitute`, zero concrete or adapter types; standalone four-slot signature returning a named two-arm `Result` inside a `Send` future):
//!   - Named return, future, and function-type aliases:
//!     - `pub type PublishStageProducerContractReturn = Result<PublishStageProducerContractSuccessReturn, PublishStageProducerContractErrorReturn>;`
//!     - `pub type PublishStageProducerContractFuture<'a> = Pin<Box<dyn Future<Output = PublishStageProducerContractReturn> + Send + 'a>>;`
//!     - `pub type RunPublishStageProducerContractFn = for<'a> fn(&'a PublishStageProducerContractDeps<'a>, PublishStageProducerContractParams, PublishStageProducerContractPayload) -> PublishStageProducerContractFuture<'a>;`
//!     - `pub fn run_publish_stage_producer_contract<'a>(deps: &'a PublishStageProducerContractDeps<'a>, params: PublishStageProducerContractParams, payload: PublishStageProducerContractPayload) -> PublishStageProducerContractFuture<'a>`
//!   - Runner inputs and outputs:
//!     - `PublishStageProducerContractDeps<'a>` (omits `Clone`, `Copy`, and production `Default`; custom metadata-only `Debug`): `{ pub call_deps: &'a PublishStageCallDeps, pub call_publish_stage: CallPublishStageFn }`.
//!     - `PublishStageProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default`): `{ pub identifier: PublishStageIdentifier }`.
//!     - `PublishStageProducerContractCase` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, zero production `Default`): `{ pub plan_params: PublishStagePlanParams, pub input_forms: PublishStageInputForms, pub payload: PublishStagePayload }`.
//!     - `PublishStageProducerContractPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, zero production `Default`): `{ pub cases: Vec<PublishStageProducerContractCase> }` (non-empty ordered case sequence built over `protocol-products` form-builder instances covering every accepted input form and combination of the member under test).
//!     - `PublishStageProducerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub verified_case_count: usize, pub verified_output_forms: Vec<PublishStageOutputForms> }` (ordered 1-to-1 with `payload.cases`).
//!     - `PublishStageProducerContractErrorReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free): enumerates `EmptyCaseList`, `MemberNotRegistered { identifier: PublishStageIdentifier }`, `CaseAdmissionRefused { case_index: usize, refusal: PublishStageCompositionRefusal }` (surfacing `Some(refusal)` via `std::error::Error::source`), `InvocationFailed { case_index: usize, operation: PublishStageOperationKind, disposition: PublishStageDisposition, refusal_detail: Option<PublishStageRefusalDetail>, has_member_source: bool }`, `OutputOperationMismatch { case_index: usize, expected_operation: PublishStageOperationKind, actual_operation: PublishStageOperationKind }`, and `OutputReceiptConformanceFailed { case_index: usize, slot: PublishStageOutputSlotRole, detail: String }`.
//! - Reusable consumer-contract test runner behind `#[cfg(any(test, feature = "test-support"))]` (excluded from production binaries; zero `port_substitute`, zero concrete or adapter types; standalone four-slot signature verifying accepted forms, unaccepted closed descriptor refusals, at-bound acceptance, outside-bound refusals, and malformed-encoding `ValueRefusal` with single-use move recovery):
//!   - Named return, future, and function-type aliases:
//!     - `pub type PublishStageConsumerContractReturn = Result<PublishStageConsumerContractSuccessReturn, PublishStageConsumerContractErrorReturn>;`
//!     - `pub type PublishStageConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = PublishStageConsumerContractReturn> + Send + 'a>>;`
//!     - `pub type RunPublishStageConsumerContractFn = for<'a> fn(&'a PublishStageConsumerContractDeps<'a>, PublishStageConsumerContractParams, PublishStageConsumerContractPayload) -> PublishStageConsumerContractFuture<'a>;`
//!     - `pub fn run_publish_stage_consumer_contract<'a>(deps: &'a PublishStageConsumerContractDeps<'a>, params: PublishStageConsumerContractParams, payload: PublishStageConsumerContractPayload) -> PublishStageConsumerContractFuture<'a>`
//!   - Closed section identifier `PublishStageConsumerContractCaseKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL: [Self; 5]` in strictly ascending derived `Ord` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`): enumerates `AcceptedForm` (`"accepted_form"`), `UnacceptedForm` (`"unaccepted_form"`), `AtDeclaredBound` (`"at_declared_bound"`), `OutsideDeclaredBound` (`"outside_declared_bound"`), and `MalformedEncoding` (`"malformed_encoding"`).
//!   - Runner inputs and outputs:
//!     - `PublishStageConsumerContractDeps<'a>` (omits `Clone`, `Copy`, and production `Default`; custom metadata-only `Debug`): `{ pub call_deps: &'a PublishStageCallDeps, pub call_publish_stage: CallPublishStageFn }`.
//!     - `PublishStageConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default`): `{ pub identifier: PublishStageIdentifier }`.
//!     - `PublishStageConsumerRefusalCase` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, zero production `Default`): `{ pub plan_params: PublishStagePlanParams, pub input_forms: PublishStageInputForms, pub payload: PublishStagePayload, pub expected_recovered_single_use_inputs: Option<Vec<PublishStageSingleUseInput>> }` (recording optional deterministically rebuilt single-use wrappers for exact constant-time content comparison alongside automatic pre-call `unconsumed_single_use_input_forms` preservation checking).
//!     - `PublishStageConsumerContractPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, zero production `Default`): `{ pub accepted_cases: Vec<PublishStageProducerContractCase>, pub unaccepted_form_cases: Vec<PublishStageConsumerRefusalCase>, pub at_bound_cases: Vec<PublishStageProducerContractCase>, pub outside_bound_cases: Vec<PublishStageConsumerRefusalCase>, pub malformed_encoding_cases: Vec<PublishStageConsumerRefusalCase> }` (each of the five sections required non-empty so no consumer-contract obligation is silently skipped).
//!     - `PublishStageConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`): `{ pub verified_accepted_count: usize, pub verified_unaccepted_refusal_count: usize, pub verified_at_bound_count: usize, pub verified_outside_bound_refusal_count: usize, pub verified_malformed_refusal_count: usize }`.
//!     - `PublishStageConsumerContractErrorReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free, `std::error::Error::source` returning `None`):
//!       enumerates `EmptyCaseSection { section: PublishStageConsumerContractCaseKind }`, `MemberNotRegistered { identifier: PublishStageIdentifier }`, `AcceptedCaseFailed { section: PublishStageConsumerContractCaseKind, case_index: usize, operation: PublishStageOperationKind, disposition: PublishStageDisposition, refusal_detail: Option<PublishStageRefusalDetail>, has_member_source: bool }`, and `AcceptedCaseOutputOperationMismatch { section: PublishStageConsumerContractCaseKind, case_index: usize, expected_operation: PublishStageOperationKind, actual_operation: PublishStageOperationKind }`.
//!       Also enumerates `ExpectedRefusalSucceeded { section: PublishStageConsumerContractCaseKind, case_index: usize, actual_operation: PublishStageOperationKind }`, `UnexpectedRefusalDisposition { section: PublishStageConsumerContractCaseKind, case_index: usize, actual_disposition: PublishStageDisposition }`, `UnconsumedSingleUseFormsMismatch { section: PublishStageConsumerContractCaseKind, case_index: usize, expected_forms: Vec<PublishStageSingleUseInputForm>, actual_forms: Vec<PublishStageSingleUseInputForm> }`, and `UnconsumedSingleUseContentMismatch { section: PublishStageConsumerContractCaseKind, case_index: usize, slot_index: usize, expected_form: PublishStageSingleUseInputForm }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` in `mock.rs`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`PublishStageCallParams`, `PublishStageMemberBinding` taking handed `BoxedPublishStagePort` ahead of `overrides`, `PublishStageCallDeps`, `PublishStageProducerContractDeps` taking handed `&'a PublishStageCallDeps` ahead of `overrides`, `PublishStageProducerContractParams`, `PublishStageProducerContractCase`, `PublishStageProducerContractPayload`, `PublishStageProducerContractSuccessReturn`, `PublishStageConsumerContractDeps` taking handed `&'a PublishStageCallDeps` ahead of `overrides`, `PublishStageConsumerContractParams`, `PublishStageConsumerRefusalCase`, `PublishStageConsumerContractPayload`, and `PublishStageConsumerContractSuccessReturn`).
//!   - Production-typed function mocks with identical signatures, zero extra arguments, zero option bags, and zero call-recording state: `mock_call_publish_stage` matching `CallPublishStageFn`, `mock_run_publish_stage_producer_contract` matching `RunPublishStageProducerContractFn`, and `mock_run_publish_stage_consumer_contract` matching `RunPublishStageConsumerContractFn`.
//!   - Zero enum builders on closed enums (`PublishStageConsumerContractCaseKind`, `PublishStageProducerContractErrorReturn`, `PublishStageConsumerContractErrorReturn`), zero `port_substitute`, and zero concrete or adapter fixture types.
//!
//! Branches (`call_publish_stage` — member lookup, receipt composition acceptance, and `ResumeByKey` dispatch):
//! Every branch under this heading emits its outcome event, and any setting event, inside `"publish_stage_port.call"` as the instrumentation contract states, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (target `"publish_stage_port::call"`, bounded `max_records`, zero local subscriber, lock, warm-up call, or harness).
//!
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` is `None`.
//!   Decision: refuses invocation of an unconstructed or unselected `PublishStageIdentifier` ahead of receipt acceptance and port dispatch without dropping caller-owned single-use wrappers (`PC-01`, `PC-02`, `CR-05`, `R10`).
//!   Dependency: `BTreeMap::get`, `PublishStagePayload::into_unconsumed_single_use_inputs`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns ready `PublishStageCallFuture<'a>` resolving to `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal`, `PublishStageFailedCapability::FamilyDispatch`, `PublishStageRecoveryAction::AlignPlanDeclarationAndRetry`, `PublishStageRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and all moved `unconsumed_single_use_inputs` (empty on `ResumeByKey`).
//! - `BRANCH-CALL-COMPOSITION-REFUSED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(binding)` and `(deps.admit_composition)(&binding.declaration, &params.plan_params, &params.input_forms)` returns `Err(refusal)`.
//!   Decision: translates every `PublishStageCompositionRefusal` variant exhaustively into its concrete-independent `PublishStagePreEffectRefusalDetail`, `PublishStageFailedCapability`, and `PublishStageRecoveryAction` ahead of port invocation (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Maps `LC-03` chain-namespace, pricing-tier, disclosure-mode, statement-form, and payment-asset refusals to `CatalogPolicyRefused` (`CatalogPolicyAdmission`, `SelectAdmittedCatalogPolicyOrChainPq`), `LI-01` content-terms refusals to `ContentTermsRejected` (`ContentTermsBinding`, `AttachCompliantContentTermsAndRetry`), and `CR-05` key-lineage, KDF-suite, and missing/unexpected publisher-seed presence refusals to `KeyDerivationPolicyRefused` (`PublisherKeyDerivation`, `VerifyPublisherDerivationSeedAndSuite`).
//!   Maps `PC-01` missing/unaccepted authority-proof refusals to `PublisherAuthorityRejected` (`PublisherAuthorityVerification`, `ObtainValidPublisherAuthorityProof`), non-initial PQ anchor refusals to `MissingDayOnePqKeyCommitment` (`MetadataAndSidecarRegistration`, `RegisterDayOnePqKeyCommitmentAndRetry`), `PC-02` escrow authority-proof and claim-voucher refusals to `EscrowPublisherRightsForbidden` (`EscrowClosureBootstrap`, `SubmitEscrowDeploymentWithoutPublisherRights`), and remaining slot, finality, collaborator, voucher-form, handshake, seed-length, and declaration refusals to `ReceiptFormRefusal` (`ReceiptValidation`, `AlignPlanDeclarationAndRetry`) naming the owning `PublishStageInputSlotRole`.
//!   Dependency: `deps.admit_composition`, `PublishStagePayload::into_unconsumed_single_use_inputs`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns ready `PublishStageCallFuture<'a>` resolving to `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal`, the mapped refusal detail, capability, and recovery action, and all moved `unconsumed_single_use_inputs` (empty on `ResumeByKey`), invoking zero `IPublishStagePort::invoke`; a `ClosureDependencyCountExceedsDeclarationCapacity` refusal also emits the `"declaration.max_closure_dependencies"` setting event.
//! - `BRANCH-CALL-DISPATCH-RESUME-BY-KEY@v2`: Condition: member is selected, `(deps.admit_composition)(&binding.declaration, &params.plan_params, &params.input_forms)` returns `Ok(_output_forms)`, and `payload.envelope` is `PublishInvocationEnvelope::ResumeByKey`.
//!   Decision: forwards `PublishStagePortParams { plan_params: params.plan_params }` and the key-only `payload` (carrying `ExecutionStageIdempotencyKey`, optional `FencingToken`, and zero caller-held single-use inputs because in-flight inputs reside in durable `idempotency-store-port` custody) directly to `binding.port.invoke` (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: `deps.admit_composition` and `IPublishStagePort::invoke`.
//!   Outcome: returns `PublishStageCallFuture<'a>` resolving directly to the member's `Ok(PublishStageOutput)` or `Err(PublishStageError)` unchanged, preserving opaque member error sources and failure dispositions.
//!
//! Branches (`call_publish_stage` — `Fresh` receipt-form verification and dispatch):
//! Every branch under this heading emits its outcome event inside `"publish_stage_port.call"` as the instrumentation contract states, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (target `"publish_stage_port::call"`, bounded `max_records`, zero local subscriber, lock, warm-up call, or harness).
//!
//! - `BRANCH-CALL-FRESH-OPERATION-MISMATCH@v2`: Condition: member is selected, `admit_composition` returns `Ok(_)`, `payload.envelope` is `PublishInvocationEnvelope::Fresh(input)`, and `input.operation() != params.plan_params.operation()`.
//!   Decision: refuses a `Fresh` payload whose operation variant disagrees with `params.plan_params.operation()` ahead of member invocation without consuming or dropping single-use wrappers (`PC-01`, `PC-02`, `CR-05`, `FF-09`, `R10`).
//!   Dependency: `PublishStageInput::operation`, `PublishStagePlanParams::operation`, `PublishStagePayload::into_unconsumed_single_use_inputs`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns ready `PublishStageCallFuture<'a>` resolving to `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal`, `PublishStageFailedCapability::ReceiptValidation`, `PublishStageRecoveryAction::AlignPlanDeclarationAndRetry`, `PublishStageRefusalDetail::ReceiptFormRefusal { expected_slot: PublishStageInputSlotRole::DeploymentAllocation }`, and all moved `unconsumed_single_use_inputs`.
//! - `BRANCH-CALL-FRESH-DERIVE-KEYS-SLOT-REFUSED@v2`: Condition: `admit_composition` returns `Ok(_)`, `payload.envelope` is `PublishInvocationEnvelope::Fresh(PublishStageInput::DerivePublisherKeys(derive))` matching `params.plan_params.operation()`, and any slot descriptor disagrees with `params.input_forms` (`Some(derive.publisher_derivation_seed.form_descriptor()) != input_forms.publisher_seed_form()`, `derive.plaintext_root.form() != input_forms.plaintext_root_form()`, `derive.compatibility_statement.form_descriptor() != input_forms.compatibility_statement_form()`, `derive.piece_geometry.form() != input_forms.piece_geometry_form()`, or any element in `derive.target_group_indices` has `form() != input_forms.group_index_form()`).
//!   Decision: refuses the mismatched `DerivePublisherKeysInput` slot from its non-secret form descriptor alone ahead of decoding and member invocation, naming `PublisherDerivationSecret`, `MerkleCommitments`, `CompatibilityStatement`, or `PieceGeometry` on `ReceiptFormRefusal` (`CR-05`, `PC-01`).
//!   Dependency: `SecretWrapper::form_descriptor`, `MerkleRootProduct::form`, `CompatibilityStatementProduct::form_descriptor`, `PieceGeometryProduct::form`, `GroupIndexProduct::form`, `PublishStagePayload::into_unconsumed_single_use_inputs`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns ready `PublishStageCallFuture<'a>` resolving to `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal`, `PublishStageFailedCapability::ReceiptValidation`, `PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite` (on `PublisherDerivationSecret`) or `AlignPlanDeclarationAndRetry` (on other slots), `PublishStageRefusalDetail::ReceiptFormRefusal { expected_slot }`, and all moved `unconsumed_single_use_inputs`.
//! - `BRANCH-CALL-FRESH-PUBLISH-DEPLOYMENT-SLOT-REFUSED@v2`: Condition: `admit_composition` returns `Ok(output_forms)`, `payload.envelope` is `PublishInvocationEnvelope::Fresh(PublishStageInput::PublishDeployment(pub_in))` matching `params.plan_params.operation()`, and any slot disagrees with `(params.plan_params, params.input_forms, output_forms)`:
//!   Catalog and authority mismatches: `pub_in.chain_id.namespace() != plan_params.chain_namespace()`, `pub_in.pricing.is_priced() != plan_params.catalog_pricing_tier().is_priced()`, or priced `payment_asset.form_descriptor()` differs from `input_forms.payment_asset_form()` (`CatalogPolicyRefused` under `CatalogPolicyAdmission` / `SelectAdmittedCatalogPolicyOrChainPq`); `Some(pub_in.authority_proof_class) != input_forms.authority_proof_class()` (`PublisherAuthorityRejected` under `PublisherAuthorityVerification` / `ObtainValidPublisherAuthorityProof`); or `pub_in.authority_pq_key_commitment.form_descriptor() != input_forms.pq_key_commitment_form()` (`MissingDayOnePqKeyCommitment` under `MetadataAndSidecarRegistration` / `RegisterDayOnePqKeyCommitmentAndRetry`).
//!   Terms and attestation mismatches: `pub_in.content_terms.form_descriptor() != input_forms.content_terms_form()` (`ContentTermsRejected` with `PolicyIncompatibleWithTier` under `ContentTermsBinding` / `AttachCompliantContentTermsAndRetry`); or `pub_in.upstream_attestation.presence() != input_forms.upstream_attestation_presence()` (`UpstreamAttestationRefused` under `ReceiptValidation` / `AlignPlanDeclarationAndRetry`).
//!   Remaining slot mismatches: any seed, claim-voucher, principal, DID-anchor, handshake-commitment, compatibility-statement, release-set, piece-geometry, IV counter-layout, Merkle-root, parameter-set, issuance-secret, sidecar-entry, encapsulated-key, piece-group-key, ciphertext/sidecar-locator (against `output_forms`), signed-intent, closure-entry count (against `plan_params.declared_closure_dependency_count()`), or closure `MerkleObjectRole::Plaintext` root disagrees (`ReceiptFormRefusal` naming the owning `PublishStageInputSlotRole`).
//!   Decision: refuses the mismatched `PublishDeploymentInput` slot ahead of decoding and member dispatch without dropping single-use wrappers (`PC-01`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: product `form` / `form_descriptor` / `namespace` / `counter_layout` / `is_priced` / `presence` accessors, `PublishStagePayload::into_unconsumed_single_use_inputs`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns ready `PublishStageCallFuture<'a>` resolving to `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal`, the mapped refusal detail, capability, and recovery action, and all moved `unconsumed_single_use_inputs` in exact slot order.
//! - `BRANCH-CALL-FRESH-BOOTSTRAP-CLOSURE-SLOT-REFUSED@v2`: Condition: `admit_composition` returns `Ok(output_forms)`, `payload.envelope` is `PublishInvocationEnvelope::Fresh(PublishStageInput::BootstrapDependencyClosure(boot_in))` matching `params.plan_params.operation()`, and any slot disagrees with `(params.plan_params, params.input_forms, output_forms)`:
//!   `boot_in.chain_id.namespace() != plan_params.chain_namespace()` (mapped to `CatalogPolicyRefused`); `boot_in.compatibility_statement.form_descriptor() != input_forms.compatibility_statement_form()` or `boot_in.release_compatibility_set.form_descriptor() != input_forms.release_set_form()` (`ReceiptFormRefusal { expected_slot: CompatibilityStatement }`); `boot_in.dependency_targets.len() != usize::from(plan_params.declared_closure_dependency_count())` or a `Present` target's `dependency_plaintext_root.form().role() != MerkleObjectRole::Plaintext` (`ReceiptFormRefusal { expected_slot: DependencyClosurePlan }`); or an `AbsentEscrow` target disagrees on `escrow_content_terms` (`ContentTermsRejected`), `upstream_attestation.presence()` (`UpstreamAttestationRefused`), Merkle roots (`MerkleCommitments`), geometry/IV (`PieceGeometry`), parameter-set/sidecar-entries (`CredentialAndSidecar`), or locators/signed-intent (`SignedIntentAndLocators`).
//!   Decision: refuses the mismatched `BootstrapDependencyClosureInput` slot ahead of decoding and member dispatch, preserving every absent-escrow single-use allocation and signed intent by move (`FF-09`, `PC-02`, `CR-05`, `LC-03`, `LI-01`).
//!   Dependency: product form/namespace/layout/presence accessors, `PublishStagePayload::into_unconsumed_single_use_inputs`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns ready `PublishStageCallFuture<'a>` resolving to `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal`, the mapped refusal detail, capability, and recovery action, and all moved `unconsumed_single_use_inputs` in caller topological order.
//! - `BRANCH-CALL-FRESH-SET-PRICING-AND-MINT-SLOT-REFUSED@v2`: Condition: `admit_composition` returns `Ok(_)`, `payload.envelope` is `PublishInvocationEnvelope::Fresh(PublishStageInput::SetDynamicPricingAndMint(mint_in))` matching `params.plan_params.operation()`, and any slot disagrees with `(params.plan_params, params.input_forms)`:
//!   Catalog, terms, and PQ-anchor mismatches: `mint_in.chain_id.namespace() != plan_params.chain_namespace()`, `mint_in.pricing.is_priced() != plan_params.catalog_pricing_tier().is_priced()`, or priced `payment_asset.form_descriptor()` differs from `input_forms.payment_asset_form()` (`CatalogPolicyRefused`); `mint_in.content_terms.form_descriptor() != input_forms.content_terms_form()` (`ContentTermsRejected`); or `mint_in.recipient_pq_key_commitment.form_descriptor() != input_forms.pq_key_commitment_form()` (`MissingDayOnePqKeyCommitment`).
//!   Remaining slot mismatches: `authority_principal`, `recipient_principal`, `entitlement_id`, `interval_index` (refusing `IntervalIndexFormDescriptor::PostGenesisPositive` on mint issuance while admitting `GenesisZero` and `UnconstrainedU64`), `compatibility_statement`, `parameter_set`, `issuance_secret`, `recipient_envelope_public_key`, `recipient_pop_statement`, `wrap_coins.form_descriptor().envelope_form()`, or `signed_intent` disagrees (`ReceiptFormRefusal` naming `DeploymentAllocation`, `CompatibilityStatement`, `CredentialAndSidecar`, `EnvelopeAndDelivery`, or `SignedIntentAndLocators`).
//!   Decision: refuses the mismatched `SetDynamicPricingAndMintInput` slot ahead of decoding and member dispatch, preserving single-use `issuance_secret`, `wrap_coins`, and `signed_intent` by move (`R10`, `LC-03`, `LI-01`, `PC-01`).
//!   Dependency: product form/namespace/pricing accessors, `PublishStagePayload::into_unconsumed_single_use_inputs`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns ready `PublishStageCallFuture<'a>` resolving to `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal`, the mapped refusal detail, capability, and recovery action, and all moved `unconsumed_single_use_inputs` in exact slot order.
//! - `BRANCH-CALL-DISPATCH-FRESH@v2`: Condition: member is selected, `admit_composition` returns `Ok(output_forms)`, `payload.envelope` is `PublishInvocationEnvelope::Fresh(input)`, `input.operation() == params.plan_params.operation()`, and all operation-aligned slot descriptors, chain namespace, pricing tier alignment, attestation presence, and closure-entry count match `(params.plan_params, params.input_forms, output_forms)`.
//!   Decision: forwards `PublishStagePortParams { plan_params: params.plan_params }` and `payload` (moving all single-use inputs intact with zero copy and zero early consumption) directly to `binding.port.invoke` (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: `deps.admit_composition` and `IPublishStagePort::invoke`.
//!   Outcome: returns `PublishStageCallFuture<'a>` resolving directly to the member's `Ok(PublishStageOutput)` or `Err(PublishStageError)` unchanged, preserving opaque member error sources, failure dispositions, and any pre-effect recovered single-use inputs.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `PublishStageConsumerContractCaseKind` `Ord`/`ALL`/`name` and contract-error `Display`/`Error::source`):
//! - `BRANCH-CONTRACT-CASE-KIND-ORDER-AND-SPELLING`: Condition: `PublishStageConsumerContractCaseKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, or any variant is queried via `name(self)`.
//!   Decision: derived `Ord` ranks all five section identifiers in strictly ascending `ALL` order (`AcceptedForm`, `UnacceptedForm`, `AtDeclaredBound`, `OutsideDeclaredBound`, `MalformedEncoding`) and exhaustive `match` projects each variant onto its distinct canonical snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` returns the exact static spelling.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any `PublishStageProducerContractErrorReturn` or `PublishStageConsumerContractErrorReturn` variant is formatted via `Display::fmt` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders secret-free diagnostic text from closed identifier spellings, case indices, and non-secret form descriptors alone; `Error::source` returns `Some(refusal)` solely on `PublishStageProducerContractErrorReturn::CaseAdmissionRefused { refusal, .. }` and `None` on all remaining variants.
//!   Dependency: identifier `name` accessors, `PublishStageCompositionRefusal::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and preserves upstream `PublishStageCompositionRefusal` source chaining.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_publish_stage_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-EMPTY-CASES`: Condition: `payload.cases.is_empty()`.
//!   Decision: refuses an empty producer-contract suite so a zero-case run never reports vacuous conformance (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: none.
//!   Outcome: returns ready future resolving to `Err(PublishStageProducerContractErrorReturn::EmptyCaseList)`.
//! - `BRANCH-PRODUCER-CONTRACT-MEMBER-NOT-REGISTERED`: Condition: `!payload.cases.is_empty()` and `deps.call_deps.members.get(&params.identifier)` is `None`.
//!   Decision: refuses execution when the target `PublishStageIdentifier` binding is absent from `deps.call_deps.members`.
//!   Dependency: `BTreeMap::get`.
//!   Outcome: returns ready future resolving to `Err(PublishStageProducerContractErrorReturn::MemberNotRegistered { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-ADMISSION-REFUSED`: Condition: member is registered and `(deps.call_deps.admit_composition)(&binding.declaration, &case.plan_params, &case.input_forms)` returns `Err(refusal)` at `case_index`.
//!   Decision: fails the producer contract immediately when a supplied accepted producer case fails pre-run acceptance against the member's `PublishStageMemberDeclaration`.
//!   Dependency: `deps.call_deps.admit_composition`.
//!   Outcome: resolves to `Err(PublishStageProducerContractErrorReturn::CaseAdmissionRefused { case_index, refusal })`.
//! - `BRANCH-PRODUCER-CONTRACT-INVOCATION-FAILED`: Condition: `admit_composition` returns `Ok(expected_output_forms)` at `case_index` and `(deps.call_publish_stage)(deps.call_deps, call_params, case.payload).await` returns `Err(error)`.
//!   Decision: fails the producer contract on any runtime error for a valid accepted input case, recording only secret-free error metadata (`operation`, `disposition`, `refusal_detail.cloned()`, `has_member_source`).
//!   Dependency: `deps.call_publish_stage` and `PublishStageError` accessors.
//!   Outcome: resolves to `Err(PublishStageProducerContractErrorReturn::InvocationFailed { case_index, operation, disposition, refusal_detail, has_member_source })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-OPERATION-MISMATCH`: Condition: `call_publish_stage` returns `Ok(output)` at `case_index` and `output.operation() != case.plan_params.operation()`.
//!   Decision: fails the producer contract when the member emits an output variant belonging to a different `PublishStageOperationKind`.
//!   Dependency: `PublishStageOutput::operation` and `PublishStagePlanParams::operation`.
//!   Outcome: resolves to `Err(PublishStageProducerContractErrorReturn::OutputOperationMismatch { case_index, expected_operation, actual_operation })`.
//! - `BRANCH-PRODUCER-CONTRACT-RECEIPT-CONFORMANCE-FAILED`: Condition: `output.operation() == case.plan_params.operation()` at `case_index`, and any emitted boundary product fails its owning `protocol-products` receipt-decoder conformance check against `(case.plan_params, expected_output_forms)` or `settlement_outcome_envelope.record_version() != expected_output_forms.outcome_record_version()`:
//!   on `DerivePublisherKeys`, checks `deployment_id`, `parameter_set`, `issuance_secret`, and each `derived_group_keys` entry (`group_index`, `capsule`, `encapsulated_key`, `piece_group_key`, `wrapped_piece_group_key`, `sidecar_entry`, and optional `wrap_coins`);
//!   on `PublishDeployment`, checks `deployment_hash_card` (passing `admitted_release_set: Some(&release_compatibility_set)` captured from `Fresh` input or `None` on `ResumeByKey`), every `registered_sidecar_entries` entry, every `seeded_ciphertext_locators` entry, every `seeded_sidecar_locators` entry, and every `closure_summary.bootstrapped_escrow_deployment_ids` entry;
//!   on `BootstrapDependencyClosure`, checks `parent_deployment_id`, every `verified_present_deployments` entry, every `bootstrapped_escrow_hash_cards` entry (passing captured `admitted_release_set` when `Fresh`), every `seeded_ciphertext_locators` entry, and every `seeded_sidecar_locators` entry;
//!   on `SetDynamicPricingAndMint`, checks `deployment_id`, `entitlement_id`, `interval_index` (refusing `PostGenesisPositive`), `recipient_envelope`, `delivery_statement`, and `delivery_proof` (with `expected_statement: Some(&out.delivery_statement)`).
//!   Decision: proves every emitted output passes its owning product package's `decode_receipt` conformance check for the computed `PublishStageOutputForms` (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: `decode_receipt` receipt decoders across `protocol-products` and `SettlementOutcomeEnvelope::record_version`.
//!   Outcome: resolves to `Err(PublishStageProducerContractErrorReturn::OutputReceiptConformanceFailed { case_index, slot, detail })` naming the failing `PublishStageOutputSlotRole` and secret-free error summary.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-CASES-VERIFIED`: Condition: every case in `payload.cases` passes `admit_composition`, succeeds through `call_publish_stage`, matches `plan_params.operation()`, and passes every owning product receipt-decoder conformance check against its computed `PublishStageOutputForms`.
//!   Decision: records the verified case count and ordered `PublishStageOutputForms` sequence.
//!   Dependency: `deps.call_deps.admit_composition`, `deps.call_publish_stage`, and `protocol-products` receipt decoders.
//!   Outcome: resolves to `Ok(PublishStageProducerContractSuccessReturn { verified_case_count, verified_output_forms })`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_publish_stage_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-EMPTY-SECTION`: Condition: any of `payload.accepted_cases`, `payload.unaccepted_form_cases`, `payload.at_bound_cases`, `payload.outside_bound_cases`, or `payload.malformed_encoding_cases` is empty (checked in `PublishStageConsumerContractCaseKind::ALL` ascending order).
//!   Decision: refuses any omitted consumer-contract obligation section so no concrete skips accepted-form, unaccepted-form, at-bound, outside-bound, or malformed-encoding verification (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: none.
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::EmptyCaseSection { section })`.
//! - `BRANCH-CONSUMER-CONTRACT-MEMBER-NOT-REGISTERED`: Condition: all five sections are non-empty and `deps.call_deps.members.get(&params.identifier)` is `None`.
//!   Decision: refuses execution when the target `PublishStageIdentifier` binding is absent from `deps.call_deps.members`.
//!   Dependency: `BTreeMap::get`.
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::MemberNotRegistered { identifier: params.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILED`: Condition: in `AcceptedForm` (`payload.accepted_cases`) or `AtDeclaredBound` (`payload.at_bound_cases`) at `case_index`, `(deps.call_publish_stage)(deps.call_deps, call_params, case.payload).await` returns `Err(error)`.
//!   Decision: fails the consumer contract when an accepted form combination or at-bound input is refused.
//!   Dependency: `deps.call_publish_stage` and `PublishStageError` accessors.
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::AcceptedCaseFailed { section, case_index, operation, disposition, refusal_detail, has_member_source })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-OUTPUT-OPERATION-MISMATCH`: Condition: in `AcceptedForm` or `AtDeclaredBound` at `case_index`, `call_publish_stage` returns `Ok(output)` with `output.operation() != case.plan_params.operation()`.
//!   Decision: fails the consumer contract when an accepted or at-bound invocation emits an output for the wrong `PublishStageOperationKind`.
//!   Dependency: `PublishStageOutput::operation` and `PublishStagePlanParams::operation`.
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::AcceptedCaseOutputOperationMismatch { section, case_index, expected_operation, actual_operation })`.
//! - `BRANCH-CONSUMER-CONTRACT-EXPECTED-REFUSAL-SUCCEEDED`: Condition: in `UnacceptedForm` (`payload.unaccepted_form_cases`), `OutsideDeclaredBound` (`payload.outside_bound_cases`), or `MalformedEncoding` (`payload.malformed_encoding_cases`) at `case_index`, `call_publish_stage` returns `Ok(output)`.
//!   Decision: fails the consumer contract when an unaccepted closed descriptor, outside-bound parameter, or malformed encoding under an accepted descriptor is not refused (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
//!   Dependency: `deps.call_publish_stage` and `PublishStageOutput::operation`.
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::ExpectedRefusalSucceeded { section, case_index, actual_operation })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNEXPECTED-REFUSAL-DISPOSITION`: Condition: in `UnacceptedForm`, `OutsideDeclaredBound`, or `MalformedEncoding` at `case_index`, `call_publish_stage` returns `Err(error)` whose `error.disposition() != PublishStageDisposition::ValueRefusal`.
//!   Decision: fails the consumer contract when a refused form, out-of-bound input, or malformed encoding yields any disposition other than `PublishStageDisposition::ValueRefusal`.
//!   Dependency: `PublishStageError::disposition`.
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::UnexpectedRefusalDisposition { section, case_index, actual_disposition })`.
//! - `BRANCH-CONSUMER-CONTRACT-SINGLE-USE-FORMS-MISMATCH`: Condition: in `UnacceptedForm`, `OutsideDeclaredBound`, or `MalformedEncoding` at `case_index`, `call_publish_stage` returns `Err(error)` with `PublishStageDisposition::ValueRefusal`, and `error.unconsumed_single_use_input_forms() != expected_forms` (where `expected_forms` was captured via `case.payload.unconsumed_single_use_input_forms()` before the call), or `case.expected_recovered_single_use_inputs` is `Some(expected_inputs)` whose form vector differs from `error.unconsumed_single_use_input_forms()`.
//!   Decision: fails the consumer contract when any unconsumed single-use publisher issuance, deployment-allocation, key, wrap-coin, intent, or voucher wrapper is dropped, duplicated, or reordered on `ValueRefusal` (`PC-01`, `PC-02`, `PC-03`, `CR-05`, `R10`).
//!   Dependency: `PublishStagePayload::unconsumed_single_use_input_forms` and `PublishStageError::unconsumed_single_use_input_forms`.
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::UnconsumedSingleUseFormsMismatch { section, case_index, expected_forms, actual_forms })`.
//! - `BRANCH-CONSUMER-CONTRACT-SINGLE-USE-CONTENT-MISMATCH`: Condition: single-use forms match on a `ValueRefusal` at `case_index`, `case.expected_recovered_single_use_inputs` is `Some(expected_inputs)`, and comparing `error.into_unconsumed_single_use_inputs()` pairwise against `expected_inputs` (delegating to `subtle::ConstantTimeEq` under `test-support`) finds a mismatch at `slot_index`.
//!   Decision: fails the consumer contract when any moved single-use wrapper returned inside `PublishStageError` was altered rather than preserved unchanged (`PC-01`, `PC-02`, `PC-03`, `CR-05`).
//!   Dependency: `PublishStageError::into_unconsumed_single_use_inputs` and `PublishStageSingleUseInput` `PartialEq` (`subtle::ConstantTimeEq`).
//!   Outcome: resolves to `Err(PublishStageConsumerContractErrorReturn::UnconsumedSingleUseContentMismatch { section, case_index, slot_index, expected_form })`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-SECTIONS-VERIFIED`: Condition: all five sections succeed (`AcceptedForm` and `AtDeclaredBound` return matching `Ok(output)`; `UnacceptedForm`, `OutsideDeclaredBound`, and `MalformedEncoding` return `Err(PublishStageError)` with `PublishStageDisposition::ValueRefusal` and intact single-use move recovery).
//!   Decision: aggregates the verified case count across all five consumer-contract sections.
//!   Dependency: `deps.call_publish_stage`, `PublishStageError::disposition`, `PublishStageError::unconsumed_single_use_input_forms`, and `PublishStageError::into_unconsumed_single_use_inputs`.
//!   Outcome: resolves to `Ok(PublishStageConsumerContractSuccessReturn { verified_accepted_count, verified_unaccepted_refusal_count, verified_at_bound_count, verified_outside_bound_refusal_count, verified_malformed_refusal_count })`.

mod call_methods;
mod call_refusal_map;
mod call_slot_checks;
mod call_telemetry;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_errors;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer_verify;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_closure_and_mint_refusals;
#[cfg(test)]
mod test_call_composition_refusals;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_mint_slot_refusals;
#[cfg(test)]
mod test_call_publish_slot_refusals;
#[cfg(test)]
mod test_call_slot_refusals;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_producer_contract_verification;

pub use call_methods::call_publish_stage;
#[cfg(any(test, feature = "test-support"))]
pub use contract_consumer::run_publish_stage_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use contract_producer::run_publish_stage_producer_contract;
pub use interface::{
    CallPublishStageFn, PublishStageCallDeps, PublishStageCallParams, PublishStageMemberBinding,
};
#[cfg(any(test, feature = "test-support"))]
pub use interface_contract::{
    PublishStageConsumerContractCaseKind, PublishStageConsumerContractDeps,
    PublishStageConsumerContractErrorReturn, PublishStageConsumerContractFuture,
    PublishStageConsumerContractParams, PublishStageConsumerContractPayload,
    PublishStageConsumerContractReturn, PublishStageConsumerContractSuccessReturn,
    PublishStageConsumerRefusalCase, PublishStageProducerContractCase,
    PublishStageProducerContractDeps, PublishStageProducerContractErrorReturn,
    PublishStageProducerContractFuture, PublishStageProducerContractParams,
    PublishStageProducerContractPayload, PublishStageProducerContractReturn,
    PublishStageProducerContractSuccessReturn, RunPublishStageConsumerContractFn,
    RunPublishStageProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    PublishStageCallDepsOverrides, PublishStageCallParamsOverrides,
    PublishStageConsumerContractDepsOverrides, PublishStageConsumerContractParamsOverrides,
    PublishStageConsumerContractPayloadOverrides,
    PublishStageConsumerContractSuccessReturnOverrides, PublishStageConsumerRefusalCaseOverrides,
    PublishStageMemberBindingOverrides, PublishStageProducerContractCaseOverrides,
    PublishStageProducerContractDepsOverrides, PublishStageProducerContractParamsOverrides,
    PublishStageProducerContractPayloadOverrides,
    PublishStageProducerContractSuccessReturnOverrides, build_publish_stage_call_deps,
    build_publish_stage_call_params, build_publish_stage_consumer_contract_deps,
    build_publish_stage_consumer_contract_params, build_publish_stage_consumer_contract_payload,
    build_publish_stage_consumer_contract_success_return,
    build_publish_stage_consumer_refusal_case, build_publish_stage_member_binding,
    build_publish_stage_producer_contract_case, build_publish_stage_producer_contract_deps,
    build_publish_stage_producer_contract_params, build_publish_stage_producer_contract_payload,
    build_publish_stage_producer_contract_success_return, mock_call_publish_stage,
    mock_run_publish_stage_consumer_contract, mock_run_publish_stage_producer_contract,
};
