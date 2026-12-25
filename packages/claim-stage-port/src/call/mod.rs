//! Single `claim-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes, receipt-form and plan-parity prechecks ahead of dispatch, by-move single-use input recovery on every pre-dispatch refusal, structured `tracing` telemetry, and `test-support` producer and consumer contract runners (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This family-call folder is the sole invocation entrypoint into `claim-stage-port`, isolating `plan-orchestrator` and inner-call consumers from concrete stage implementations (`concrete-claim-stage`) with zero concrete, adapter, vendor, `idempotency-store-port`, or process-boundary dependencies and zero `port_substitute` export (`claim-stage-port` is an in-process application stage family).
//! Callers supply `ClaimStageCallDeps` (a `BTreeMap<ClaimStageIdentifier, Arc<dyn IClaimStagePort>>` of dynamically dispatchable member ports plus the `AdmitClaimStageCompositionFn` receipt-acceptance function from [`crate::acceptance`]), `ClaimStageCallParams` (selected `ClaimStageIdentifier`, admitted `ClaimStageMemberDeclaration`, and `ClaimStageAcceptancePlanParams`), and move-only `ClaimStageCallPayload` (`= ClaimStagePayload` from [`crate::port`]), receiving `ClaimStageCallFuture<'a>` resolving directly to `ClaimStagePortReturn` (`Result<ClaimStageOutput, ClaimStageError>`) with zero per-function return wrapper.
//! Every pre-dispatch refusal validates member-declaration ownership, selected-member presence, idempotency-key execution-scope parity, operation parity, bounded claim-set record and successor live-set sidecar counts, and closed-form receipt acceptance (on `Fresh`) or plan-level finality, collaborator, handover-readiness, release-namespace, and successor sidecar-count parity (on `ResumeByKey`) ahead of `IClaimStagePort::invoke`, returning every moved single-use wrapper (`ClaimVoucherProduct`, `SignedIntentProduct`, `IssuanceSecretProduct`, `SingleUseDeploymentId`, `SingleUsePieceGroupKeyProduct`, `SingleUseCredentialProduct`, `ReissueWitnessProduct`, `WrapCoinsProduct`) intact inside `ClaimStageError` (`crate::error`) without decoding payloads or leaking raw secret bytes.
//! Every call runs inside a direct `tracing` span carrying non-secret run-key metadata (`correlation_id`, `stage_identity_digest`, `execution_scope`), stage operation identifier (`operation.name()`), member identifier (`identifier.name()`), chain namespace, finality mode, and envelope kind (`"fresh"` or `"resume_by_key"`), and emits a structured `tracing` outcome event carrying elapsed duration and, on error, `disposition.name()`, `failed_capability.name()`, `recovery_action.name()`, refusal-detail kind (or `<opaque_member_source>`), and `ClaimStageUnconsumedInputForm` with zero secret bytes and zero wall-clock reads (`SystemTime::now` absent).
//! The outcome event's duration, `elapsed_micros`, is the call's elapsed time by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`; that read is the only operating-system clock read in this folder.
//! `refusal_detail` is `ClaimStageError::refusal_detail_label` from [`crate::error`], which the outcome events and `ClaimStageContractViolation`'s `Display` both call, so a member-source error renders `"<opaque_member_source>"` and the source's own `Display` text is never emitted.
//! `call_claim_stage` sets no deadline, retry, or lease, and governs two bounds, each reported by a `ClaimStageError` carrying `ClaimStageRefusalDetail::ReceiptFormRefusal` and emitted as `"claim_stage_call_bound_refused"` naming `governing_bound`: `"max_claim_set_records"` (ceiling `MAX_CLAIM_SET_RECORD_COUNT`, `expected_slot` `Input(EscrowHashCard)`) and `"live_parameter_set_count"` (ceiling `MAX_LIVE_PARAMETER_SETS_PER_ASSET`, `expected_slot` `Input(SidecarBundle)`).
//! No other refusal that `call_claim_stage` raises, and no member family refusal detail, reports a reached bound or a lapsed lease; `ClaimStageContractViolation::CaseCountExceedsBound` (`MAX_CONTRACT_CASES`) is a `test-support` contract-runner refusal returned ahead of every case and emits no event.
//! `#[cfg(test)]` verification of `"claim_stage_call"` spans, outcome events, and `"claim_stage_call_bound_refused"` setting-named events (`governing_bound` `"max_claim_set_records"` / `"live_parameter_set_count"`) runs exclusively through `telemetry_capture::capture::arm` (target `"claim_stage_port::call"`, bounded `max_records`), with zero local subscriber or harness.
//! No production type in this folder implements `Default`.
//!
//! Requirements:
//! - `PC-03@v2`
//! - `PC-04@v2`
//! - `PC-05@v2`
//! - `PC-06@v2`
//! - `PC-07@v2`
//! - `CD-06@v2`
//! - `LC-09@v2`
//! - `X33@v2`
//!
//! Architectural surface — family call deps, params, payload alias, entrypoint, and total refusal-slot mapper:
//! - Collaborator container `ClaimStageCallDeps` (`Clone`, `Send + Sync + 'static`, manual secret-free and concrete-free `Debug` rendering only `ClaimStageIdentifier` keys and `"<admit_claim_stage_composition>"`, zero production `Default`):
//!   - `pub members: BTreeMap<ClaimStageIdentifier, Arc<dyn IClaimStagePort>>` (dynamically dispatchable member port handles keyed by closed `ClaimStageIdentifier` from [`crate::declaration`] and [`crate::port`]; using `Arc<dyn IClaimStagePort>` lets the composition root share one constructed member instance between `claim-stage-port/call` and `claim-stage-port/reconcile` while borrowing `&'a ClaimStageCallDeps` across concurrent stage futures).
//!   - `pub admit_composition: AdmitClaimStageCompositionFn` (injected receipt-acceptance function pointer from [`crate::acceptance`], bound to `admit_claim_stage_composition` in production and replaceable with `mock_admit_claim_stage_composition` in unit tests).
//!   - Rationale: `ClaimStageMemberDeclaration` is scoped per `(ClaimStageIdentifier, ClaimStageOperation)` rather than per `ClaimStageIdentifier` alone because `ClaimStageIdentifier::EscrowClaim` serves all five claim-stage operations, so member declarations ride per stage in `ClaimStageCallParams` rather than a single-value map on `ClaimStageCallDeps`.
//! - Call parameters and payload alias:
//!   - `ClaimStageCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`):
//!     `{ pub identifier: ClaimStageIdentifier, pub member_declaration: ClaimStageMemberDeclaration, pub acceptance_plan_params: ClaimStageAcceptancePlanParams }` pairing the selected member identifier from [`crate::declaration`] with the fold-admitted `ClaimStageMemberDeclaration` and `ClaimStageAcceptancePlanParams` (carrying `ClaimStagePlanParameters`, `ReleaseCompatibilitySetFormDescriptor`, `wired_inner_capabilities`, `ClaimStageFinalityOrderingContext`, and `declared_sidecar_count`) from [`crate::acceptance`].
//!   - `pub type ClaimStageCallPayload = ClaimStagePayload;` aliasing the validated move-only `ClaimStagePayload` (`ExecutionStageIdempotencyKey` + `ClaimStageInvocationEnvelope::{Fresh, ResumeByKey}`) from [`crate::port`] so zero duplicate payload wrapper exists.
//! - Primary family call entrypoint and named signature alias (exact 3-arity `(deps, params, payload)` returning `ClaimStageCallFuture<'a>` resolving directly to `ClaimStagePortReturn = Result<ClaimStageOutput, ClaimStageError>` with zero per-function return wrapper):
//!   - `pub type ClaimStageCallFn = for<'a> fn(&'a ClaimStageCallDeps, ClaimStageCallParams, ClaimStageCallPayload) -> ClaimStageCallFuture<'a>;`
//!   - `pub fn call_claim_stage<'a>(deps: &'a ClaimStageCallDeps, params: ClaimStageCallParams, payload: ClaimStageCallPayload) -> ClaimStageCallFuture<'a>`
//! - Total deterministic receipt-refusal slot projection helper:
//!   - `pub fn slot_for_composition_refusal(refusal: &ClaimStageCompositionRefusal) -> ClaimStageSlot` mapping every variant of `ClaimStageCompositionRefusal` from [`crate::acceptance`] exhaustively to its exact `ClaimStageSlot` (`Input(ClaimStageInputSlot)` or `Output(ClaimStageOutputSlot)` from [`crate::error`]) without wildcard fallbacks or free-form strings so pre-dispatch `ReceiptFormRefusal` errors always pinpoint the offending slot.
//!
//! Architectural surface — behind `#[cfg(any(test, feature = "test-support"))]` (builders, production-typed function mock, and reusable producer/consumer contract runners; zero `port_substitute`):
//! - Bounded contract-suite case cap:
//!   - `MAX_CONTRACT_CASES` (`256_usize`), bounding producer and consumer contract-runner input vectors to guarantee deterministic bounded test execution across all five claim-stage operations and both `Base` and `Chain_PQ` suites.
//! - Closed contract-section identifier `ClaimStageContractSection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across variants):
//!   - Variants: `Producer`, `AcceptedConsumer`, `FormAndBoundRefusal`, `MalformedValueRefusal` (spellings `"producer"`, `"accepted_consumer"`, `"form_and_bound_refusal"`, `"malformed_value_refusal"`; wire codes `1_u8..=4_u8`, reserving `0_u8` outside `ALL`).
//!   - Exposes `ALL: [Self; 4]` in strictly ascending derived `Ord` and nonzero `wire_code` order, `const fn name(self) -> &'static str`, and `const fn wire_code(self) -> u8`.
//! - Reusable contract-runner types (zero production `Default`, zero concrete or vendor types, zero raw secret bytes in diagnostics):
//!   - `ClaimStageProducerContractCase` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`):
//!     `{ pub label: String, pub call_params: ClaimStageCallParams, pub payload: ClaimStageCallPayload }`.
//!   - `ClaimStageProducerContractParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`):
//!     `{ pub cases: Vec<ClaimStageProducerContractCase> }` (`1..=MAX_CONTRACT_CASES`).
//!   - `ClaimStageProducerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     `{ pub executed_case_count: usize, pub fresh_output_count: usize, pub resume_output_count: usize, pub resume_settled_or_in_flight_refusal_count: usize, pub verified_operations: BTreeSet<ClaimStageOperation> }`.
//!   - `ClaimStageConsumerAcceptedCase` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`):
//!     `{ pub label: String, pub call_params: ClaimStageCallParams, pub payload: ClaimStageCallPayload }`.
//!   - `ClaimStageConsumerRefusalCase` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`):
//!     `{ pub label: String, pub call_params: ClaimStageCallParams, pub payload: ClaimStageCallPayload, pub expected_refusal_detail: Option<ClaimStageRefusalDetail> }`.
//!   - `ClaimStageConsumerContractParams` (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`):
//!     `{ pub accepted_cases: Vec<ClaimStageConsumerAcceptedCase>, pub unaccepted_form_and_bound_refusal_cases: Vec<ClaimStageConsumerRefusalCase>, pub malformed_value_refusal_cases: Vec<ClaimStageConsumerRefusalCase> }` (each section `1..=MAX_CONTRACT_CASES`).
//!   - `ClaimStageConsumerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     `{ pub accepted_case_count: usize, pub unaccepted_form_and_bound_refusal_count: usize, pub malformed_value_refusal_count: usize, pub recovered_single_use_wrapper_count: usize, pub verified_operations: BTreeSet<ClaimStageOperation> }`.
//!   - Secret-free, concrete-independent contract violation error `ClaimStageContractViolation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error` with `source()` returning `None`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero shared prefix or suffix across variants):
//!     - `EmptyCaseList { section: ClaimStageContractSection }`,
//!     - `CaseCountExceedsBound { section: ClaimStageContractSection, actual_count: usize, max_count: usize }`,
//!     - `FreshAcceptancePrecheckFailed { case_label: String, refusal: ClaimStageCompositionRefusal }`,
//!     - `UnexpectedError { case_label: String, disposition: ClaimStageDisposition, failed_capability: ClaimStageFailedCapability, refusal_detail: Option<ClaimStageRefusalDetail> }`,
//!     - `OutputOperationMismatch { case_label: String, expected_operation: ClaimStageOperation, actual_operation: ClaimStageOperation }`,
//!     - `OutputSlotFormsMismatch { case_label: String, expected_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor>, actual_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor> }`,
//!     - `UndeclaredResumeOutput { case_label: String, operation: ClaimStageOperation, actual_slots: BTreeMap<ClaimStageOutputSlot, ClaimStageOutputFormDescriptor> }`,
//!     - `ResumeReturnedUnconsumedInputs { case_label: String, disposition: ClaimStageDisposition, actual_form: ClaimStageUnconsumedInputForm }`,
//!     - `UnexpectedSuccess { case_label: String, operation: ClaimStageOperation }`,
//!     - `WrongRefusalDisposition { case_label: String, expected_disposition: ClaimStageDisposition, actual_disposition: ClaimStageDisposition }`,
//!     - `WrongRefusalDetail { case_label: String, expected_detail: ClaimStageRefusalDetail, actual_detail: Option<ClaimStageRefusalDetail> }`,
//!     - `UnconsumedInputsMismatch { case_label: String, expected_form: ClaimStageUnconsumedInputForm, actual_form: ClaimStageUnconsumedInputForm }`.
//! - Reusable contract runner entrypoints and named future/return aliases (runtime-agnostic `Send` futures requiring zero executor crate dependency in `claim-stage-port`):
//!   - `pub type ClaimStageProducerContractReturn = Result<ClaimStageProducerContractReport, ClaimStageContractViolation>;`
//!   - `pub type ClaimStageProducerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ClaimStageProducerContractReturn> + Send + 'a>>;`
//!   - `pub fn run_claim_stage_producer_contract<'a>(deps: &'a ClaimStageCallDeps, params: ClaimStageProducerContractParams) -> ClaimStageProducerContractFuture<'a>`
//!   - `pub type ClaimStageConsumerContractReturn = Result<ClaimStageConsumerContractReport, ClaimStageContractViolation>;`
//!   - `pub type ClaimStageConsumerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ClaimStageConsumerContractReturn> + Send + 'a>>;`
//!   - `pub fn run_claim_stage_consumer_contract<'a>(deps: &'a ClaimStageCallDeps, params: ClaimStageConsumerContractParams) -> ClaimStageConsumerContractFuture<'a>`
//! - Owned-object `<Type>Overrides` (`#[derive(Default)]`), `build_<type>` builders, and production-typed function mock:
//!   - `ClaimStageCallDepsOverrides { pub admit_composition: Option<AdmitClaimStageCompositionFn> }` + `build_claim_stage_call_deps(members: BTreeMap<ClaimStageIdentifier, Arc<dyn IClaimStagePort>>, overrides: ClaimStageCallDepsOverrides) -> ClaimStageCallDeps` (taking injected `members` as a leading handed parameter because `claim-stage-port` exports zero `port_substitute`, defaulting `admit_composition` to `admit_claim_stage_composition`).
//!   - `ClaimStageCallParamsOverrides` + `build_claim_stage_call_params` composing `build_claim_stage_member_declaration` and `build_claim_stage_acceptance_plan_params` from [`crate::declaration`] and [`crate::acceptance`].
//!   - `ClaimStageProducerContractCaseOverrides` + `build_claim_stage_producer_contract_case`, `ClaimStageProducerContractParamsOverrides` + `build_claim_stage_producer_contract_params`, `ClaimStageProducerContractReportOverrides` + `build_claim_stage_producer_contract_report`, `ClaimStageConsumerAcceptedCaseOverrides` + `build_claim_stage_consumer_accepted_case`, `ClaimStageConsumerRefusalCaseOverrides` + `build_claim_stage_consumer_refusal_case`, `ClaimStageConsumerContractParamsOverrides` + `build_claim_stage_consumer_contract_params`, and `ClaimStageConsumerContractReportOverrides` + `build_claim_stage_consumer_contract_report` composing upstream builders from [`crate::port`] and [`crate::error`].
//!   - Production-typed function mock `mock_call_claim_stage` matching `ClaimStageCallFn` (`for<'a> fn(&'a ClaimStageCallDeps, ClaimStageCallParams, ClaimStageCallPayload) -> ClaimStageCallFuture<'a>`) returning a valid operation-matching `ClaimStageOutput` built from [`crate::port`] with zero extra arguments, option bags, or call-recording state.
//!
//! Branches (`slot_for_composition_refusal`):
//! - `BRANCH-SLOT-FOR-REFUSAL-PLAN-AND-INTENT`: Condition: `refusal` is `OperationMismatch`, `FinalityModeNotAdmitted`, `CrashRepetitionPolicyNotAdmitted`, `NonCompensableStageBeforeRefusalCapableStage`, `RefusalCapableStageAfterNonCompensableStage`, `CompensableWiringMissingInPlan`, `UnexpectedSagaWiringForNonCompensableStage`, `CollaboratorSetMismatch`, `RequiredInnerCapabilityMissing`, `ReleaseFormDisallowsChainNamespace`, `IntentChainNamespaceMismatch`, or `IntentActionMismatch`.
//!   Decision: exhaustive `match` maps plan-level, finality-ordering, collaborator, release-namespace, and signed-intent refusals onto the universal required `Intent` slot (`X33`).
//!   Dependency: none.
//!   Outcome: returns `ClaimStageSlot::Input(ClaimStageInputSlot::Intent)`.
//! - `BRANCH-SLOT-FOR-REFUSAL-CARRIED-SLOT`: Condition: `refusal` is `InputSlotKeyMismatch { map_slot, .. }`, `MissingRequiredInputSlot { slot, .. }`, `UnexpectedInputSlot { slot, .. }`, `InvalidReplayKeyingMode { slot, .. }`, `InvalidSingleUseMaterialKind { slot, .. }`, `ParameterSetLifecycleMismatch { slot, .. }`, `ChainFormsDisallowsCapabilityChoice { slot, .. }`, `InputFormNotAcceptedByDeclaration { slot, .. }`, or `OutputFormNotEmittedByDeclaration { slot, .. }`.
//!   Decision: exhaustive `match` preserves the exact input or output slot named inside the composition refusal (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: none.
//!   Outcome: returns `ClaimStageSlot::Input(*slot)` (or `ClaimStageSlot::Input(*map_slot)`) or `ClaimStageSlot::Output(*slot)`.
//! - `BRANCH-SLOT-FOR-REFUSAL-DOMAIN-SPECIFIC`: Condition: `refusal` names a domain-specific input slot refusal:
//!   an `EscrowHashCard` refusal (`EscrowHashCardPostureMismatch`, `EscrowHashCardDisclosureDisallowed`, `ClaimEscrowRequiresFirstFinderEscrowCard`, `EscrowHashCardChainMismatch`, `ReleaseFormDisallowsCompatibilityStatement`, `ChainFormsDisallowsStatementForm`), a `Voucher` refusal (`VoucherChainFormMismatch`, `InvalidClaimSetRootForm`), `NonMlDsa87ClaimantAnchor`, or a `VerifierKey` refusal (`VerifierKeyFormDisallowsScheme`, `VerifierKeySchemeIncompatibleWithVoucher`);
//!   a `HandoverSecret` refusal (`HandoverNotDeclaredOnMember`, `InvalidHandoverSecretCustody`, `InvalidHandoverSingleUseScope`, `HandoverIssuanceSecretRequiresAssetScope`, `HandoverEnvelopeAlgebraMustBeRecipientDelivery`) or a `HandoverProof` refusal (`HandoverProofFormMismatch`, `HandoverVerifierFormMismatch`, `HandoverSecretProofCredentialMismatch`, `HandoverEnvelopeAlgebraMismatch`);
//!   a `SidecarBundle` refusal (`MissingSuccessorSidecarCount`, `SuccessorSidecarCountMismatch`, `UnexpectedSuccessorSidecarCount`, `SidecarMutationPolicyMismatch`, `SidecarCapsuleFormMismatch`, `SidecarWrapSuiteMismatch`, `InvalidSidecarRootForm`, `CtMerkle512RequiredForSidecar`, `InvalidSidecarLocatorScope`, `SidecarLocatorSchemeMismatch`), a `SuccessorDeployment` refusal (`SuccessorDeploymentIdSingleUseMismatch`, `SuccessorCounterLayoutMismatch`, `InvalidSuccessorCiphertextLocatorScope`, `SuccessorCiphertextSidecarSchemeMismatch`), or a `ReplacementDelivery` refusal (`InvalidReplacementDeliveryPurpose`, `InvalidReplacementIntervalForm`, `ReplacementEntitlementFormMismatch`, `ReplacementCredentialFormMismatch`, `ReplacementStatementFormMismatch`, `ReplacementProofFormMismatch`, `ReplacementEnvelopeFormMismatch`, `ReplacementWrapCoinsFormMismatch`, `ReplacementWitnessFormMismatch`).
//!   Decision: exhaustive `match` maps each domain-specific refusal onto its exact owning `ClaimStageInputSlot` (`EscrowHashCard`, `Voucher`, `ClaimantPqAnchor`, `VerifierKey`, `HandoverSecret`, `HandoverProof`, `SidecarBundle`, `SuccessorDeployment`, or `ReplacementDelivery`).
//!   Dependency: none.
//!   Outcome: returns the matching `ClaimStageSlot::Input(<Slot>)`.
//!
//! Branches (`call_claim_stage` — member selection, execution-scope parity, `Fresh` receipt acceptance, `ResumeByKey` plan parity, port dispatch, and structured instrumentation):
//! Capture verification: `#[cfg(test)]` tests prove every `call_claim_stage` branch exclusively through `telemetry_capture::capture::arm` (target `"claim_stage_port::call"`, bounded `max_records`), with zero local subscriber, lock, or harness.
//! Each branch records exactly one outcome event with `elapsed_micros`, inside one balanced `"claim_stage_call"` span carrying `correlation_id`, `stage_identity_digest`, and `identifier`.
//! The two success branches record `INFO` `"claim_stage_call_succeeded"`; `BRANCH-CALL-FRESH-BATCH-OR-SIDECAR-COUNT-MISMATCH@v2` records `WARN` `"claim_stage_call_bound_refused"` with `governing_bound`, `actual_count`, and `bound_value`; every other branch records `WARN` `"claim_stage_call_failed"`; each `WARN` event carries `disposition` and `refusal_detail`, the two dispatch-error branches carrying the member error's own disposition with its refusal-detail kind or `"<opaque_member_source>"` and zero source `Display` text, and every other error branch `value_refusal`.
//! `ClaimStageIdentifier` declares one variant, so `BRANCH-CALL-DECLARATION-MEMBER-MISMATCH@v2` is reached through the private generic member-match check alone, and its capture proves the outcome event without a `"claim_stage_call"` span.
//!
//! - `BRANCH-CALL-DECLARATION-MEMBER-MISMATCH@v2`: Condition: `params.member_declaration.member_id() != params.identifier`.
//!   Decision: refuses a call whose admitted member declaration belongs to a different `ClaimStageIdentifier` ahead of receipt acceptance and port dispatch, moving every single-use input out via `payload.into_unconsumed_inputs()`, and emits a structured error event inside the call `tracing` span.
//!   Dependency: `ClaimStageMemberDeclaration::member_id`, `ClaimStagePayload::into_unconsumed_inputs`, `ClaimStageError::pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` with `ClaimStageDisposition::ValueRefusal`, `ClaimStageFailedCapability::StageDispatch`, `ClaimStageRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and intact moved `ClaimStageUnconsumedInputs`.
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `params.member_declaration.member_id() == params.identifier` and `deps.members.get(&params.identifier)` is `None`.
//!   Decision: refuses dispatch to an unconstructed or unwired member identifier ahead of receipt acceptance and port execution, recovering all moved single-use inputs via `payload.into_unconsumed_inputs()`, and emits a structured error event inside the call `tracing` span.
//!   Dependency: `BTreeMap::get`, `ClaimStagePayload::into_unconsumed_inputs`, `ClaimStageError::pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` with `ClaimStageDisposition::ValueRefusal`, `ClaimStageFailedCapability::StageDispatch`, `ClaimStageRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and intact moved `ClaimStageUnconsumedInputs`.
//! - `BRANCH-CALL-EXECUTION-SCOPE-MISMATCH@v2`: Condition: the selected member exists and `payload.idempotency_key().execution_scope_kind() != params.acceptance_plan_params.plan_parameters.execution_scope()`.
//!   Decision: refuses cross-scope idempotency-key misuse (`StageExecution`, `InnerFamilyCall`, `SagaFinalizer`, `SagaCompensation`) ahead of receipt acceptance and port dispatch, recovering all moved single-use inputs via `payload.into_unconsumed_inputs()`, and emits a structured error event inside the call `tracing` span.
//!   Dependency: `ClaimStagePayload::idempotency_key`, `ExecutionStageIdempotencyKey::execution_scope_kind`, `ClaimStagePlanParameters::execution_scope`, `ClaimStagePayload::into_unconsumed_inputs`, `ClaimStageError::pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` with `ClaimStageDisposition::ValueRefusal`, `ClaimStageFailedCapability::IdempotencyCustody`, `ClaimStageRefusalDetail::KeyPayloadMismatch`, and intact moved `ClaimStageUnconsumedInputs`.
//! - `BRANCH-CALL-FRESH-OPERATION-MISMATCH@v2`: Condition: member lookup and execution scope match, `payload.envelope()` is `ClaimStageInvocationEnvelope::Fresh(input)`, and `input.operation() != params.acceptance_plan_params.plan_parameters.operation()`.
//!   Decision: refuses a fresh stage input targeting a different `ClaimStageOperation` than the admitted stage plan parameters ahead of receipt acceptance and port dispatch, recovering all moved single-use inputs via `payload.into_unconsumed_inputs()`, and emits a structured error event inside the call `tracing` span (`PC-03` to `PC-07`, `CD-06`, `LC-09`).
//!   Dependency: `ClaimStageInput::operation`, `ClaimStagePlanParameters::operation`, `ClaimStagePayload::into_unconsumed_inputs`, `ClaimStageError::pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation: plan_operation, expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent) }`, and intact moved `ClaimStageUnconsumedInputs`.
//! - `BRANCH-CALL-FRESH-BATCH-OR-SIDECAR-COUNT-MISMATCH@v2`: Condition: `payload.envelope()` is `Fresh(input)` with matching operation, and either `input` is `ClaimStageInput::ClaimEscrow(claim_input)` with `u32::try_from(claim_input.escrow_hash_cards().len()).map_or(true, |count| count > params.acceptance_plan_params.plan_parameters.max_claim_set_records())` (`PC-06`) or `input` is `ClaimStageInput::PublishSuccessor(successor_input)` with `successor_input.sidecar_bundles().len() != usize::from(params.acceptance_plan_params.plan_parameters.live_parameter_set_count())` (`PC-05`, `CD-06`, `LC-09`).
//!   Decision: enforces bounded claim-set batch size (`max_claim_set_records`) and exact per-live-set sidecar bundle count (`live_parameter_set_count`) ahead of receipt acceptance and port dispatch without decoding payload bytes, recovering all moved single-use inputs via `payload.into_unconsumed_inputs()`, and emits a structured error event inside the call `tracing` span naming the governing bound (`max_claim_set_records` or `live_parameter_set_count`).
//!   Dependency: `ClaimStagePlanParameters::max_claim_set_records`, `ClaimStagePlanParameters::live_parameter_set_count`, `ClaimStagePayload::into_unconsumed_inputs`, `ClaimStageError::pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation, expected_slot }` (`EscrowHashCard` on `ClaimEscrow` or `SidecarBundle` on `PublishSuccessor`), and intact moved `ClaimStageUnconsumedInputs`.
//! - `BRANCH-CALL-FRESH-RECEIPT-ACCEPTANCE-REFUSED@v2`: Condition: `payload.envelope()` is `Fresh(input)`, operation and batch/sidecar counts match, `input_forms = ClaimStageInputForms { slots: input.input_slot_forms() }` is projected without decoding payload bytes, and `(deps.admit_composition)(&params.member_declaration, &params.acceptance_plan_params, &input_forms)` returns `Err(composition_refusal)`.
//!   Decision: maps `composition_refusal` to its exact `ClaimStageSlot` via `slot_for_composition_refusal`, refuses execution before invoking `IClaimStagePort::invoke`, recovers all moved single-use inputs via `payload.into_unconsumed_inputs()`, and emits a structured error event inside the call `tracing` span (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `ClaimStageInput::input_slot_forms`, `deps.admit_composition`, `slot_for_composition_refusal`, `ClaimStagePayload::into_unconsumed_inputs`, `ClaimStageError::pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation: plan_operation, expected_slot }`, and intact moved `ClaimStageUnconsumedInputs`.
//! - `BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v2`: Condition: `payload.envelope()` is `Fresh(input)`, `(deps.admit_composition)(...)` returns `Ok(_)`, and `member.invoke(ClaimStagePortParams { plan_params: params.acceptance_plan_params.plan_parameters }, payload).await` resolves to `Ok(output)`.
//!   Decision: records structured completion telemetry inside the call `tracing` span (elapsed duration, `operation.name()`, `identifier.name()`, output slot count, zero raw secret bytes) and returns the settled `ClaimStageOutput` directly (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `deps.admit_composition`, `IClaimStagePort::invoke`, and `tracing`.
//!   Outcome: returns `Ok(ClaimStageOutput)`.
//! - `BRANCH-CALL-FRESH-DISPATCH-ERROR@v2`: Condition: `payload.envelope()` is `Fresh(input)`, `(deps.admit_composition)(...)` returns `Ok(_)`, and `member.invoke(...).await` resolves to `Err(member_err)`.
//!   Decision: records structured error telemetry inside the call `tracing` span (`disposition.name()`, `failed_capability.name()`, `recovery_action.name()`, refusal-detail kind or `<opaque_member_source>`, `unconsumed_input_form()`, elapsed duration, zero raw secret bytes) and propagates `member_err` unchanged so callers retain opaque member-source downcasting and any moved unconsumed single-use inputs (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `deps.admit_composition`, `IClaimStagePort::invoke`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` unchanged from `IClaimStagePort::invoke`.
//! - `BRANCH-CALL-RESUME-PLAN-PARITY-REFUSED@v2`: Condition: `payload.envelope()` is `ClaimStageInvocationEnvelope::ResumeByKey` and plan-to-declaration parity fails on any check evaluated in order:
//!   `params.member_declaration.operation() != plan_parameters.operation()`; `!params.member_declaration.admitted_finality_modes().contains(&plan_parameters.finality_mode())`; `!params.member_declaration.admitted_crash_repetition_policies().contains(&plan_parameters.crash_repetition_policy())`; `plan_parameters.finality_mode().requires_strictly_downstream_of_refusal_stages() && finality_ordering.has_downstream_or_concurrent_refusal_capable_stage`; `params.member_declaration.can_raise_post_admission_refusal() && finality_ordering.has_non_compensable_upstream_or_concurrent_irreversible_stage`;
//!   `plan_parameters.finality_mode().requires_finalizer_and_compensation() && (!finality_ordering.finalizer_wired_in_plan || !finality_ordering.compensation_wired_in_plan)`; `!plan_parameters.finality_mode().requires_finalizer_and_compensation() && (finality_ordering.finalizer_wired_in_plan || finality_ordering.compensation_wired_in_plan)`; `params.acceptance_plan_params.wired_inner_capabilities != *params.member_declaration.inner_capabilities()`;
//!   `params.member_declaration.inner_capabilities()` omits a mandatory `ClaimStageInnerCapability` for `(plan_parameters.operation(), plan_parameters.issuance_handover_policy())` (`ChainLedger` and `IntentSubmission` on every operation, `ClaimVerifier` on `ClaimEscrow`, `DeliveryProver` on `ClaimEscrow` with `IssuanceHandoverPolicy::EncryptedWithCompatibilityProof` and on `ReplaceCredential`, and `SidecarGate` on `AddSidecar` and `PublishSuccessor`);
//!   `plan_parameters.issuance_handover_policy() == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof && !params.member_declaration.accepted_input_forms().contains_key(&ClaimStageInputSlot::HandoverSecret)`; `plan_parameters.caip2_namespace() == Caip2ChainNamespace::Eip155 && params.acceptance_plan_params.release_form != ReleaseCompatibilitySetFormDescriptor::DualStage`; or on `PublishSuccessor` `declared_sidecar_count != Some(plan_parameters.live_parameter_set_count())` (or on any other operation `declared_sidecar_count.is_some()`).
//!   Decision: refuses inconsistent key-only resume, finalizer, or compensation plan metadata fail-closed ahead of `IClaimStagePort::invoke` with `ClaimStageUnconsumedInputs::None` (`Intent` for plan/finality/collaborator/release refusals, `HandoverSecret` for undeclared handover, `SidecarBundle` for successor sidecar-count mismatch), and emits a structured error event inside the call `tracing` span.
//!   Dependency: `ClaimStageMemberDeclaration` readers, `ClaimStagePlanParameters` readers, `ClaimStageFinalityMode` projections, `ClaimStageError::pre_effect_refusal`, and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` with `ValueRefusal`, `ReceiptFormRefusal { operation: plan_operation, expected_slot }`, and `ClaimStageUnconsumedInputs::None`.
//! - `BRANCH-CALL-RESUME-DISPATCH-SUCCESS@v2`: Condition: `payload.envelope()` is `ResumeByKey`, all resume plan-parity checks pass, and `member.invoke(ClaimStagePortParams { plan_params: params.acceptance_plan_params.plan_parameters }, payload).await` resolves to `Ok(output)`.
//!   Decision: records structured completion telemetry inside the call `tracing` span and returns the resumed or finalized `ClaimStageOutput` directly (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `IClaimStagePort::invoke` and `tracing`.
//!   Outcome: returns `Ok(ClaimStageOutput)`.
//! - `BRANCH-CALL-RESUME-DISPATCH-ERROR@v2`: Condition: `payload.envelope()` is `ResumeByKey`, all resume plan-parity checks pass, and `member.invoke(...).await` resolves to `Err(member_err)` (such as `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `LiveLeaseConflict`, or an opaque member error).
//!   Decision: records structured error telemetry inside the call `tracing` span and propagates `member_err` unchanged (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `IClaimStagePort::invoke` and `tracing`.
//!   Outcome: returns `Err(ClaimStageError)` unchanged from `IClaimStagePort::invoke`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `ClaimStageContractSection`, `ClaimStageContractViolation`, `run_claim_stage_producer_contract`, and `run_claim_stage_consumer_contract`):
//! - `BRANCH-CONTRACT-SECTION-ORDER-AND-VIOLATION-DISPLAY`: Condition: `ClaimStageContractSection::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, each variant is queried via `name(self)` and `wire_code(self)`, and any `ClaimStageContractViolation` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: derived `Ord` ranks `ClaimStageContractSection::ALL` in strictly ascending nonzero `wire_code` order (`1_u8..=4_u8`, `0_u8` reserved outside `ALL`), `ClaimStageContractViolation::fmt` renders secret-free diagnostics using closed identifier `name()` spellings and form descriptors alone, and `source(&self)` returns `None`.
//!   Dependency: `Ord::cmp`, closed identifier `name()` methods, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: deterministic ascending section ordering, secret-free violation formatting, and `None` from `source()`.
//! - `BRANCH-PRODUCER-CONTRACT-CASE-BOUNDS-REFUSED`: Condition: `params.cases.is_empty()` or `params.cases.len() > MAX_CONTRACT_CASES`.
//!   Decision: refuses empty or oversized producer contract-suite case lists fail-closed before executing any case.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageContractViolation::EmptyCaseList { section: ClaimStageContractSection::Producer })` or `Err(ClaimStageContractViolation::CaseCountExceedsBound { section: ClaimStageContractSection::Producer, actual_count, max_count: MAX_CONTRACT_CASES })`.
//! - `BRANCH-PRODUCER-CONTRACT-CASE-VIOLATION`: Condition: within bounded `params.cases`, a `Fresh` case fails `(deps.admit_composition)(...)`, `call_claim_stage` returns an unexpected `Err`, an emitted `ClaimStageOutput` disagrees on `operation()` or `output_slot_forms()` with `expected_output_forms` (on `Fresh`) or `member_declaration.emitted_output_forms()` (on `ResumeByKey`), or a `ResumeByKey` settled/in-flight refusal returns non-empty unconsumed single-use inputs.
//!   Decision: halts at the earliest offending case with a typed secret-free violation identifying `case_label` and exact expected vs actual forms or dispositions.
//!   Dependency: `deps.admit_composition`, `call_claim_stage`, `ClaimStageOutput::operation`, `ClaimStageOutput::output_slot_forms`, and `ClaimStageError::into_unconsumed_inputs`.
//!   Outcome: returns `Err(FreshAcceptancePrecheckFailed { .. })`, `Err(UnexpectedError { .. })`, `Err(OutputOperationMismatch { .. })`, `Err(OutputSlotFormsMismatch { .. })`, `Err(UndeclaredResumeOutput { .. })`, or `Err(ResumeReturnedUnconsumedInputs { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-PASS`: Condition: every bounded producer case executes through `call_claim_stage`, every `Fresh` output matches `expected_output_forms` exactly, and every `ResumeByKey` case either emits a declared output form or returns a settled/in-flight refusal with `ClaimStageUnconsumedInputs::None`.
//!   Decision: aggregates case counts via `usize::saturating_add` and verified `ClaimStageOperation`s across the completed suite (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `deps.admit_composition`, `call_claim_stage`, and `usize::saturating_add`.
//!   Outcome: returns `Ok(ClaimStageProducerContractReport)`.
//! - `BRANCH-CONSUMER-CONTRACT-CASE-BOUNDS-REFUSED`: Condition: any of `params.accepted_cases`, `params.unaccepted_form_and_bound_refusal_cases`, or `params.malformed_value_refusal_cases` is empty or exceeds `MAX_CONTRACT_CASES`.
//!   Decision: refuses vacuous or oversized consumer contract-suite sections fail-closed before executing any case, naming the earliest offending `ClaimStageContractSection`.
//!   Dependency: none.
//!   Outcome: returns `Err(ClaimStageContractViolation::EmptyCaseList { section })` or `Err(ClaimStageContractViolation::CaseCountExceedsBound { section, actual_count, max_count: MAX_CONTRACT_CASES })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`: Condition: within bounded consumer sections, an accepted case fails acceptance precheck, returns `Err`, or emits mismatched output forms; or a refusal case succeeds, returns a disposition other than `ClaimStageDisposition::ValueRefusal`, disagrees with `expected_refusal_detail`, or fails to return the exact expected `ClaimStageUnconsumedInputForm` before and after `into_unconsumed_inputs()`.
//!   Decision: halts at the earliest offending case with a typed secret-free violation proving exact form refusal, bounded descriptor refusal, malformed-value refusal, and by-move single-use input recovery.
//!   Dependency: `deps.admit_composition`, `call_claim_stage`, `ClaimStageError::disposition`, `ClaimStageError::refusal_detail`, `ClaimStageError::unconsumed_input_form`, and `ClaimStageError::into_unconsumed_inputs`.
//!   Outcome: returns `Err(FreshAcceptancePrecheckFailed { .. })`, `Err(UnexpectedError { .. })`, `Err(OutputOperationMismatch { .. })`, `Err(OutputSlotFormsMismatch { .. })`, `Err(UndeclaredResumeOutput { .. })`, `Err(UnexpectedSuccess { .. })`, `Err(WrongRefusalDisposition { .. })`, `Err(WrongRefusalDetail { .. })`, or `Err(UnconsumedInputsMismatch { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-PASS`: Condition: every accepted case succeeds with conforming output forms, and every unaccepted-form/outside-bound and malformed-value refusal case fails with `ClaimStageDisposition::ValueRefusal`, matching `expected_refusal_detail` where specified, and returning every submitted single-use wrapper intact via `into_unconsumed_inputs()`.
//!   Decision: aggregates section counts, saturating `recovered_single_use_wrapper_count`, and verified `ClaimStageOperation`s (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
//!   Dependency: `deps.admit_composition`, `call_claim_stage`, `ClaimStageError::into_unconsumed_inputs`, `ClaimStageUnconsumedInputs::recovered_count`, and `usize::saturating_add`.
//!   Outcome: returns `Ok(ClaimStageConsumerContractReport)`.

#[cfg(any(test, feature = "test-support"))]
mod contract;
#[cfg(any(test, feature = "test-support"))]
mod contract_fmt;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod resume_parity;
mod slot_mapping;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_fresh;
#[cfg(test)]
mod test_call_resume;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_slot_mapping;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract::{run_claim_stage_consumer_contract, run_claim_stage_producer_contract};
pub use self::dispatch::call_claim_stage;
pub use self::interface::{
    ClaimStageCallDeps, ClaimStageCallFn, ClaimStageCallParams, ClaimStageCallPayload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    ClaimStageConsumerAcceptedCase, ClaimStageConsumerContractFuture,
    ClaimStageConsumerContractParams, ClaimStageConsumerContractReport,
    ClaimStageConsumerContractReturn, ClaimStageConsumerRefusalCase, ClaimStageContractSection,
    ClaimStageContractViolation, ClaimStageProducerContractCase, ClaimStageProducerContractFuture,
    ClaimStageProducerContractParams, ClaimStageProducerContractReport,
    ClaimStageProducerContractReturn, MAX_CONTRACT_CASES,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ClaimStageCallDepsOverrides, ClaimStageCallParamsOverrides,
    ClaimStageConsumerAcceptedCaseOverrides, ClaimStageConsumerContractParamsOverrides,
    ClaimStageConsumerContractReportOverrides, ClaimStageConsumerRefusalCaseOverrides,
    ClaimStageProducerContractCaseOverrides, ClaimStageProducerContractParamsOverrides,
    ClaimStageProducerContractReportOverrides, build_claim_stage_call_deps,
    build_claim_stage_call_params, build_claim_stage_consumer_accepted_case,
    build_claim_stage_consumer_contract_params, build_claim_stage_consumer_contract_report,
    build_claim_stage_consumer_refusal_case, build_claim_stage_producer_contract_case,
    build_claim_stage_producer_contract_params, build_claim_stage_producer_contract_report,
    mock_call_claim_stage,
};
pub use self::slot_mapping::slot_for_composition_refusal;
