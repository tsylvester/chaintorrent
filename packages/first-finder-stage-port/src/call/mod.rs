//! Single `first-finder-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus `test-support` producer and consumer contract runners (`FF-01` to `FF-09`, `CR-05`).
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-call folder owns the sole production invocation entrypoint into `first-finder-stage-port` (with zero concrete, adapter, or vendor dependencies and zero `port_substitute`), consumed by `concrete-first-finder-stage`, `apps/daemon`, `apps/seed-host`, and `plan-orchestrator`.
//! Callers never receive a concrete or adapter handle; every invocation passes `FirstFinderStageCallDeps` (`BTreeMap` keyed by `FirstFinderStageIdentifier` over `Arc<dyn IFirstFinderStagePort>`), `FirstFinderStageCallParams`, and `FirstFinderStageCallPayload` (`Fresh` foreground ingest or durable bootstrap, or key-only `ResumeByKey`) into `call_first_finder_stage`, which returns `FirstFinderStageCallFuture<'a>` resolving directly to `Result<FirstFinderStageOutput, FirstFinderStageError>` with zero per-function return wrapper.
//! Every invocation executes inside a workspace `tracing` span carrying secret-free run-key, stage-phase, lifecycle-action, and member-identifier fields, emits a structured secret-free outcome event carrying monotonic telemetry duration and (on error) disposition, cause kind, refusal detail, and form-descriptor-only recovery metadata, holds zero span enter guards or lock guards across `.await`, preserves opaque member error sources unchanged, recovers all eight move-only single-use inputs by move on `UnselectedIdentifier` refusal when a `Fresh(DurableBootstrap)` envelope is supplied, and carries zero production `Default` implementations.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, this folder also exports reusable producer-contract and consumer-contract test runners proving emitted output conformance against owning product receipt decoders, unaccepted closed form-descriptor refusals, declared-bound acceptance and just-outside-bound refusals, and malformed-value `ValueRefusal` with lossless move recovery of single-use inputs.
//!
//! Requirements:
//! - `FF-01@v2`
//! - `FF-02@v2`
//! - `FF-03@v2`
//! - `FF-04@v2`
//! - `FF-05@v2`
//! - `FF-06@v2`
//! - `FF-07@v2`
//! - `FF-08@v2`
//! - `FF-09@v2`
//! - `CR-05@v2`
//!
//! Coupled: `crate::reconcile`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Production family-call collaborators, parameters, aliases, and sole entrypoint:
//!   - `FirstFinderStageCallDepsParams` (`Clone`, `Send + Sync`, identifier-only `std::fmt::Debug` listing only registered `FirstFinderStageIdentifier::name()` spellings without leaking concrete types, zero production `Default`) holding `pub members: BTreeMap<FirstFinderStageIdentifier, Arc<dyn IFirstFinderStagePort>>` over [`crate::declaration`] and [`crate::port`].
//!   - `FirstFinderStageCallDeps` (`Clone`, `Send + Sync`, identifier-only `std::fmt::Debug`, zero production `Default`, private `members: BTreeMap<FirstFinderStageIdentifier, Arc<dyn IFirstFinderStagePort>>`):
//!     - Infallibly constructed via `FirstFinderStageCallDeps::from_members(params: FirstFinderStageCallDepsParams) -> FirstFinderStageCallDeps` (admitting empty and populated member maps alike so unselected-identifier refusal is representable and proven with zero runtime validation checks).
//!     - Exposes `get(&self, identifier: FirstFinderStageIdentifier) -> Option<&Arc<dyn IFirstFinderStagePort>>`, `contains(&self, identifier: FirstFinderStageIdentifier) -> bool`, `registered_identifiers(&self) -> BTreeSet<FirstFinderStageIdentifier>`, `len(&self) -> usize`, and `is_empty(&self) -> bool`.
//!   - `FirstFinderStageCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`) pairing `pub identifier: FirstFinderStageIdentifier` from [`crate::declaration`] with already-validated `pub port_params: FirstFinderStagePortParams` from [`crate::port`].
//!   - Direct family-call type aliases (returning `FirstFinderStageOutput` or `FirstFinderStageError` directly with zero per-function return wrapper):
//!     - `FirstFinderStageCallPayload = FirstFinderStagePortPayload` (carrying `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `FirstFinderStageInvocationEnvelope` supporting `Fresh(ForegroundIngest | DurableBootstrap)` and key-only `ResumeByKey` from [`crate::port`]).
//!     - `FirstFinderStageCallReturn = FirstFinderStagePortReturn` (`Result<FirstFinderStageOutput, FirstFinderStageError>`).
//!     - `CallFirstFinderStageFn = for<'a> fn(&'a FirstFinderStageCallDeps, FirstFinderStageCallParams, FirstFinderStageCallPayload) -> FirstFinderStageCallFuture<'a>`.
//!   - Sole family call entrypoint `pub fn call_first_finder_stage<'a>(deps: &'a FirstFinderStageCallDeps, params: FirstFinderStageCallParams, payload: FirstFinderStageCallPayload) -> FirstFinderStageCallFuture<'a>`:
//!     - Executes inside a direct workspace `tracing::info_span!` ("first_finder_stage_call") carrying secret-free run-key fields from `ExecutionStageIdempotencyKey` (`idempotency_scope`, `issued_at_unix_millis`, `correlation_id`, and `stage_identity_digest`), stage identifiers (`target_phase`, `finality_mode`, `lifecycle_action`), member identifier (`params.identifier.name()`), and invocation kind (`payload.invocation_kind().name()`), attached to the returned `Send` future via `tracing::Instrument::instrument` so zero span enter guards or lock guards cross `.await`.
//!     - Records monotonic telemetry duration (`duration_micros`, the call's elapsed time by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`, strictly observability-only with zero effect on protocol decisions or outputs) and emits a structured secret-free outcome event inside the span reporting `output_kind` and `output_form` on `Ok(output)`, or `disposition`, `phase`, `failed_capability`, `recovery_action`, `cause_kind`, optional `refusal_detail_kind`, and form-descriptor-only `unconsumed_inputs_summary` on `Err(error)` with zero raw secret bytes from [`boundary_wrappers::secret_wrapper`] or [`boundary_wrappers::single_use_wrapper`].
//!     - On a member-source error `cause_kind` is the closed identifier `"member_source"`, no `refusal_detail_kind` is recorded, and the source's own `Display` text is never emitted.
//!     - The entrypoint governs no deadline, retry, bound, or lapsed lease of its own, and no `FirstFinderStageRefusalDetail` variant reports a reached bound, so it emits no setting-named event.
//!     - `#[cfg(test)]` verification of `"first_finder_stage_call"` spans and `"first_finder_stage_call_completed"` / `"first_finder_stage_call_failed"` events runs exclusively through `telemetry_capture::capture::arm` (target `"first_finder_stage_port::call"`, bounded `max_records`), with zero local subscriber or harness.
//!     - When `deps.get(params.identifier)` is `None`, fails closed without port dispatch, recovers all eight move-only single-use inputs via `FirstFinderDurableBootstrapInput::into_unconsumed_inputs` on `Fresh(DurableBootstrap)` (passing `None` on `Fresh(ForegroundIngest)` and `ResumeByKey`), and returns `Err(FirstFinderStageError::from_validated(...))` carrying `FirstFinderValueRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `FirstFinderFailedCapability::StageAdmission`, and `FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration` from [`crate::error`].
//!     - When `deps.get(params.identifier)` is `Some(member)`, invokes `member.invoke(params.port_params, payload)` and returns `Ok(FirstFinderStageOutput)` or `Err(FirstFinderStageError)` directly and unchanged, preserving opaque member error sources and moved single-use inputs intact (`FF-01` to `FF-09`, `CR-05`).
//! - Reusable producer-contract and consumer-contract test runners and builders behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Bounded batch ceiling `MAX_CONTRACT_RUNNER_CASES` (`256_usize`, bounding per-runner case batches so reusable producer and consumer contract tests execute within deterministic memory and time budgets).
//!   - Closed contract-runner identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across variants, each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`):
//!     - `FirstFinderStageContractSection` (`ProducerAccepted`, `ConsumerAccepted`, `ConsumerUnaccepted`, `ConsumerBoundPairs`, `ConsumerMalformed`, spellings `"producer_accepted"`, `"consumer_accepted"`, `"consumer_unaccepted"`, `"consumer_bound_pairs"`, `"consumer_malformed"`) typing empty-batch, max-batch, and per-section violation reporting without raw section-name strings.
//!     - `FirstFinderStageEmittedProductSlot` (`ForegroundPlaintextRoot`, `BootstrapDeploymentId`, `BootstrapHashCard`, `BootstrapCiphertextRoot`, `BootstrapSidecarRoot`, `BootstrapCiphertextLocator`, `BootstrapSidecarLocator`, `BootstrapSelfGrantEnvelope`, `BootstrapSelfGrantInterval`, `CheckpointFencingToken`, spellings matching snake-case variant names) typing emitted product receipt-decoder conformance failures without raw slot strings.
//!   - Shared contract collaborator struct and contract case, parameter, payload, and report structs (every struct holding `FirstFinderStageCallPayload` is move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, and implements secret-free form-descriptor-only `std::fmt::Debug` rendering zero raw secret bytes; zero production `Default` implementations):
//!     - `FirstFinderStageContractDeps<'a>` (`Clone`, `Copy`, `Send + Sync`, custom secret-free `std::fmt::Debug` delegating to `FirstFinderStageCallDeps::fmt`, zero production `Default`) holding solely `pub call_deps: &'a FirstFinderStageCallDeps` (the collaborator map invoked through `call_first_finder_stage`, keeping static declaration metadata in `params`).
//!     - Producer-contract case and params structs: `FirstFinderStageProducerContractCase` (`pub plan_parameters: FirstFinderStagePlanParameters`, `pub target_phase: FirstFinderBootstrapPhase`, `pub lifecycle_action: FirstFinderStageLifecycleAction`, `pub input_forms: FirstFinderStageInputFormBundle`, `pub payload: FirstFinderStageCallPayload`) and `FirstFinderStageProducerContractParams<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub identifier: FirstFinderStageIdentifier`, `pub declaration: &'a FirstFinderStageMemberDeclaration`, `pub collaborators: FirstFinderStageCollaboratorSet`, `pub finality_wiring: FirstFinderStageFinalityWiring`).
//!     - Producer-contract payload and report structs: `FirstFinderStageProducerContractPayload` (`pub cases: Vec<FirstFinderStageProducerContractCase>`) and `FirstFinderStageProducerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub identifier: FirstFinderStageIdentifier`, `pub verified_case_count: usize`, `pub verified_output_forms: BTreeSet<FirstFinderStageOutputForm>`, `pub verified_invocation_kinds: BTreeSet<FirstFinderStageInvocationKind>`).
//!     - Unaccepted-form and bound-check case structs: `FirstFinderStageUnacceptedInvocation` (`pub target_phase: FirstFinderBootstrapPhase`, `pub lifecycle_action: FirstFinderStageLifecycleAction`, `pub payload: FirstFinderStageCallPayload`), `FirstFinderStageUnacceptedFormCase` (`pub plan_parameters: FirstFinderStagePlanParameters`, `pub input_forms: FirstFinderStageInputFormBundle`, `pub collaborators_override: Option<FirstFinderStageCollaboratorSet>`, `pub finality_wiring_override: Option<FirstFinderStageFinalityWiring>`, `pub runtime_invocation: Option<FirstFinderStageUnacceptedInvocation>`), and `FirstFinderStageBoundCheckCase` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub at_bound_plan_parameters: FirstFinderStagePlanParameters`, `pub at_bound_input_forms: FirstFinderStageInputFormBundle`, `pub out_of_bound_plan_parameters: FirstFinderStagePlanParameters`, `pub out_of_bound_input_forms: FirstFinderStageInputFormBundle`).
//!     - Malformed-value case struct: `FirstFinderStageMalformedInputCase` (`pub plan_parameters: FirstFinderStagePlanParameters`, `pub target_phase: FirstFinderBootstrapPhase`, `pub lifecycle_action: FirstFinderStageLifecycleAction`, `pub input_forms: FirstFinderStageInputFormBundle`, `pub payload: FirstFinderStageCallPayload`).
//!     - Consumer-contract params and payload structs: `FirstFinderStageConsumerContractParams<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub identifier: FirstFinderStageIdentifier`, `pub declaration: &'a FirstFinderStageMemberDeclaration`, `pub collaborators: FirstFinderStageCollaboratorSet`, `pub finality_wiring: FirstFinderStageFinalityWiring`) and `FirstFinderStageConsumerContractPayload` (`pub accepted_cases: Vec<FirstFinderStageProducerContractCase>`, `pub unaccepted_form_cases: Vec<FirstFinderStageUnacceptedFormCase>`, `pub boundary_bound_cases: Vec<FirstFinderStageBoundCheckCase>`, `pub malformed_value_cases: Vec<FirstFinderStageMalformedInputCase>`).
//!     - Consumer-contract report struct: `FirstFinderStageConsumerContractReport` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub identifier: FirstFinderStageIdentifier`, `pub verified_accepted_count: usize`, `pub verified_unaccepted_count: usize`, `pub verified_runtime_unaccepted_count: usize`, `pub verified_bound_pair_count: usize`, `pub verified_malformed_count: usize`, `pub verified_single_use_recovery_count: usize`).
//!   - Uniquely owned secret-free violation error `FirstFinderStageContractViolation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, with zero shared variant prefix or suffix, boxing multi-field form/refusal/error payloads via uniquely owned `Box` and delegating `std::error::Error::source` to `Some(inner)` on `InvalidPortParams`, `AcceptedCaseRefused`, and `AtBoundFormRefused` and `None` on all remaining variants):
//!     - Batch and acceptance variants: `EmptyCaseBatch { section: FirstFinderStageContractSection }`, `CaseBatchExceedsMaximum { section: FirstFinderStageContractSection, actual_count: usize, max_count: usize }`, `InvalidPortParams { section: FirstFinderStageContractSection, case_index: usize, error: Box<FirstFinderStagePortValidationError> }`, `AcceptedCaseRefused { section: FirstFinderStageContractSection, case_index: usize, refusal: Box<FirstFinderStageCompositionRefusal> }`, and `PayloadFormBundleMismatch { section: FirstFinderStageContractSection, case_index: usize, slot_kind: FirstFinderDeclaredSlotKind }`.
//!     - Producer invocation and emitted-conformance variants: `AcceptedInvocationFailed { section: FirstFinderStageContractSection, case_index: usize, disposition: FirstFinderStageDisposition, phase: FirstFinderBootstrapPhase, failed_capability: FirstFinderFailedCapability, cause_kind: FirstFinderStageCauseKind }`, `EmittedOutputFormDisagreement { section: FirstFinderStageContractSection, case_index: usize, expected_form: Box<FirstFinderStageOutputForm>, actual_form: Box<FirstFinderStageOutputForm> }`, and `EmittedProductConformanceFailed { section: FirstFinderStageContractSection, case_index: usize, product_slot: FirstFinderStageEmittedProductSlot }`.
//!     - Unaccepted-form and bound-check variants: `UnacceptedFormAdmitted { case_index: usize }`, `UnacceptedRuntimeSucceeded { case_index: usize, output_kind: FirstFinderStageOutputKind }`, `UnacceptedRuntimeWrongDisposition { case_index: usize, actual_disposition: FirstFinderStageDisposition }`, `UnacceptedRuntimeNotReceiptFormRefusal { case_index: usize, actual_cause_kind: FirstFinderStageCauseKind }`, `AtBoundFormRefused { case_index: usize, refusal: Box<FirstFinderStageCompositionRefusal> }`, and `OutOfBoundFormAdmitted { case_index: usize }`.
//!     - Malformed-value and single-use-recovery variants: `MalformedInputSucceeded { case_index: usize, output_kind: FirstFinderStageOutputKind }`, `MalformedInputWrongDisposition { case_index: usize, actual_disposition: FirstFinderStageDisposition }`, `MissingSingleUseRecovery { section: FirstFinderStageContractSection, case_index: usize }`, and `SingleUseRecoverySummaryMismatch { section: FirstFinderStageContractSection, case_index: usize, expected_summary: Box<FirstFinderStageUnconsumedInputsSummary>, actual_summary: Box<FirstFinderStageUnconsumedInputsSummary> }`.
//!   - Reusable four-slot contract-runner return, future, and function-type aliases plus entrypoints (invoking implementations strictly through `call_first_finder_stage` via `deps.call_deps` and verifying acceptance through `admit_first_finder_stage_composition` from [`crate::acceptance`]):
//!     - Payload-bundle verification inspects fresh input form descriptors across [`protocol_products::piece_geometry`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`], and verifies move recovery of all eight single-use slots via `FirstFinderStageUnconsumedInputsSummary` on `Fresh(DurableBootstrap)` refusals.
//!     - Emitted-output conformance verifies every emitted product through its owning receipt decoder: `MerkleRootProduct::decode_receipt` (`DecodeMerkleRootParams`, [`protocol_products::merkle_commitment`]), `DeploymentId::decode_receipt` (`DeploymentIdReceiptParams`) and `IntervalIndex::decode_receipt` (`IntervalIndexReceiptParams`, [`protocol_products::deployment_identity`]), `DeploymentHashCardProduct::decode_receipt` (`DeploymentHashCardReceiptParams`, [`protocol_products::compatibility_suite`]), `SwarmLocatorProduct::decode_receipt` (`DecodeSwarmLocatorParams`, [`protocol_products::swarm_locators`]), `EnvelopeProduct::decode_receipt` (`EnvelopeProductReceiptParams`, [`protocol_products::envelope_and_pop_forms`]), and checkpoint `SettlementOutcomeEnvelope::fencing_token` agreement ([`boundary_wrappers::idempotency_primitives`]).
//!     - `FirstFinderStageProducerContractReturn = Result<FirstFinderStageProducerContractReport, FirstFinderStageContractViolation>`, `FirstFinderStageProducerContractFuture<'a> = Pin<Box<dyn Future<Output = FirstFinderStageProducerContractReturn> + Send + 'a>>`, `FirstFinderStageProducerContractFn = for<'a> fn(&'a FirstFinderStageContractDeps<'a>, FirstFinderStageProducerContractParams<'a>, FirstFinderStageProducerContractPayload) -> FirstFinderStageProducerContractFuture<'a>`, and `pub fn run_first_finder_stage_producer_contract<'a>(deps: &'a FirstFinderStageContractDeps<'a>, params: FirstFinderStageProducerContractParams<'a>, payload: FirstFinderStageProducerContractPayload) -> FirstFinderStageProducerContractFuture<'a>`.
//!     - `FirstFinderStageConsumerContractReturn = Result<FirstFinderStageConsumerContractReport, FirstFinderStageContractViolation>`, `FirstFinderStageConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = FirstFinderStageConsumerContractReturn> + Send + 'a>>`, `FirstFinderStageConsumerContractFn = for<'a> fn(&'a FirstFinderStageContractDeps<'a>, FirstFinderStageConsumerContractParams<'a>, FirstFinderStageConsumerContractPayload) -> FirstFinderStageConsumerContractFuture<'a>`, and `pub fn run_first_finder_stage_consumer_contract<'a>(deps: &'a FirstFinderStageContractDeps<'a>, params: FirstFinderStageConsumerContractParams<'a>, payload: FirstFinderStageConsumerContractPayload) -> FirstFinderStageConsumerContractFuture<'a>`.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders plus exact-signature function mocks:
//!     - Call and producer-contract object builders: `FirstFinderStageCallDepsParams`, `FirstFinderStageCallDeps`, `FirstFinderStageCallParams`, `FirstFinderStageContractDeps` (taking handed `&'a FirstFinderStageCallDeps` ahead of `overrides`), `FirstFinderStageProducerContractCase`, `FirstFinderStageProducerContractParams` (taking handed `&'a FirstFinderStageMemberDeclaration` ahead of `overrides`), `FirstFinderStageProducerContractPayload`, and `FirstFinderStageProducerContractReport`.
//!     - Consumer-contract object builders: `FirstFinderStageUnacceptedInvocation`, `FirstFinderStageUnacceptedFormCase`, `FirstFinderStageBoundCheckCase`, `FirstFinderStageMalformedInputCase`, `FirstFinderStageConsumerContractParams` (taking handed `&'a FirstFinderStageMemberDeclaration` ahead of `overrides`), `FirstFinderStageConsumerContractPayload`, and `FirstFinderStageConsumerContractReport`, with zero enum builders on closed enums (`FirstFinderStageContractSection`, `FirstFinderStageEmittedProductSlot`, `FirstFinderStageContractViolation`) and zero `port_substitute`.
//!     - Exact-signature standalone function mocks (zero extra parameters, zero configuration bags, zero call-recording state): `mock_call_first_finder_stage` (`CallFirstFinderStageFn`), `mock_run_first_finder_stage_producer_contract` (`FirstFinderStageProducerContractFn`), and `mock_run_first_finder_stage_consumer_contract` (`FirstFinderStageConsumerContractFn`).
//!
//! Branches (`FirstFinderStageCallDeps::from_members`, `get`, `contains`, `registered_identifiers`, `len`, and `is_empty`):
//! - `BRANCH-CALL-DEPS-FROM-MEMBERS-AND-ACCESSORS`: Condition: caller constructs `FirstFinderStageCallDeps` from an empty or populated `BTreeMap<FirstFinderStageIdentifier, Arc<dyn IFirstFinderStagePort>>` via `from_members` and queries `get`, `contains`, `registered_identifiers`, `len`, and `is_empty`.
//!   Decision: stores the dynamically dispatchable port handles strictly behind `FirstFinderStageIdentifier` keys in canonical `Ord` order without exposing concrete or adapter types, returning exact lookup results, key sets, and cardinality.
//!   Dependency: `BTreeMap::{get, contains_key, keys, len, is_empty}`.
//!   Outcome: returns `FirstFinderStageCallDeps` matching the supplied member map and deterministic canonical key ordering.
//!
//! Branches (`call_first_finder_stage`; every branch's `"first_finder_stage_call"` span and its one in-span outcome event are verified under `#[cfg(test)]` exclusively through `telemetry_capture::capture::arm`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER-WITHOUT-SINGLE-USE@v2`: Condition: `deps.get(params.identifier)` returns `None` and `payload.envelope()` is `FirstFinderStageInvocationEnvelope::Fresh(FirstFinderStageFreshInput::ForegroundIngest(_))` or `FirstFinderStageInvocationEnvelope::ResumeByKey(_)`.
//!   Decision: fails closed ahead of port dispatch, constructs `FirstFinderStageError::from_validated` with `FirstFinderValueRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `phase: params.port_params.target_phase()`, `FirstFinderFailedCapability::StageAdmission`, `FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration`, and `unconsumed_inputs: None`, and emits a secret-free `tracing` error outcome event carrying elapsed telemetry duration inside the instrumented `first_finder_stage_call` span.
//!   Dependency: `FirstFinderStageCallDeps::get`, `FirstFinderStagePortPayload::into_parts` from [`crate::port`], `FirstFinderStageError::from_validated` from [`crate::error`], `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: returns a `Send` `FirstFinderStageCallFuture` resolving directly to `Err(FirstFinderStageError)` (`ValueRefusal`, `UnselectedIdentifier`, `has_unconsumed_inputs() == false`).
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVER-SINGLE-USE@v2`: Condition: `deps.get(params.identifier)` returns `None` and `payload.envelope()` is `FirstFinderStageInvocationEnvelope::Fresh(FirstFinderStageFreshInput::DurableBootstrap(durable_input))`.
//!   Decision: fails closed ahead of port dispatch, destructures `payload` via `into_parts()`, moves all eight single-use inputs (`deployment_id_allocation`, `payload_cipher_iv`, `issuance_secret`, `mint_reissue_witness`, `self_grant_wrap_coins`, `piece_group_keys`, `encapsulated_keys`, `signed_intents`) infallibly via `durable_input.into_unconsumed_inputs()` into `FirstFinderStageError::from_validated` with `FirstFinderValueRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `FirstFinderFailedCapability::StageAdmission`, and `FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration`, and emits a secret-free `tracing` error outcome event carrying elapsed telemetry duration and form-descriptor-only `unconsumed_inputs_summary` inside the instrumented span.
//!   Dependency: `FirstFinderStageCallDeps::get`, `FirstFinderStagePortPayload::into_parts` and `FirstFinderDurableBootstrapInput::into_unconsumed_inputs` from [`crate::port`], `FirstFinderStageError::from_validated` from [`crate::error`], `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: returns a `Send` `FirstFinderStageCallFuture` resolving directly to `Err(FirstFinderStageError)` (`ValueRefusal`, `UnselectedIdentifier`) whose consuming `into_unconsumed_inputs()` returns `Some(FirstFinderStageUnconsumedInputs)` holding all eight submitted move-only single-use wrappers unchanged by move.
//! - `BRANCH-CALL-DISPATCH-FRESH-OR-RESUME-SUCCESS@v2`: Condition: `deps.get(params.identifier)` returns `Some(member)`, `payload` carries `Fresh(ForegroundIngest | DurableBootstrap)` or `ResumeByKey`, and `member.invoke(params.port_params, payload)` resolves to `Ok(output)`.
//!   Decision: invokes the registered `dyn IFirstFinderStagePort` member inside the instrumented `tracing` span (`tracing::Instrument::instrument`, holding zero span enter guards or lock guards across `.await`), emits a secret-free `tracing` success outcome event carrying elapsed telemetry duration, `output.kind().name()`, and `output.output_form()`, and returns `Ok(output)` directly with zero per-function return wrapper (`FF-01` to `FF-09`, `CR-05`).
//!   Dependency: `FirstFinderStageCallDeps::get`, `IFirstFinderStagePort::invoke` and `FirstFinderStageOutput::{kind, output_form}` from [`crate::port`], `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::info!`.
//!   Outcome: returns a `Send` `FirstFinderStageCallFuture` resolving directly to `Ok(FirstFinderStageOutput)` (`ForegroundCasServed`, `BootstrapCompleted`, or `BootstrapCheckpointRecorded`).
//! - `BRANCH-CALL-DISPATCH-ERROR-PROPAGATION@v2`: Condition: `deps.get(params.identifier)` returns `Some(member)` and `member.invoke(params.port_params, payload)` resolves to `Err(error)` carrying either an opaque `MemberSource` or a closed `RefusalDetail`, with or without moved `FirstFinderStageUnconsumedInputs`.
//!   Decision: emits a secret-free `tracing` error outcome event inside the instrumented span carrying elapsed telemetry duration, `disposition`, `phase`, `failed_capability`, `recovery_action`, `cause_kind`, optional `refusal_detail_kind`, and form-descriptor-only `unconsumed_inputs_summary` (zero raw secret bytes), and propagates `Err(error)` intact without wrapping, stripping opaque member sources, or dropping moved single-use inputs.
//!   Dependency: `FirstFinderStageCallDeps::get`, `IFirstFinderStagePort::invoke` from [`crate::port`], `FirstFinderStageError` accessors from [`crate::error`], `tracing::info_span!`, `tracing::Instrument::instrument`, and `tracing::warn!`.
//!   Outcome: returns a `Send` `FirstFinderStageCallFuture` resolving directly to the exact `Err(FirstFinderStageError)` raised by the member.
//!
//! Branches (`FirstFinderStageContractSection`, `FirstFinderStageEmittedProductSlot`, and `FirstFinderStageContractViolation::fmt` / `std::error::Error::source` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-ENUM-ORDER-AND-SPELLING`: Condition: `ALL`, `Ord`, and `name(self)` are inspected across `FirstFinderStageContractSection` and `FirstFinderStageEmittedProductSlot`.
//!   Decision: derived `Ord` ranks each closed enum in strictly ascending `ALL` order and exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name()` returns distinct static spellings.
//! - `BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE`: Condition: any `FirstFinderStageContractViolation` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders deterministic secret-free diagnostic text solely from closed identifier spellings (`name()`), form descriptors, and integer counts, and returns `Some(inner.as_ref())` on `InvalidPortParams`, `AcceptedCaseRefused`, and `AtBoundFormRefused` and `None` on all remaining variants.
//!   Dependency: closed identifier `name()` accessors and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free contract-violation diagnostic message and preserves inner validation/acceptance causality intact.
//!
//! Branches (`run_first_finder_stage_producer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-BATCH`: Condition: `payload.cases` is empty or exceeds `MAX_CONTRACT_RUNNER_CASES` (`256`), or a case's `(plan_parameters, target_phase, lifecycle_action)` fails `FirstFinderStagePortParams::try_new`.
//!   Decision: refuses empty, oversized, or invalid-params producer contract batches ahead of stage dispatch.
//!   Dependency: `FirstFinderStagePortParams::try_new` from [`crate::port`].
//!   Outcome: returns `Err(EmptyCaseBatch | CaseBatchExceedsMaximum | InvalidPortParams)`.
//! - `BRANCH-PRODUCER-CONTRACT-ACCEPTANCE-OR-PAYLOAD-MISMATCH`: Condition: `admit_first_finder_stage_composition` refuses a declared accepted producer case, or a `Fresh` payload's actual slot form descriptors disagree with `case.input_forms` (`ForegroundIngest`, `DeploymentBootstrap`, `EscrowKemAndDelivery`, or `RegistrationAndSeeding`).
//!   Decision: enforces pre-run acceptance and payload-to-bundle alignment across [`crate::acceptance`] and [`crate::port`] before invoking the member under test.
//!   Dependency: `admit_first_finder_stage_composition` from [`crate::acceptance`] and `ForegroundIngestInput` / `FirstFinderDurableBootstrapInput` form accessors from [`crate::port`].
//!   Outcome: returns `Err(AcceptedCaseRefused | PayloadFormBundleMismatch)`.
//! - `BRANCH-PRODUCER-CONTRACT-INVOCATION-OR-OUTPUT-CONFORMANCE-FAILURE`: Condition: `call_first_finder_stage` returns `Err(error)` on an accepted case, emits a `FirstFinderStageOutput` whose `output_form()` disagrees with the computed form in `FirstFinderStageAcceptedOutputForms`, or any emitted boundary product fails its owning package's `decode_receipt` conformance check (`plaintext_root`, `deployment_id`, `hash_card`, `ciphertext_root`, `sidecar_root`, `ciphertext_locators`, `sidecar_locators`, `self_grant_envelope`, `self_grant_interval`, or checkpoint `fencing_token` agreement).
//!   Decision: checks emitted output form equality and executes every owning product package's receipt decoder against the computed form descriptors (`FF-01` to `FF-09`, `CR-05`).
//!   Dependency: `call_first_finder_stage`, `FirstFinderStageAcceptedOutputForms` from [`crate::acceptance`], `MerkleRootProduct::decode_receipt` from [`protocol_products::merkle_commitment`], `DeploymentId::decode_receipt` and `IntervalIndex::decode_receipt` from [`protocol_products::deployment_identity`], `DeploymentHashCardProduct::decode_receipt` from [`protocol_products::compatibility_suite`], `SwarmLocatorProduct::decode_receipt` from [`protocol_products::swarm_locators`], `EnvelopeProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`], and `SettlementOutcomeEnvelope::fencing_token` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(AcceptedInvocationFailed | EmittedOutputFormDisagreement | EmittedProductConformanceFailed)`.
//! - `BRANCH-PRODUCER-CONTRACT-PASS`: Condition: every accepted producer case (`1..=MAX_CONTRACT_RUNNER_CASES`) passes pre-run acceptance, succeeds through `call_first_finder_stage`, matches its computed `FirstFinderStageOutputForm`, and passes every emitted product's receipt-decoder conformance check.
//!   Decision: aggregates verified case count, distinct emitted output forms, and distinct exercised invocation kinds (`Fresh`, `ResumeByKey`) into `FirstFinderStageProducerContractReport`.
//!   Dependency: `admit_first_finder_stage_composition`, `call_first_finder_stage`, and owning product `decode_receipt` checks.
//!   Outcome: returns `Ok(FirstFinderStageProducerContractReport)`.
//!
//! Branches (`run_first_finder_stage_consumer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-BATCH`: Condition: any of `payload.accepted_cases`, `payload.unaccepted_form_cases`, `payload.boundary_bound_cases`, or `payload.malformed_value_cases` is empty or exceeds `MAX_CONTRACT_RUNNER_CASES` (`256`), or a case fails `FirstFinderStagePortParams::try_new`.
//!   Decision: refuses empty, oversized, or invalid-params consumer contract batches so no required consumer-contract category is omitted.
//!   Dependency: `FirstFinderStagePortParams::try_new` from [`crate::port`].
//!   Outcome: returns `Err(EmptyCaseBatch | CaseBatchExceedsMaximum | InvalidPortParams)`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-BOUND-FAILURE`: Condition: any `payload.accepted_cases` entry fails acceptance, payload-to-bundle alignment, `call_first_finder_stage`, or emitted output conformance; or any `payload.boundary_bound_cases` entry refuses the at-bound descriptor pair or erroneously admits the just-outside-bound descriptor pair.
//!   Decision: enforces accepted multi-input form success plus exact declared-bound acceptance and just-outside-bound refusal.
//!   Dependency: `admit_first_finder_stage_composition` from [`crate::acceptance`] and `call_first_finder_stage`.
//!   Outcome: returns `Err(AcceptedCaseRefused | PayloadFormBundleMismatch | AcceptedInvocationFailed | EmittedOutputFormDisagreement | EmittedProductConformanceFailed | AtBoundFormRefused | OutOfBoundFormAdmitted)`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-VIOLATION`: Condition: any `payload.unaccepted_form_cases` entry is erroneously admitted by `admit_first_finder_stage_composition`, or its optional `runtime_invocation` succeeds, returns a disposition other than `FirstFinderStageDisposition::ValueRefusal`, fails to return `FirstFinderStageRefusalDetail::ReceiptFormRefusal`, or omits `FirstFinderStageUnconsumedInputs` or returns a `FirstFinderStageUnconsumedInputsSummary` disagreeing with the submitted `Fresh(DurableBootstrap)` single-use slots on refusal.
//!   Decision: verifies pre-run and runtime receipt-form refusal of every unaccepted closed form-descriptor variant and verifies move recovery and `FirstFinderStageUnconsumedInputsSummary` equality across all eight single-use slots on `Fresh(DurableBootstrap)` receipt refusal.
//!   Dependency: `admit_first_finder_stage_composition` from [`crate::acceptance`], `call_first_finder_stage`, and `FirstFinderStageError::{disposition, refusal_detail, unconsumed_inputs_summary, into_unconsumed_inputs}` from [`crate::error`].
//!   Outcome: returns `Err(UnacceptedFormAdmitted | UnacceptedRuntimeSucceeded | UnacceptedRuntimeWrongDisposition | UnacceptedRuntimeNotReceiptFormRefusal | MissingSingleUseRecovery | SingleUseRecoverySummaryMismatch)`.
//! - `BRANCH-CONSUMER-CONTRACT-MALFORMED-VALUE-VIOLATION`: Condition: any `payload.malformed_value_cases` entry is refused by `admit_first_finder_stage_composition`, succeeds on `call_first_finder_stage`, returns a disposition other than `FirstFinderStageDisposition::ValueRefusal`, or omits `FirstFinderStageUnconsumedInputs` or returns a `FirstFinderStageUnconsumedInputsSummary` disagreeing with the submitted `Fresh(DurableBootstrap)` single-use slots on `ValueRefusal`.
//!   Decision: proves malformed encodings and invalid values under accepted form descriptors fail closed with `ValueRefusal` and return `FirstFinderStageUnconsumedInputs` by move with matching `FirstFinderStageUnconsumedInputsSummary`.
//!   Dependency: `admit_first_finder_stage_composition` from [`crate::acceptance`], `call_first_finder_stage`, and `FirstFinderStageError::{disposition, unconsumed_inputs_summary, into_unconsumed_inputs}` from [`crate::error`].
//!   Outcome: returns `Err(AcceptedCaseRefused | MalformedInputSucceeded | MalformedInputWrongDisposition | MissingSingleUseRecovery | SingleUseRecoverySummaryMismatch)`.
//! - `BRANCH-CONSUMER-CONTRACT-PASS`: Condition: every accepted form case succeeds with conformant output, every unaccepted form case is refused (including `ValueRefusal` + `ReceiptFormRefusal` + verified single-use move recovery summary on every runtime invocation), every bound pair admits at-bound and refuses just-outside-bound, and every malformed-value case under an accepted form fails with `ValueRefusal` and recovers `FirstFinderStageUnconsumedInputs` by move with matching summary.
//!   Decision: aggregates verified counts across all four consumer-contract categories and verified single-use recoveries into `FirstFinderStageConsumerContractReport`.
//!   Dependency: `admit_first_finder_stage_composition`, `call_first_finder_stage`, and `FirstFinderStageError` inspection and move extraction.
//!   Outcome: returns `Ok(FirstFinderStageConsumerContractReport)`.
//!
//! Branches (secret-free form-descriptor-only `std::fmt::Debug` on call deps and contract payload structs):
//! - `BRANCH-CALL-DIAGNOSTICS-SECRET-FREE`: Condition: `FirstFinderStageCallDepsParams`, `FirstFinderStageCallDeps`, `FirstFinderStageContractDeps`, `FirstFinderStageProducerContractCase`, `FirstFinderStageProducerContractPayload`, `FirstFinderStageUnacceptedInvocation`, `FirstFinderStageUnacceptedFormCase`, `FirstFinderStageMalformedInputCase`, or `FirstFinderStageConsumerContractPayload` is formatted via `std::fmt::Debug`.
//!   Decision: formats exclusively closed identifier spellings (`name()`), form descriptors, and case counts with zero concrete type leakage and zero raw secret bytes (`CR-05`).
//!   Dependency: `FirstFinderStageIdentifier::name`, contained form-descriptor-only `Debug` implementations, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes a deterministic secret-free diagnostic string and returns `std::fmt::Result`.

#[cfg(any(test, feature = "test-support"))]
mod contract_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_fmt;
#[cfg(any(test, feature = "test-support"))]
mod contract_runners;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_refusals;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_producer_conformance;
#[cfg(test)]
mod test_producer_contract;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_runners::{
    run_first_finder_stage_consumer_contract, run_first_finder_stage_producer_contract,
};
pub use self::dispatch::call_first_finder_stage;
pub use self::interface::{
    CallFirstFinderStageFn, FirstFinderStageCallDeps, FirstFinderStageCallDepsParams,
    FirstFinderStageCallParams, FirstFinderStageCallPayload, FirstFinderStageCallReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    FirstFinderStageBoundCheckCase, FirstFinderStageConsumerContractFn,
    FirstFinderStageConsumerContractFuture, FirstFinderStageConsumerContractParams,
    FirstFinderStageConsumerContractPayload, FirstFinderStageConsumerContractReport,
    FirstFinderStageConsumerContractReturn, FirstFinderStageContractDeps,
    FirstFinderStageContractSection, FirstFinderStageContractViolation,
    FirstFinderStageEmittedProductSlot, FirstFinderStageMalformedInputCase,
    FirstFinderStageProducerContractCase, FirstFinderStageProducerContractFn,
    FirstFinderStageProducerContractFuture, FirstFinderStageProducerContractParams,
    FirstFinderStageProducerContractPayload, FirstFinderStageProducerContractReport,
    FirstFinderStageProducerContractReturn, FirstFinderStageUnacceptedFormCase,
    FirstFinderStageUnacceptedInvocation, MAX_CONTRACT_RUNNER_CASES,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    FirstFinderStageBoundCheckCaseOverrides, FirstFinderStageCallDepsOverrides,
    FirstFinderStageCallDepsParamsOverrides, FirstFinderStageCallParamsOverrides,
    FirstFinderStageConsumerContractParamsOverrides,
    FirstFinderStageConsumerContractPayloadOverrides,
    FirstFinderStageConsumerContractReportOverrides, FirstFinderStageContractDepsOverrides,
    FirstFinderStageMalformedInputCaseOverrides, FirstFinderStageProducerContractCaseOverrides,
    FirstFinderStageProducerContractParamsOverrides,
    FirstFinderStageProducerContractPayloadOverrides,
    FirstFinderStageProducerContractReportOverrides, FirstFinderStageUnacceptedFormCaseOverrides,
    FirstFinderStageUnacceptedInvocationOverrides, build_first_finder_stage_bound_check_case,
    build_first_finder_stage_call_deps, build_first_finder_stage_call_deps_params,
    build_first_finder_stage_call_params, build_first_finder_stage_consumer_contract_params,
    build_first_finder_stage_consumer_contract_payload,
    build_first_finder_stage_consumer_contract_report, build_first_finder_stage_contract_deps,
    build_first_finder_stage_malformed_input_case, build_first_finder_stage_producer_contract_case,
    build_first_finder_stage_producer_contract_params,
    build_first_finder_stage_producer_contract_payload,
    build_first_finder_stage_producer_contract_report,
    build_first_finder_stage_unaccepted_form_case, build_first_finder_stage_unaccepted_invocation,
    mock_call_first_finder_stage, mock_run_first_finder_stage_consumer_contract,
    mock_run_first_finder_stage_producer_contract,
};
