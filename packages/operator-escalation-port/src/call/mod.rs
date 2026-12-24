//! Single `operator-escalation-port` family call entrypoint dispatching by `OperatorEscalationIdentifier` over injected `IOperatorEscalationPort` bindings across `Fresh` and `ResumeByKey` invocation envelopes, alongside reusable `test-support` producer and consumer contract test runners.
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], upstream custody wrappers and idempotency primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and deployment-identity, Merkle-commitment, key-commitment, credential-form, and explicit-nonce intent and voucher product forms in [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
#![cfg_attr(
    test,
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//! This family-call folder is the sole production entrypoint through which `plan-orchestrator` and composition-root completers invoke `operator-escalation-port`; callers receive only `OperatorEscalationOutput` or `OperatorEscalationError` directly and never receive an implementing adapter or vendor handle.
//! Because incident-alert and acknowledgement-receipt products in [`crate::declaration`] and boundary envelopes in [`crate::port`] carry zero `SecretWrapper` values from [`boundary_wrappers::secret_wrapper`] and zero move-only `SingleUseWrapper` values from [`boundary_wrappers::single_use_wrapper`], pre-effect and post-admission refusals carry zero raw secrets and zero single-use wrapper move-recovery state on `OperatorEscalationError` from [`crate::error`].
//!
//! Requirements:
//! - `XA-04@v3`
//! - `RO-05@v3`
//!
//! Architectural surface and owned types (with zero production `Default` derives, zero per-function family return wrappers, and zero shared prefix or suffix across every closed enum's variants):
//! - Production family-call collaborator map, four-slot input objects, direct return and future aliases, and primary entrypoint:
//!   - `OperatorEscalationPortHandle` (`std::sync::Arc<dyn IOperatorEscalationPort>` over [`crate::port`]) and `OperatorEscalationMemberMap` (`std::collections::BTreeMap<OperatorEscalationIdentifier, OperatorEscalationPortHandle>` over [`crate::declaration`]):
//!     Keys constructed dynamic-dispatch port handles by closed-set `OperatorEscalationIdentifier` inside a deterministic `BTreeMap` (never `HashMap` or text keys) so member lookup and diagnostic iteration remain reproducible across runs while hiding concrete and adapter types behind `IOperatorEscalationPort`.
//!   - `OperatorEscalationCallDeps` (`Clone`; `{ pub members: OperatorEscalationMemberMap }`):
//!     Holds exclusively the constructed `IOperatorEscalationPort` member bindings invoked by `call_operator_escalation`, keeping collaborator authority separate from `params` and omitting production `Default`.
//!   - `OperatorEscalationCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: OperatorEscalationIdentifier, pub plan_params: OperatorEscalationPlanParams }` over [`crate::declaration`]):
//!     Pairs the stage's admitted member selection (`identifier`) with its stage control parameters (`plan_params` fixing expected incident kind and protocol profile) under derived total ordering.
//!   - `OperatorEscalationCallPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; `{ pub idempotency_key: StageIdempotencyKey, pub envelope: OperatorEscalationInvocationEnvelope }` over [`boundary_wrappers::idempotency_primitives`] and [`crate::port`]):
//!     Supplies run-scoped `StageIdempotencyKey` alongside `OperatorEscalationInvocationEnvelope` (`Fresh(OperatorEscalationInput)` or `ResumeByKey`) reused directly from [`crate::port`] without redeclaring boundary input or envelope types.
//!   - `OperatorEscalationCallReturn` (`Result<OperatorEscalationOutput, OperatorEscalationError>` over [`crate::port`] and [`crate::error`]), `OperatorEscalationCallFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = OperatorEscalationCallReturn> + Send + 'a>>`), and `OperatorEscalationCallFn` (`for<'a> fn(&'a OperatorEscalationCallDeps, OperatorEscalationCallParams, OperatorEscalationCallPayload) -> OperatorEscalationCallFuture<'a>`):
//!     Names the direct two-arm family outcome, the heap-allocated `Send` future, and the standalone four-slot function-pointer signature in `interface.rs`, implemented by `pub fn call_operator_escalation<'a>(deps: &'a OperatorEscalationCallDeps, params: OperatorEscalationCallParams, payload: OperatorEscalationCallPayload) -> OperatorEscalationCallFuture<'a>`.
//!   - Direct workspace instrumentation and pre-dispatch acceptance rationale (`XA-04@v3`, `RO-05@v3`):
//!     `call_operator_escalation` executes inside a direct workspace instrumentation span carrying the run key (`payload.idempotency_key.correlation_id()`), stage identifier (`payload.idempotency_key.stage_identity_digest()` and `payload.idempotency_key.scope_kind().name()`), and member identifier (`params.identifier.name()`), emitting a structured secret-free outcome event on every exit path carrying elapsed `duration_us` (`#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant`, `0_u64` on `wasm32`) alongside canonical `.name()` spellings (`disposition`, optional `refusal_kind`, `degraded_dependency`, `recovery_action`, and alert/receipt form descriptors) and zero `Debug`-formatted identifiers or raw secrets.
//!     Instrumentation assertions in `#[cfg(test)]` tests capture and verify all spans and outcome events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks; `RO-05@v3`).
//!     On `OperatorEscalationInvocationEnvelope::Fresh`, `call_operator_escalation` runs pre-dispatch slot-form acceptance via `accept_operator_escalation` in [`crate::acceptance`] against `params.identifier.canonical_declaration()` and `params.plan_params` so plan-disagreeing alert descriptors fail closed as `ReceiptFormRefusal` before crossing into `IOperatorEscalationPort::escalate_incident`, while member-specific narrower declaration checks and `ResumeByKey` store-custody replay delegate directly to the selected `IOperatorEscalationPort` handle.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, standalone function mocks, and reusable producer and consumer contract test runners:
//!   - Family-call builders and function mock: `OperatorEscalationCallDepsOverrides` (`Default`), `build_operator_escalation_call_deps`, `OperatorEscalationCallParamsOverrides` (`Default`), `build_operator_escalation_call_params`, `OperatorEscalationCallPayloadOverrides` (`Default`), `build_operator_escalation_call_payload`, and `mock_call_operator_escalation` (matching `OperatorEscalationCallFn` with zero configuration wrappers or call-recording state).
//!   - Contract-runner sample bounds and closed-set classifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL` in strictly ascending `Ord` order, and `const fn name(self) -> &'static str` with zero wildcard arms):
//!     - `MIN_CONTRACT_SAMPLES_PER_FORM` (`1_u32`), `MAX_CONTRACT_SAMPLES_PER_FORM` (`256_u32`), and builder default `DEFAULT_CONTRACT_SAMPLES_PER_FORM` (`16_u32`).
//!     - `ProducerContractEnvelopeCoverage` (`SingleFreshPass`, `WithResumeReplay`, spellings `"single_fresh_pass"` and `"with_resume_replay"`) and `ContractCaseKind` (`UnacceptedMemberForm`, `PlanDisagreeingSlotForm`, `OutOfBoundsSecretLength`, `MemoryOnlySecretCustody`, `OutOfBoundsSingleUseLength`, `MemoryOnlySingleUseCustody`, `OutOfBoundsAttemptCount`, `OutOfBoundsCompensationTrail`, `OversizedAlertEncoding`, `MalformedAlertEncoding`, spellings `"unaccepted_member_form"` through `"malformed_alert_encoding"`).
//!   - Contract-runner input, summary-output, and error types:
//!     - `OperatorEscalationContractRunnerParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub declaration: OperatorEscalationMemberDeclaration, pub sample_count_per_form: u32, pub deterministic_seed: u64 }` over [`crate::declaration`], where `declaration` carries `declared_inner_dependencies: BTreeSet<OperatorEscalationInnerDependencyKind>` built from `OperatorEscalationTypedDeclarationParams` or `OperatorEscalationMemberDeclarationParams`), `OperatorEscalationProducerContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub envelope_coverage: ProducerContractEnvelopeCoverage }`), and unit struct `OperatorEscalationConsumerContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub struct OperatorEscalationConsumerContractPayload;`).
//!     - `OperatorEscalationProducerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: OperatorEscalationIdentifier, pub verified_alert_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>, pub fresh_invocations_verified: u32, pub resume_invocations_verified: u32 }`) and `OperatorEscalationConsumerContractSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: OperatorEscalationIdentifier, pub verified_accepted_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>, pub verified_refused_forms: BTreeSet<OperatorEscalationAlertFormDescriptor>, pub accepted_samples_verified: u32, pub boundary_cases_verified: u32, pub malformed_cases_verified: u32 }`).
//!     - `OperatorEscalationContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc` or `Rc`):
//!       - Configuration, wiring, and upstream-callee variants: `SampleCountOutOfBounds { actual_samples: u32, min_samples: u32, max_samples: u32 }`, `MissingMemberHandle { identifier: OperatorEscalationIdentifier }`, `Declaration(OperatorEscalationDeclarationError)`, `Acceptance(OperatorEscalationCompositionRefusal)`, and `GeneratorExhausted { alert_form: OperatorEscalationAlertFormDescriptor }`.
//!       - Producer-conformance variants: `UnexpectedCallFailure { alert_form: OperatorEscalationAlertFormDescriptor, error: OperatorEscalationError }`, `MismatchedReceiptForm { expected_receipt_form: OperatorEscalationReceiptFormDescriptor, actual_receipt_form: OperatorEscalationReceiptFormDescriptor }`, `ReceiptDecode { expected_receipt_form: OperatorEscalationReceiptFormDescriptor, source: OperatorEscalationDeclarationError }`, and `UnexpectedResumeDisposition { expected_disposition: EscalationRecordDisposition, actual_disposition: EscalationRecordDisposition }`.
//!       - Consumer-refusal variants: `UnexpectedCallAcceptance { alert_form: OperatorEscalationAlertFormDescriptor, case_kind: ContractCaseKind }`, `UnexpectedErrorDisposition { alert_form: OperatorEscalationAlertFormDescriptor, expected_disposition: OperatorEscalationDisposition, actual_disposition: OperatorEscalationDisposition }`, and `UnexpectedRefusalDetail { expected_slot: OperatorEscalationInputSlot, expected_received_form: OperatorEscalationAlertFormDescriptor, actual_error: OperatorEscalationError }`.
//!   - Reusable producer and consumer contract test runners returning named `Send` futures (so adapter test targets await real async IPC transports without thread-blocking spin loops while in-package `std` tests poll ready futures without an external runtime dependency):
//!     - `OperatorEscalationProducerContractReturn` (`Result<OperatorEscalationProducerContractSuccessReturn, OperatorEscalationContractError>`), `OperatorEscalationProducerContractFuture<'a>`, `OperatorEscalationProducerContractFn`, and `run_operator_escalation_producer_contract`:
//!       Verifies over deterministic seeded `arb_operator_escalation_alert_product_for_form` instances across every accepted alert form that `call_operator_escalation` emits `OperatorEscalationOutput` matching `accept_operator_escalation`'s computed `emitted_receipt_form` and passing `OperatorEscalationReceiptProduct::decode_receipt` with `NewlyRecorded` on `Fresh` and `DeduplicatedReplay` on `ResumeByKey` under `WithResumeReplay`.
//!     - `OperatorEscalationConsumerContractReturn` (`Result<OperatorEscalationConsumerContractSuccessReturn, OperatorEscalationContractError>`), `OperatorEscalationConsumerContractFuture<'a>`, `OperatorEscalationConsumerContractFn`, and `run_operator_escalation_consumer_contract`:
//!       Verifies across consumed product forms from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`] that every accepted form succeeds and every unaccepted `OperatorEscalationAlertFormDescriptor` variant or plan-disagreeing slot descriptor fails with `ValueRefusal` and `ReceiptFormRefusal`.
//!       Also verifies for each accepted form that acceptance holds at each declared bound (`MIN_SECRET_BYTE_LENGTH`, `MAX_SECRET_BYTE_LENGTH`, `MIN_SINGLE_USE_BYTE_LENGTH`, `MAX_SINGLE_USE_BYTE_LENGTH`, `MIN_ESCALATION_ATTEMPT_COUNT`, `MAX_ESCALATION_ATTEMPT_COUNT`, and on compensation forms `MIN_COMPENSATION_TRAIL_STEPS` and `MAX_COMPENSATION_TRAIL_STEPS`) while refusal holds just outside each bound, on `MemoryOnly` custody descriptors, and above `MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES`, and that every corrupt encoding from `arb_malformed_operator_escalation_alert_product_for_form` fails closed with `ValueRefusal`.
//!     - Contract-runner builders and function mocks: `OperatorEscalationContractRunnerParamsOverrides`, `build_operator_escalation_contract_runner_params` (defaulting `declaration` to `OperatorEscalationIdentifier::Ipc.canonical_declaration()` carrying `BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL)`), `OperatorEscalationProducerContractPayloadOverrides`, `build_operator_escalation_producer_contract_payload`, `OperatorEscalationConsumerContractPayloadOverrides`, `build_operator_escalation_consumer_contract_payload`, `OperatorEscalationProducerContractSuccessReturnOverrides`, `build_operator_escalation_producer_contract_success_return`, `OperatorEscalationConsumerContractSuccessReturnOverrides`, `build_operator_escalation_consumer_contract_success_return`, `mock_run_operator_escalation_producer_contract`, and `mock_run_operator_escalation_consumer_contract`.
//!
//! Branches (`call_operator_escalation`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses dispatch generically without matching on `params.identifier` (so adding a further member to `OperatorEscalationIdentifier` modifies zero lines in `call`) before inspecting `payload.envelope` or performing any process-boundary side effect.
//!   Constructs `OperatorEscalationError` with `OperatorEscalationDisposition::PreEffectFailure`, `OperatorEscalationErrorCause::RefusalDetail(OperatorEscalationRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`, `degraded_dependency: DegradedDependencyKind::LocalIpcChannel`, `recovery_action: OperatorRecoveryAction::RunGuidedRepair`, `member_identifier: None`, `idempotency_key: Some(payload.idempotency_key)`, and `escalated_capability: None` (with zero single-use wrapper recovery state because `OperatorEscalationInvocationEnvelope` holds zero `SingleUseWrapper` inputs).
//!   Dependency: `BTreeMap::get`, `OperatorEscalationIdentifier::name` in [`crate::declaration`], `StageIdempotencyKey` accessors in [`boundary_wrappers::idempotency_primitives`], and `OperatorEscalationError::new` in [`crate::error`].
//!   Outcome: emits the secret-free failure event in the family-call instrumentation span (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(OperatorEscalationError)` (`OperatorEscalationDisposition::PreEffectFailure`, `OperatorEscalationRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`).
//! - `BRANCH-CALL-FRESH-UNACCEPTED-ALERT-FORM@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)`, `payload.envelope` is `OperatorEscalationInvocationEnvelope::Fresh(input)`, and `accept_operator_escalation` over `params.identifier.canonical_declaration()` and `params.plan_params` (under `Resumable` finality, `StrictlyDownstream`, `CrashRepetitionAdmitted`, `incident_alert_form: input.incident_alert.form_descriptor()`, and `upstream_descriptors: None`) returns `Err(_)` because `input.incident_alert.form_descriptor()` disagrees with `params.plan_params.expected_alert_form()` or is unsupported by `params.identifier`'s canonical declaration.
//!   Decision: refuses the mismatched `OperatorEscalationInputSlot::IncidentAlert` form descriptor ahead of payload decoding or port invocation, constructing `OperatorEscalationError` with `OperatorEscalationDisposition::ValueRefusal`, `OperatorEscalationErrorCause::RefusalDetail(OperatorEscalationRefusalDetail::ReceiptFormRefusal { expected_slot: OperatorEscalationInputSlot::IncidentAlert, received_form: input.incident_alert.form_descriptor() })`, `degraded_dependency: DegradedDependencyKind::LocalIpcChannel`, `recovery_action: OperatorRecoveryAction::RunGuidedRepair`, `member_identifier: Some(params.identifier)`, `idempotency_key: Some(payload.idempotency_key)`, and `escalated_capability: None`.
//!   Dependency: `BTreeMap::get`, `OperatorEscalationIdentifier::canonical_declaration` and `OperatorEscalationAlertProduct::form_descriptor` in [`crate::declaration`], `accept_operator_escalation` in [`crate::acceptance`], and `OperatorEscalationError::new` in [`crate::error`].
//!   Outcome: emits the secret-free failure event in the family-call instrumentation span (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(OperatorEscalationError)` (`OperatorEscalationDisposition::ValueRefusal`, `OperatorEscalationRefusalDetail::ReceiptFormRefusal { expected_slot: OperatorEscalationInputSlot::IncidentAlert, received_form }`).
//! - `BRANCH-CALL-FRESH-PORT-ERROR@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `OperatorEscalationInvocationEnvelope::Fresh(input)` passing pre-dispatch `accept_operator_escalation`, and `member.escalate_incident(EscalateIncidentParams { plan_params: params.plan_params }, EscalateIncidentPayload { idempotency_key: payload.idempotency_key, envelope: OperatorEscalationInvocationEnvelope::Fresh(input) }).await` returns `Err(error)`.
//!   Decision: clones the `OperatorEscalationPortHandle` (`Arc<dyn IOperatorEscalationPort>`) ahead of `.await`, awaits the member future, and surfaces the member's `OperatorEscalationError` across `ValueRefusal`, `PreEffectFailure`, `AmbiguousInFlightFailure`, and `SettledPostEffectFailure` (preserving opaque `MemberSource` downcasting and `RefusalDetail` intact) without wrapping or altering it.
//!   Dependency: `BTreeMap::get`, `accept_operator_escalation` in [`crate::acceptance`], `IOperatorEscalationPort::escalate_incident` in [`crate::port`], and `OperatorEscalationError` inspection accessors in [`crate::error`].
//!   Outcome: emits the secret-free failure event (`disposition`, optional `refusal_kind`, `degraded_dependency`, and `recovery_action` canonical `.name()` spellings) in the family-call instrumentation span (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(error)` unchanged.
//! - `BRANCH-CALL-FRESH-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `OperatorEscalationInvocationEnvelope::Fresh(input)` passing pre-dispatch `accept_operator_escalation`, and `member.escalate_incident(EscalateIncidentParams { plan_params: params.plan_params }, EscalateIncidentPayload { idempotency_key: payload.idempotency_key, envelope: OperatorEscalationInvocationEnvelope::Fresh(input) }).await` returns `Ok(output)`.
//!   Decision: forwards the member's secret-free `OperatorEscalationOutput` directly with zero per-function return wrapper.
//!   Dependency: `BTreeMap::get`, `accept_operator_escalation` in [`crate::acceptance`], `IOperatorEscalationPort::escalate_incident` in [`crate::port`], and `OperatorEscalationReceiptProduct::form_descriptor` in [`crate::declaration`].
//!   Outcome: emits the secret-free completion event (carrying canonical alert and acknowledgement-receipt form-descriptor `.name()` spellings) in the family-call instrumentation span (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Ok(output)`.
//! - `BRANCH-CALL-RESUME-BY-KEY-PORT-ERROR@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `OperatorEscalationInvocationEnvelope::ResumeByKey`, and `member.escalate_incident(EscalateIncidentParams { plan_params: params.plan_params }, EscalateIncidentPayload { idempotency_key: payload.idempotency_key, envelope: OperatorEscalationInvocationEnvelope::ResumeByKey }).await` returns `Err(error)`.
//!   Decision: dispatches key-only resumption directly to the selected `IOperatorEscalationPort` member under `payload.idempotency_key` and `params.plan_params` and propagates the member's `OperatorEscalationError` (including `LiveLeaseConflict`, `ReplayedFailure`, or live `MemberSource`) intact.
//!   Dependency: `BTreeMap::get`, `IOperatorEscalationPort::escalate_incident` in [`crate::port`], and `OperatorEscalationError` inspection accessors in [`crate::error`].
//!   Outcome: emits the secret-free failure event in the family-call instrumentation span (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(error)` unchanged.
//! - `BRANCH-CALL-RESUME-BY-KEY-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `OperatorEscalationInvocationEnvelope::ResumeByKey`, and `member.escalate_incident(EscalateIncidentParams { plan_params: params.plan_params }, EscalateIncidentPayload { idempotency_key: payload.idempotency_key, envelope: OperatorEscalationInvocationEnvelope::ResumeByKey }).await` returns `Ok(output)`.
//!   Decision: dispatches key-only resumption directly to the selected `IOperatorEscalationPort` member and forwards the replayed or completed `OperatorEscalationOutput` directly.
//!   Dependency: `BTreeMap::get`, `IOperatorEscalationPort::escalate_incident` in [`crate::port`], and `OperatorEscalationReceiptProduct::form_descriptor` in [`crate::declaration`].
//!   Outcome: emits the secret-free completion event (carrying `output.acknowledgement_receipt.form_descriptor().name()`) in the family-call instrumentation span (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Ok(output)`.
//!
//! Branches (canonical closed-set ordering on `OperatorEscalationCallParams`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `OperatorEscalationCallParams` values are compared through `PartialOrd` or `Ord` or inserted into `BTreeSet` across distinct `identifier` and `plan_params` combinations.
//!   Decision: derived `Ord` orders `OperatorEscalationCallParams` deterministically by `identifier` (`OperatorEscalationIdentifier::ALL` ascending `wire_code` order) and then by `plan_params` (`expected_incident_kind`, then `expected_protocol_profile`).
//!   Dependency: `Ord::cmp` over `OperatorEscalationIdentifier` and `OperatorEscalationPlanParams` in [`crate::declaration`].
//!   Outcome: returns deterministic `std::cmp::Ordering` matching `BTreeSet` iteration order.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_runners;
#[cfg(any(test, feature = "test-support"))]
mod mock_default_port;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_resume;

#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    ContractCaseKind, DEFAULT_CONTRACT_SAMPLES_PER_FORM, MAX_CONTRACT_SAMPLES_PER_FORM,
    MIN_CONTRACT_SAMPLES_PER_FORM, OperatorEscalationConsumerContractFn,
    OperatorEscalationConsumerContractFuture, OperatorEscalationConsumerContractPayload,
    OperatorEscalationConsumerContractReturn, OperatorEscalationConsumerContractSuccessReturn,
    OperatorEscalationContractError, OperatorEscalationContractRunnerParams,
    OperatorEscalationProducerContractFn, OperatorEscalationProducerContractFuture,
    OperatorEscalationProducerContractPayload, OperatorEscalationProducerContractReturn,
    OperatorEscalationProducerContractSuccessReturn, ProducerContractEnvelopeCoverage,
};
pub use self::interface::{
    OperatorEscalationCallDeps, OperatorEscalationCallFn, OperatorEscalationCallFuture,
    OperatorEscalationCallParams, OperatorEscalationCallPayload, OperatorEscalationCallReturn,
    OperatorEscalationMemberMap, OperatorEscalationPortHandle,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    OperatorEscalationCallDepsOverrides, OperatorEscalationCallParamsOverrides,
    OperatorEscalationCallPayloadOverrides, OperatorEscalationConsumerContractPayloadOverrides,
    OperatorEscalationConsumerContractSuccessReturnOverrides,
    OperatorEscalationContractRunnerParamsOverrides,
    OperatorEscalationProducerContractPayloadOverrides,
    OperatorEscalationProducerContractSuccessReturnOverrides, build_operator_escalation_call_deps,
    build_operator_escalation_call_params, build_operator_escalation_call_payload,
    build_operator_escalation_consumer_contract_payload,
    build_operator_escalation_consumer_contract_success_return,
    build_operator_escalation_contract_runner_params,
    build_operator_escalation_producer_contract_payload,
    build_operator_escalation_producer_contract_success_return, mock_call_operator_escalation,
    mock_run_operator_escalation_consumer_contract, mock_run_operator_escalation_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_contract::run_operator_escalation_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_contract_runners::run_operator_escalation_producer_contract;

use std::sync::Arc;
use std::time::Instant;

use tracing::Instrument;

use crate::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationAcceptanceDeps, OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload, accept_operator_escalation,
};
use crate::declaration::{
    DegradedDependencyKind, OperatorEscalationFinalityMode, OperatorEscalationInputSlot,
    OperatorRecoveryAction,
};
use crate::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
};
use crate::port::{
    EscalateIncidentParams, EscalateIncidentPayload, OperatorEscalationInvocationEnvelope,
};

use self::telemetry::{
    emit_call_failure_event, emit_fresh_success_event, emit_resume_success_event, encode_lower_hex,
};

/// Dispatches an `operator-escalation-port` invocation by [`crate::declaration::OperatorEscalationIdentifier`] across `Fresh` and `ResumeByKey` envelopes inside a secret-free workspace instrumentation span (`XA-04@v3`, `RO-05@v3`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05@v2, BRANCH-CALL-FRESH-SUCCESS@v2, BRANCH-CALL-FRESH-UNACCEPTED-ALERT-FORM@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// // Contract: call_operator_escalation dispatches matching Fresh alerts to the selected IOperatorEscalationPort member, refuses plan-disagreeing Fresh alert forms ahead of port dispatch with ReceiptFormRefusal, and refuses unregistered identifiers with UnselectedIdentifier.
/// // Arrange: an in-memory IOperatorEscalationPort bound to OperatorEscalationIdentifier::Ipc, an empty OperatorEscalationCallDeps, HostOnly UnresolvableLease plan_params, a matching HostProcessUnresolvableLease alert, and a plan-disagreeing HostProcessCompensationAlert product.
/// // Act: poll call_operator_escalation on the matching Fresh alert, on the plan-disagreeing Fresh alert, and on the empty deps map.
/// // Assert: matching call returns Ok(OperatorEscalationOutput) with HostUnresolvableLeaseRecorded, plan-disagreeing call returns Err equal to the whole expected ValueRefusal ReceiptFormRefusal OperatorEscalationError, and empty-deps call returns Err equal to the whole expected PreEffectFailure UnselectedIdentifier OperatorEscalationError.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::KeyedDigest;
/// use operator_escalation_port::call::{
///     OperatorEscalationCallDeps, OperatorEscalationCallFuture, OperatorEscalationCallParams,
///     OperatorEscalationCallPayload, OperatorEscalationMemberMap, OperatorEscalationPortHandle,
///     call_operator_escalation,
/// };
/// use operator_escalation_port::declaration::{
///     CORRELATION_ID_BYTE_LENGTH, CompensationStepSummary, CustodiedMaterialSummary,
///     DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
///     EscalationCompatibilityStatus, EscalationDiagnosticContext, EscalationProtocolProfile,
///     EscalationRecordDisposition, HostCompensationAlertView, HostUnresolvableLeaseAlertView,
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
///     OperatorEscalationAlertProductConstructorParams,
///     OperatorEscalationAlertProductReceiptParams, OperatorEscalationAlertView,
///     OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
///     OperatorEscalationInputSlot, OperatorEscalationPlanParams,
///     OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
///     OperatorEscalationReceiptProductConstructorParams, OperatorEscalationReceiptView,
///     OperatorRecoveryAction, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use operator_escalation_port::error::{
///     OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
///     OperatorEscalationTypedFailure,
/// };
/// use operator_escalation_port::port::{
///     EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
///     IOperatorEscalationPort, OperatorEscalationInput,
///     OperatorEscalationInvocationEnvelope, OperatorEscalationOutput,
///     ReconcileIncidentFuture, ReconcileIncidentOutput, ReconcileIncidentParams,
///     ReconcileIncidentPayload,
/// };
///
/// struct DocPort;
///
/// impl IOperatorEscalationPort for DocPort {
///     fn escalate_incident<'a>(
///         &'a self,
///         params: EscalateIncidentParams,
///         payload: EscalateIncidentPayload,
///     ) -> EscalateIncidentFuture<'a> {
///         Box::pin(async move {
///             match payload.envelope {
///                 OperatorEscalationInvocationEnvelope::Fresh(input) => {
///                     let decoded = input
///                         .incident_alert
///                         .decode_receipt(OperatorEscalationAlertProductReceiptParams {
///                             accepted_form: params.plan_params.expected_alert_form(),
///                         })
///                         .map_err(|err| {
///                             OperatorEscalationError::new(OperatorEscalationErrorParams {
///                                 failure: OperatorEscalationTypedFailure::MemberSource {
///                                     disposition: OperatorEscalationDisposition::ValueRefusal,
///                                     source: Box::new(err),
///                                     member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///                                 },
///                                 degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///                                 recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                                 idempotency_key: Some(payload.idempotency_key),
///                                 escalated_capability: None,
///                             })
///                         })?;
///                     let diag = decoded.diagnostic();
///                     let receipt = OperatorEscalationReceiptProduct::try_new(
///                         OperatorEscalationReceiptProductConstructorParams {
///                             form_descriptor: params.plan_params.expected_receipt_form(),
///                             view: OperatorEscalationReceiptView {
///                                 idempotency_key: diag.idempotency_key,
///                                 fencing_token: diag.fencing_token,
///                                 alert_fingerprint: diag.input_fingerprint,
///                                 failed_capability: diag.failed_capability,
///                                 degraded_dependency: diag.degraded_dependency,
///                                 compatibility_status: diag.compatibility_status,
///                                 durable_job_state: diag.durable_job_state,
///                                 recovery_action: diag.recovery_action,
///                                 record_disposition: EscalationRecordDisposition::NewlyRecorded,
///                                 recorded_at_unix_millis: diag.escalated_at_unix_millis,
///                             },
///                         },
///                     )
///                     .map_err(|err| {
///                         OperatorEscalationError::new(OperatorEscalationErrorParams {
///                             failure: OperatorEscalationTypedFailure::MemberSource {
///                                 disposition: OperatorEscalationDisposition::ValueRefusal,
///                                 source: Box::new(err),
///                                 member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///                             },
///                             degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///                             recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                             idempotency_key: Some(payload.idempotency_key),
///                             escalated_capability: None,
///                         })
///                     })?;
///                     Ok(OperatorEscalationOutput {
///                         acknowledgement_receipt: receipt,
///                     })
///                 }
///                 OperatorEscalationInvocationEnvelope::ResumeByKey => {
///                     Err(OperatorEscalationError::new(OperatorEscalationErrorParams {
///                         failure: OperatorEscalationTypedFailure::LiveLeaseConflict {
///                             member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///                         },
///                         degraded_dependency: DegradedDependencyKind::DurableStore,
///                         recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                         idempotency_key: Some(payload.idempotency_key),
///                         escalated_capability: None,
///                     }))
///                 }
///             }
///         })
///     }
///
///     fn reconcile_incident<'a>(
///         &'a self,
///         _params: ReconcileIncidentParams,
///         _payload: ReconcileIncidentPayload,
///     ) -> ReconcileIncidentFuture<'a> {
///         Box::pin(async {
///             Ok(ReconcileIncidentOutput {
///                 recorded_receipt: None,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let handle: OperatorEscalationPortHandle = Arc::new(DocPort);
/// let wired_deps = OperatorEscalationCallDeps {
///     members: BTreeMap::from([(OperatorEscalationIdentifier::Ipc, handle)]),
/// };
/// let empty_deps = OperatorEscalationCallDeps {
///     members: OperatorEscalationMemberMap::new(),
/// };
/// let call_params = OperatorEscalationCallParams {
///     identifier: OperatorEscalationIdentifier::Ipc,
///     plan_params: OperatorEscalationPlanParams {
///         expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///         expected_protocol_profile: EscalationProtocolProfile::HostOnly,
///     },
/// };
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let comp_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaCompensation,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 1 })?;
/// let fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x33_u8; 64] },
/// })?;
/// let custodied_material = CustodiedMaterialSummary {
///     custodied_secret_form: None,
///     custodied_single_use_form: None,
///     content_commitment: None,
/// };
/// let matching_alert = OperatorEscalationAlertProduct::try_new(
///     OperatorEscalationAlertProductConstructorParams {
///         form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
///         view: OperatorEscalationAlertView::HostProcessUnresolvableLease(
///             HostUnresolvableLeaseAlertView {
///                 diagnostic: EscalationDiagnosticContext {
///                     idempotency_key: stage_key,
///                     fencing_token: token,
///                     input_fingerprint: fingerprint,
///                     escalated_at_unix_millis: 1_700_000_005_000,
///                     attempt_count: 1,
///                     observed_settlement_fact: None,
///                     failed_capability: EscalatedCapabilityKind::FilesystemCommit,
///                     degraded_dependency: DegradedDependencyKind::LocalFilesystem,
///                     compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///                     durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///                     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                     custodied_material,
///                 },
///             },
///         ),
///     },
/// )?;
/// let mismatched_alert = OperatorEscalationAlertProduct::try_new(
///     OperatorEscalationAlertProductConstructorParams {
///         form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
///         view: OperatorEscalationAlertView::HostProcessCompensationAlert(
///             HostCompensationAlertView {
///                 diagnostic: EscalationDiagnosticContext {
///                     idempotency_key: comp_key,
///                     fencing_token: token,
///                     input_fingerprint: fingerprint,
///                     escalated_at_unix_millis: 1_700_000_005_000,
///                     attempt_count: 1,
///                     observed_settlement_fact: None,
///                     failed_capability: EscalatedCapabilityKind::PackageManagerRedirect,
///                     degraded_dependency: DegradedDependencyKind::PackageToolchain,
///                     compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///                     durable_job_state: EscalatedDurableJobState::CompensationHalted,
///                     recovery_action: OperatorRecoveryAction::RevertPackageRedirectCleanly,
///                     custodied_material,
///                 },
///                 compensation_steps: vec![CompensationStepSummary {
///                     step_key: comp_key,
///                     fencing_token: token,
///                     failed_capability: EscalatedCapabilityKind::PackageManagerRedirect,
///                     observed_settlement_fact: None,
///                 }],
///             },
///         ),
///     },
/// )?;
/// let poll_now = |mut fut: OperatorEscalationCallFuture<'_>| {
///     let waker = Waker::noop();
///     let mut cx = Context::from_waker(waker);
///     match fut.as_mut().poll(&mut cx) {
///         Poll::Ready(val) => val,
///         Poll::Pending => panic!("ready future"),
///     }
/// };
///
/// // Act
/// let ok_res = poll_now(call_operator_escalation(
///     &wired_deps,
///     call_params,
///     OperatorEscalationCallPayload {
///         idempotency_key: stage_key,
///         envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
///             incident_alert: matching_alert.clone(),
///         }),
///     },
/// ));
/// let mismatch_res = poll_now(call_operator_escalation(
///     &wired_deps,
///     call_params,
///     OperatorEscalationCallPayload {
///         idempotency_key: stage_key,
///         envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
///             incident_alert: mismatched_alert,
///         }),
///     },
/// ));
/// let unselected_res = poll_now(call_operator_escalation(
///     &empty_deps,
///     call_params,
///     OperatorEscalationCallPayload {
///         idempotency_key: stage_key,
///         envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
///             incident_alert: matching_alert,
///         }),
///     },
/// ));
///
/// // Assert
/// assert_eq!(
///     ok_res?.acknowledgement_receipt.form_descriptor(),
///     OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
/// );
/// let expected_mismatch_err = OperatorEscalationError::new(OperatorEscalationErrorParams {
///     failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
///         expected_slot: OperatorEscalationInputSlot::IncidentAlert,
///         received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
///         member_identifier: Some(OperatorEscalationIdentifier::Ipc),
///     },
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     idempotency_key: Some(stage_key),
///     escalated_capability: None,
/// });
/// let expected_unselected_err = OperatorEscalationError::new(OperatorEscalationErrorParams {
///     failure: OperatorEscalationTypedFailure::UnselectedIdentifier {
///         identifier: OperatorEscalationIdentifier::Ipc,
///     },
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     idempotency_key: Some(stage_key),
///     escalated_capability: None,
/// });
/// assert_eq!(mismatch_res, Err(expected_mismatch_err));
/// assert_eq!(unselected_res, Err(expected_unselected_err));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_operator_escalation<'a>(
    deps: &'a OperatorEscalationCallDeps,
    params: OperatorEscalationCallParams,
    payload: OperatorEscalationCallPayload,
) -> OperatorEscalationCallFuture<'a> {
    let selected_member = deps.members.get(&params.identifier).map(Arc::clone);

    Box::pin(async move {
        let run_key = encode_lower_hex(payload.idempotency_key.correlation_id());
        let stage_digest = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
        let idempotency_scope = payload.idempotency_key.scope_kind().name();
        let member_identifier = params.identifier.name();
        let span = tracing::info_span!(
            "operator_escalation_call",
            run_key = run_key.as_str(),
            stage_identity_digest = stage_digest.as_str(),
            idempotency_scope = idempotency_scope,
            member_identifier = member_identifier,
        );
        async move {
            let started_at = Instant::now();
            let Some(member_handle) = selected_member else {
                let error = OperatorEscalationError::new(OperatorEscalationErrorParams {
                    failure: OperatorEscalationTypedFailure::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                    recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                    idempotency_key: Some(payload.idempotency_key),
                    escalated_capability: None,
                });
                emit_call_failure_event(&error, None, started_at);
                return Err(error);
            };

            match payload.envelope {
                OperatorEscalationInvocationEnvelope::Fresh(input) => {
                    let received_form = input.incident_alert.form_descriptor();
                    if accept_operator_escalation(
                        &OperatorEscalationAcceptanceDeps,
                        OperatorEscalationAcceptanceParams {
                            declaration: params.identifier.canonical_declaration(),
                            plan_params: params.plan_params,
                            stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
                            finality_order_context:
                                EscalationFinalityOrderContext::StrictlyDownstream,
                            repetition_policy:
                                EscalationStageRepetitionPolicy::CrashRepetitionAdmitted,
                        },
                        OperatorEscalationAcceptancePayload {
                            incident_alert_form: received_form,
                            upstream_descriptors: None,
                        },
                    )
                    .is_err()
                    {
                        let error = OperatorEscalationError::new(OperatorEscalationErrorParams {
                            failure: OperatorEscalationTypedFailure::ReceiptFormRefusal {
                                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                                received_form,
                                member_identifier: Some(params.identifier),
                            },
                            degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                            recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                            idempotency_key: Some(payload.idempotency_key),
                            escalated_capability: None,
                        });
                        emit_call_failure_event(&error, Some(received_form), started_at);
                        return Err(error);
                    }

                    let outcome = member_handle
                        .escalate_incident(
                            EscalateIncidentParams {
                                plan_params: params.plan_params,
                            },
                            EscalateIncidentPayload {
                                idempotency_key: payload.idempotency_key,
                                envelope: OperatorEscalationInvocationEnvelope::Fresh(input),
                            },
                        )
                        .await;
                    match outcome {
                        Ok(output) => {
                            emit_fresh_success_event(
                                received_form,
                                output.acknowledgement_receipt.form_descriptor(),
                                started_at,
                            );
                            Ok(output)
                        }
                        Err(error) => {
                            emit_call_failure_event(&error, Some(received_form), started_at);
                            Err(error)
                        }
                    }
                }
                OperatorEscalationInvocationEnvelope::ResumeByKey => {
                    let outcome = member_handle
                        .escalate_incident(
                            EscalateIncidentParams {
                                plan_params: params.plan_params,
                            },
                            EscalateIncidentPayload {
                                idempotency_key: payload.idempotency_key,
                                envelope: OperatorEscalationInvocationEnvelope::ResumeByKey,
                            },
                        )
                        .await;
                    match outcome {
                        Ok(output) => {
                            emit_resume_success_event(
                                output.acknowledgement_receipt.form_descriptor(),
                                started_at,
                            );
                            Ok(output)
                        }
                        Err(error) => {
                            emit_call_failure_event(&error, None, started_at);
                            Err(error)
                        }
                    }
                }
            }
        }
        .instrument(span)
        .await
    })
}
