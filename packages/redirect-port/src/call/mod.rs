//! Single package-manager redirect family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes alongside `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This entrypoint folder of `redirect-port` sits above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] with zero concrete, adapter, or OS process-boundary dependencies and owns the sole family call function `call_redirect`, its `BTreeMap`-backed `RedirectCallDeps` and `RedirectCallParams` boundary types, and `#[cfg(any(test, feature = "test-support"))]` builders, `mock_call_redirect`, and reusable producer-contract and consumer-contract test runners consumed across `port_substitute`, `adapter-redirect-npm`, `install-stage-port`, and `plan-orchestrator`.
//! Callers invoke package-manager configuration redirect transitions (`BackupAndApply`, `CompensateRestore`, and `FinalizeRedirect`) exclusively through `call_redirect` rather than holding concrete or adapter types, passing `ExecutionStageIdempotencyKey` primitives from [`boundary_wrappers::idempotency_primitives`], `PrincipalId` control-principal products from [`protocol_products::deployment_identity`], `MerkleRootProduct` configuration and directory-root commitments from [`protocol_products::merkle_commitment`], and move-only `SingleUseWrapper` presence-confirmation tokens from [`boundary_wrappers::single_use_wrapper`] whose diagnostic and instrumentation surfaces expose only `SingleUseFormDescriptor` and `SecretFormDescriptor` metadata from [`boundary_wrappers::secret_wrapper`].
//!
//! Requirements:
//! - `SI-07@v2`
//! - `IC-06@v2`
//!
//! Coupled: `crate::reconcile`
//!
//! Architectural surface and owned types:
//! - Family call dependency map, parameter struct, and named signature aliases:
//!   - `RedirectPortHandle` (`Arc<dyn IRedirectPort>` over `IRedirectPort` from [`crate::port`]) and `RedirectMemberMap` (`BTreeMap<RedirectIdentifier, RedirectPortHandle>` keyed in canonical `Ord` order by `RedirectIdentifier` from [`crate::declaration`]), sharing each post-fold constructed port member across concurrent `Send` futures while keeping errors, secret wrappers, and single-use wrappers uniquely owned outside `Arc` or `Rc`.
//!   - `RedirectCallDeps` (`Clone`, custom secret-free `std::fmt::Debug`, `Send + Sync + 'static`, omitting production `Default`; `pub members: RedirectMemberMap`), rendering registered `RedirectIdentifier::name` spellings in `std::fmt::Debug` so `IRedirectPort` implementers carry no `Debug` supertrait bound.
//!   - `RedirectCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting production `Default`; `pub identifier: RedirectIdentifier`, `pub plan_params: RedirectStagePlanParams` from [`crate::declaration`]).
//!   - `RedirectCallReturn` (`Result<RedirectOutput, RedirectError>`), `RedirectCallFuture<'a>` (`Pin<Box<dyn Future<Output = RedirectCallReturn> + Send + 'a>>`), and `RedirectCallFn` (`for<'a> fn(&'a RedirectCallDeps, RedirectCallParams, RedirectExecutionPayload) -> RedirectCallFuture<'a>`), returning `RedirectOutput` from [`crate::declaration`] or `RedirectError` from [`crate::error`] directly with zero per-function return wrapper.
//! - Sole family call entrypoint `call_redirect<'a>(deps: &'a RedirectCallDeps, params: RedirectCallParams, payload: RedirectExecutionPayload) -> RedirectCallFuture<'a>`:
//!   - Dispatches `RedirectInvocationEnvelope::Fresh` and `RedirectInvocationEnvelope::ResumeByKey` payloads with `RedirectPortParams { plan_params: params.plan_params, reclaimed_lease_token: None }` from [`crate::port`] so normal stage and inner-call invocations acquire or replay under the member's own in-flight store lease while `Some(FencingToken)` reclamation remains confined to lapsed-lease reconciliation.
//!   - Instruments every invocation directly through a `tracing` span (`redirect_port.call`) carrying `run_key` (lowercase hex of `ExecutionStageIdempotencyKey::correlation_id` from [`boundary_wrappers::idempotency_primitives`]), `stage_id` (lowercase hex of `ExecutionStageIdempotencyKey::stage_identity_digest`), `member_id` (`RedirectIdentifier::name`), `execution_scope` (`ExecutionIdempotencyScopeKind::name`), `operation` (`RedirectOperationKind::name`), `scope` (`RedirectScope::name`), and `backup_policy` (`RedirectBackupPolicy::name`).
//!     Each invocation emits one structured outcome event in that span carrying telemetry-only `duration_micros` alongside `RedirectSnapshotLifecycleState::name` and `RedirectBackupBaselineState::name` on `Ok`, or `RedirectDisposition::name`, `RedirectErrorCauseKind::name`, optional `RedirectRefusalKind::name`, optional `RedirectReceiptSlot::name` or unselected `RedirectIdentifier::name`, and `SingleUseFormDescriptor` ([`boundary_wrappers::single_use_wrapper`]) plus `SecretFormDescriptor` ([`boundary_wrappers::secret_wrapper`]) `Display` metadata on `Err`, with zero `Debug`-formatted keys and zero raw secret or single-use payload bytes.
//!     `duration_micros` is the call's elapsed time by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`.
//!     A member-source error renders as the closed identifier `"member_source"` in `cause_kind` (`RedirectErrorCauseKind::name`), and the source's own `Display` text is never emitted; a `ReplayedFailure` refusal detail renders as `observed_fact_kind` (`ObservedSettlementFactKind::name` from [`boundary_wrappers::idempotency_primitives`]).
//!     `#[cfg(test)]` verification of `"redirect_port.call"` spans and outcome events runs exclusively through `telemetry_capture::capture::arm`, with zero local subscriber, lock, or warm-up loop.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Closed contract-check identifier `RedirectContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedFormComputation`, `ForwardApplyEmission`, `ProvisionalCompensateEmission`, `FinalizerAndRevertEmission`, `ResumeByKeyReplay`, `UnacceptedDescriptorRefusal`, `PresenceNonceExactBounds`, `PresenceNonceOutOfBoundsRefusal`, `CrossSlotAndScopeRefusal`, `MalformedProductValueRefusal`, `SingleUsePreEffectRecovery`, tags `1_u8..=11_u8`, zero shared variant prefix or suffix) declaring `ALL: [Self; 11]` in strictly ascending derived `Ord` and nonzero `u8` `tag` order (`0_u8` reserved), total snake-case spelling `const fn name(self) -> &'static str`, and `const fn tag(self) -> u8`.
//!   - Reusable `Send`-future producer-contract and consumer-contract runners (`run_redirect_producer_contract` and `run_redirect_consumer_contract`, returning `RedirectContractRunnerFuture<'a>` = `Pin<Box<dyn Future<Output = RedirectContractRunnerReturn> + Send + 'a>>` over `RedirectContractRunnerReturn = Result<RedirectContractSuccessReturn, RedirectContractViolation>`) generating deterministic seeded `proptest` form and malformed-encoding batches synchronously before `.await` so synchronous `std` test harnesses and async `tokio` adapter test targets alike await them without nested-executor conflicts:
//!     - `RedirectMemberFactory` (`Arc<dyn Fn() -> RedirectPortHandle + Send + Sync>`) and `RedirectContractRunnerDeps` (`Clone`, custom secret-free `std::fmt::Debug`; `pub build_member: RedirectMemberFactory`), constructing a fresh isolated `IRedirectPort` instance per lifecycle or refusal scenario so stateful host-configuration mutations never bleed across independent cases while multi-step `BackupAndApply` -> `FinalizeRedirect` -> `CompensateRestore` and `ResumeByKey` transitions execute on the same member instance.
//!     - `RedirectContractRunnerParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub declaration: &'a RedirectMemberDeclaration`, `pub seed: [u8; 32]`, `pub sample_count: u32`), `RedirectContractRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub check: RedirectContractCheck`, `pub case_label: String`, `pub seed: [u8; 32]`), `RedirectContractRunnerPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub regression_cases: Vec<RedirectContractRegressionCase>`), `RedirectContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub cases_verified: usize`), and secret-free uniquely owned `RedirectContractViolation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`; `pub check: RedirectContractCheck`, `pub member: RedirectIdentifier`, `pub detail: String`).
//!   - Family-call builders and function mock: `RedirectCallDepsOverrides` (`#[derive(Default)]`, `pub members: Option<RedirectMemberMap>`) and `build_redirect_call_deps(npm_port: RedirectPortHandle, overrides: RedirectCallDepsOverrides) -> RedirectCallDeps` (taking handed `npm_port: RedirectPortHandle` ahead of `overrides` and defaulting to `BTreeMap::from([(RedirectIdentifier::Npm, npm_port)])` with zero stateless `IRedirectPort` stub exported in `call`, leaving the stateful substitute to `port_substitute`), `RedirectCallParamsOverrides` (`#[derive(Default)]`) and `build_redirect_call_params`, and `mock_call_redirect` matching `RedirectCallFn` with zero extra parameters.
//!   - Contract-runner builders: `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `RedirectContractRunnerDeps` (handing `build_member: RedirectMemberFactory`), `RedirectContractRunnerParams<'a>` (handing `declaration: &'a RedirectMemberDeclaration`), `RedirectContractRegressionCase`, `RedirectContractRunnerPayload`, `RedirectContractSuccessReturn`, and `RedirectContractViolation` (with zero enum builders on `RedirectContractCheck`).
//!
//! Branches (`RedirectCallDeps::fmt` for `std::fmt::Debug` and `RedirectCallParams` canonical `Ord`):
//! - `BRANCH-CALL-DEPS-DEBUG-AND-PARAMS-ORDER`: Condition: `RedirectCallDeps` is formatted via `std::fmt::Debug`, or distinct `RedirectCallParams` instances are compared across `Ord::cmp` and `BTreeSet` insertion.
//!   Decision: formats `RedirectCallDeps` from the ordered registered `RedirectIdentifier::name` spellings in `self.members.keys()` alone without requiring `Debug` on `dyn IRedirectPort` or reading adapter state, and orders `RedirectCallParams` lexicographically by `(identifier, plan_params)` in declared field order.
//!   Dependency: `BTreeMap::keys`, `RedirectIdentifier::name`, `std::fmt::Formatter::debug_struct`, and `Ord::cmp`.
//!   Outcome: writes secret-free `Debug` output returning `std::fmt::Result` and establishes deterministic total `RedirectCallParams` ordering.
//!
//! Branches (`call_redirect`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` across `RedirectInvocationEnvelope::Fresh` or `RedirectInvocationEnvelope::ResumeByKey`.
//!   Decision: fails closed ahead of port invocation or store custody, extracting any unconsumed `SingleUseWrapper` from `payload` via `RedirectExecutionPayload::into_unconsumed_single_use` and recording `RedirectLiveRefusalDetail::UnselectedIdentifier { identifier: params.identifier }` under `RedirectPreEffectDisposition::PreEffectFailure`; classifying an unregistered member identifier as `PreEffectFailure` separates missing member wiring prior to custody from payload or outside-service `ValueRefusal` while preserving single-use move recovery.
//!   Dependency: `BTreeMap::get`, `RedirectExecutionPayload::into_unconsumed_single_use` from [`crate::declaration`], and `RedirectError::from_pre_effect_refusal_detail` from [`crate::error`].
//!   Outcome: emits a secret-free refusal event in the `redirect_port.call` `tracing` span and returns `Err(RedirectError)` (`RedirectDisposition::PreEffectFailure`, `RedirectRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, carrying any unconsumed `SingleUseWrapper` by move).
//!   Verification: `telemetry_capture::capture::arm` records the span's `run_key`, `stage_id`, and `member_id` and one in-span `err` event with `duration_micros`, `pre_effect_failure`, `unselected_identifier`, and any single-use and secret form descriptors.
//! - `BRANCH-CALL-DISALLOWED-EXECUTION-SCOPE@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(port_handle)`, and `RedirectPortParams { plan_params: params.plan_params, reclaimed_lease_token: None }.validate_payload(&payload)` refuses `payload.idempotency_key.execution_scope_kind()` for `params.plan_params.operation` (`(BackupAndApply, SagaCompensation | SagaFinalizer)`, `(CompensateRestore, SagaFinalizer)`, or `(FinalizeRedirect, StageExecution | SagaCompensation)`).
//!   Decision: rejects incompatible execution-key scopes ahead of invoking `IRedirectPort::invoke`, extracting any unconsumed `SingleUseWrapper` via `RedirectExecutionPayload::into_unconsumed_single_use` and converting `RedirectPortValidationError` via `RedirectPortValidationError::into_redirect_error` under `RedirectPreEffectDisposition::ValueRefusal`.
//!   Dependency: `BTreeMap::get`, `RedirectPortParams::validate_payload` and `RedirectPortValidationError::into_redirect_error` from [`crate::port`], and `RedirectExecutionPayload::into_unconsumed_single_use` from [`crate::declaration`].
//!   Outcome: emits a secret-free refusal event in the `redirect_port.call` `tracing` span and returns `Err(RedirectError)` (`RedirectDisposition::ValueRefusal`, `RedirectRefusalDetail::ReceiptFormRefusal { expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope, declaration_error: Some(RedirectDeclarationError::ExecutionScopeDisallowedForOperation { .. }) }`, carrying any unconsumed `SingleUseWrapper` by move).
//!   Verification: `telemetry_capture::capture::arm` records one in-span `err` event with `duration_micros`, `value_refusal`, `receipt_slot = "execution_idempotency_scope"`, and any single-use and secret form descriptors.
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(port_handle)`, `RedirectPortParams::validate_payload(&payload)` succeeds across `RedirectInvocationEnvelope::Fresh` or `RedirectInvocationEnvelope::ResumeByKey`, and `port_handle.invoke(port_params, payload).await` returns `Err(error)`.
//!   Decision: surfaces the member's `RedirectError` unchanged without wrapping, reclassifying, or dropping its `RedirectDisposition`, opaque member error source chain (`RedirectErrorCause::MemberSource`), family refusal detail (`ReceiptFormRefusal`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, or `AlreadyClaimedSingleUseOutput`), or unconsumed `SingleUseWrapper`.
//!   Dependency: `RedirectPortParams::validate_payload` and `IRedirectPort::invoke` from [`crate::port`].
//!   Outcome: emits a secret-free refusal event (rendering identifier `.name()` spellings and `SingleUseFormDescriptor` / `SecretFormDescriptor` metadata alone) in the `redirect_port.call` `tracing` span and returns `Err(error)` unchanged.
//!   Verification: `telemetry_capture::capture::arm` records one in-span `err` event with `duration_micros`, the propagated disposition, `cause_kind` (`"member_source"` on an opaque source, with zero source `Display` text), and the refusal identifiers and form descriptors.
//! - `BRANCH-CALL-OUTPUT-RECEIPT-REFUSED@v2`: Condition: `port_handle.invoke(port_params, payload).await` returns `Ok(output)`, and either `output.active_scope_form` disagrees with `(params.identifier, params.plan_params.scope, params.plan_params.backup_policy)` (or, on `RedirectInvocationEnvelope::Fresh(input)`, differs from the captured `input.scope_form`) or `RedirectSettlementObservation::CommittedOutput(Box::new(output)).verify_receipt(&expected_output_forms)` refuses `output` (`OutputOperation`, `OutputActiveScope`, or `OutputBackupSnapshot` over `PrincipalId` from [`protocol_products::deployment_identity`] and `MerkleRootProduct` from [`protocol_products::merkle_commitment`]).
//!   Decision: enforces post-invocation output conformance at the family call boundary so no non-conforming `RedirectOutput` crosses into downstream stages or `plan-orchestrator`, constructing a post-custody `SettledPostEffectFailure` (`unconsumed_single_use: None`, because custody has already settled across the port boundary) tagged with `RedirectReceiptSlot::OutputActiveScope` (`declaration_error: None`) when active-scope plan alignment against `(params.identifier, params.plan_params.scope, params.plan_params.backup_policy)` fails ahead of `RedirectOutputSlotForms` construction or with the `(expected_slot, declaration_error)` classified by `RedirectSettlementObservation::verify_receipt` (constructing `RedirectOutputSlotForms` from the captured `input.scope_form` on `Fresh` and from `output.active_scope_form` on `ResumeByKey`).
//!   Dependency: `IRedirectPort::invoke`, `RedirectSettlementObservation::verify_receipt`, and `RedirectPortValidationError::receipt_slot` from [`crate::port`], `RedirectOutputSlotForms::from_validated_slots` from [`crate::declaration`], and `RedirectError::from_post_custody_refusal_detail` from [`crate::error`].
//!   Outcome: emits a secret-free refusal event in the `redirect_port.call` `tracing` span and returns `Err(RedirectError)` (`RedirectDisposition::SettledPostEffectFailure`, `RedirectRefusalDetail::ReceiptFormRefusal { expected_slot, declaration_error }`, `unconsumed_single_use == None`).
//!   Verification: `telemetry_capture::capture::arm` records one in-span `err` event with `duration_micros`, `settled_post_effect_failure`, and the refused `receipt_slot`.
//! - `BRANCH-CALL-FRESH-AND-RESUME-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(port_handle)`, `RedirectPortParams::validate_payload(&payload)` admits the execution scope across `RedirectInvocationEnvelope::Fresh` or `RedirectInvocationEnvelope::ResumeByKey`, `port_handle.invoke(port_params, payload).await` returns `Ok(output)`, and `output` satisfies active-scope plan alignment and `RedirectSettlementObservation::CommittedOutput(Box::new(output)).verify_receipt(&expected_output_forms)` (`ProvisionalApplied` on `BackupAndApply`, `CompensatedRestored` on `CompensateRestore`, `FinalizedActive` on `FinalizeRedirect`).
//!   Decision: admits the conformance-checked `RedirectOutput` directly without altering its `RedirectBackupSnapshot` commitments or lifecycle state.
//!   Dependency: `RedirectPortParams::validate_payload`, `IRedirectPort::invoke`, and `RedirectSettlementObservation::verify_receipt` from [`crate::port`], and `RedirectOutputSlotForms::from_validated_slots` from [`crate::declaration`].
//!   Outcome: emits a secret-free completion event in the `redirect_port.call` `tracing` span and returns `Ok(output)` directly with zero per-function return wrapper.
//!   Verification: `telemetry_capture::capture::arm` records the balanced span with all seven fields and one in-span `ok` event with `duration_micros`, `lifecycle_state`, and `baseline_state`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `RedirectContractCheck` ordering, spellings, tags, and `RedirectContractViolation` diagnostics):
//! - `BRANCH-CONTRACT-CHECK-ORDER-AND-DIAGNOSTICS`: Condition: `RedirectContractCheck::ALL` is inspected across adjacent pairs, `BTreeSet` insertion, `name()`, and `tag()`, `RedirectContractRunnerDeps` is formatted via `std::fmt::Debug`, or `RedirectContractViolation` is formatted via `std::fmt::Display` and queried via `std::error::Error::source`.
//!   Decision: derived `Ord` orders `RedirectContractCheck::ALL` in strictly ascending nonzero `u8` `tag` (`1_u8..=11_u8`) order with distinct snake-case spellings, `RedirectContractRunnerDeps::fmt` formats a constant struct summary without reading closure captures, and `RedirectContractViolation` formats `RedirectContractCheck::name`, `RedirectIdentifier::name`, and `detail` with zero raw secret bytes while returning `None` from `Error::source`.
//!   Dependency: `Ord::cmp`, `RedirectContractCheck::name`, `RedirectContractCheck::tag`, and `RedirectIdentifier::name`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags, secret-free `Debug` and `Display` output, and `None` from `Error::source`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_redirect_producer_contract` and `run_redirect_consumer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-VIOLATION`: Condition: across replayed `payload.regression_cases`, every accepted `(RedirectScope, RedirectScopedBindingForm, RedirectBackupPolicy, PrincipalIdFormDescriptor, CommitmentSchemeId, MerkleCodecKind)` combination in `params.declaration`, exact `RedirectLoopbackPort` and `RedirectPresenceNonceLength` bounds, and seeded `proptest` samples, `accept_redirect` from [`crate::acceptance`] fails on a declared-accepted form combination (`AcceptedFormComputation`), or `call_redirect` fails or emits a `RedirectOutput` failing `RedirectOutput::verify_receipt(&expected_output_forms)` across `BackupAndApply` (`ForwardApplyEmission`), `ProvisionalApplied` -> `CompensateRestore` under `SagaGoverned` and `PresenceConfirmed` (`ProvisionalCompensateEmission`), `ProvisionalApplied` -> `FinalizeRedirect` -> `CompensateRestore` (`FinalizerAndRevertEmission`), or `ResumeByKey` settled replay (`ResumeByKeyReplay`).
//!   Decision: replays `payload.regression_cases` ahead of boundary and seeded `proptest` sample batches over isolated `(deps.build_member)()` instances and halts at the violating case naming its `RedirectContractCheck` and `params.declaration.identifier()`.
//!   Dependency: `accept_redirect` from [`crate::acceptance`], `call_redirect`, `RedirectOutput::verify_receipt` from [`crate::declaration`], and form builders from [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(RedirectContractViolation)`.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`: Condition: every replayed regression case, accepted form combination, exact bound, `BackupAndApply` / `CompensateRestore` / `FinalizeRedirect` lifecycle transition, and `ResumeByKey` replay succeeds through `call_redirect` and passes `RedirectOutput::verify_receipt` against the `RedirectOutputSlotForms` computed by `accept_redirect`.
//!   Decision: counts every verified `call_redirect` producer check across `cases_verified` using checked addition.
//!   Dependency: `accept_redirect` from [`crate::acceptance`], `call_redirect`, and `RedirectOutput::verify_receipt` from [`crate::declaration`].
//!   Outcome: returns `Ok(RedirectContractSuccessReturn { cases_verified })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`: Condition: across replayed `payload.regression_cases`, boundary probes, and seeded `proptest` batches, an accepted form combination or exact `min_presence_nonce_bytes` / `max_presence_nonce_bytes` bound fails through `call_redirect` (`PresenceNonceExactBounds`).
//!   The branch also triggers whenever an unaccepted closed form-descriptor variant (`RedirectScope`, `RedirectTargetBindingKind`, `RedirectBackupPolicy`, `PrincipalIdFormDescriptor`, `CommitmentSchemeId`, `MerkleCodecKind`, non-present `MerkleRootForm`, or secret-backed / non-presence `SingleUseFormDescriptor`; `UnacceptedDescriptorRefusal`), an out-of-bounds presence-confirmation nonce length (`min - 1` or `max + 1`; `PresenceNonceOutOfBoundsRefusal`), or a disallowed execution scope, consent-operation pairing, or prior-snapshot lifecycle/inheritance mismatch (`CrossSlotAndScopeRefusal`) fails to refuse with `RedirectDisposition::ValueRefusal` (`RedirectRefusalDetail::ReceiptFormRefusal`).
//!   It likewise triggers whenever a shrinking malformed `PrincipalId` ([`protocol_products::deployment_identity`]) or `MerkleRootProduct` ([`protocol_products::merkle_commitment`]) encoding (`MalformedProductValueRefusal`) fails to refuse with `RedirectDisposition::ValueRefusal` (`RedirectRefusalDetail::ReceiptFormRefusal`), or whenever any pre-effect refusal omits returning a `Fresh` `PresenceConfirmed` `SingleUseWrapper` unchanged via `RedirectError::into_unconsumed_single_use` (`SingleUsePreEffectRecovery`).
//!   Decision: replays `payload.regression_cases` ahead of boundary and seeded `proptest` probes over isolated `(deps.build_member)()` instances via `call_redirect`, verifies constant-time `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`] on every recovered single-use input, and halts at the violating case.
//!   Dependency: `accept_redirect` from [`crate::acceptance`], `call_redirect`, `RedirectError::into_unconsumed_single_use` from [`crate::error`], `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`], and malformed-encoding generators from [`protocol_products::deployment_identity`] and [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(RedirectContractViolation)`.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`: Condition: every replayed regression case, accepted multi-slot combination, and exact declared presence-nonce and loopback-port bound succeeds through `call_redirect`, and every unaccepted closed descriptor variant, just-outside-bounds nonce length, cross-slot or execution-scope violation, and shrinking malformed `PrincipalId` or `MerkleRootProduct` encoding refuses with `RedirectDisposition::ValueRefusal` (`RedirectRefusalDetail::ReceiptFormRefusal`) while returning every `Fresh` `PresenceConfirmed` `SingleUseWrapper` intact by move.
//!   Decision: counts every verified `call_redirect` consumer check across `cases_verified` using checked addition.
//!   Dependency: `accept_redirect` from [`crate::acceptance`], `call_redirect`, `RedirectError::into_unconsumed_single_use` from [`crate::error`], and `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(RedirectContractSuccessReturn { cases_verified })`.

mod call_impl;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_probes;
#[cfg(any(test, feature = "test-support"))]
mod contract_core;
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
mod test_call;
#[cfg(test)]
mod test_call_outcomes;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_build;
#[cfg(test)]
mod test_telemetry;
#[cfg(test)]
mod test_telemetry_harness;

pub use self::call_impl::call_redirect;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_redirect_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_redirect_producer_contract;
pub use self::interface::{
    RedirectCallDeps, RedirectCallFn, RedirectCallFuture, RedirectCallParams, RedirectCallReturn,
    RedirectMemberMap, RedirectPortHandle,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    RedirectContractCheck, RedirectContractRegressionCase, RedirectContractRunnerDeps,
    RedirectContractRunnerFuture, RedirectContractRunnerParams, RedirectContractRunnerPayload,
    RedirectContractRunnerReturn, RedirectContractSuccessReturn, RedirectContractViolation,
    RedirectMemberFactory,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    RedirectCallDepsOverrides, RedirectCallParamsOverrides,
    RedirectContractRegressionCaseOverrides, RedirectContractRunnerDepsOverrides,
    RedirectContractRunnerParamsOverrides, RedirectContractRunnerPayloadOverrides,
    RedirectContractSuccessReturnOverrides, RedirectContractViolationOverrides,
    build_redirect_call_deps, build_redirect_call_params, build_redirect_contract_regression_case,
    build_redirect_contract_runner_deps, build_redirect_contract_runner_params,
    build_redirect_contract_runner_payload, build_redirect_contract_success_return,
    build_redirect_contract_violation, mock_call_redirect,
};
