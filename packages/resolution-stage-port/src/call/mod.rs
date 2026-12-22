//! Single `resolution-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus `test-support` producer and consumer contract runners (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-call folder of `resolution-stage-port` (an irreversible write-path in-process application plan-stage family-port package carrying `+ reconcile` and zero `port_substitute`) owns the sole production entrypoint into the resolution-stage family over `ResolutionStageCallDeps`, enforcing member selection, `SI-20` `PCN-CACHE-ONLY-MODE` isolation, pre-dispatch acceptance conformance via [`crate::acceptance`], execution-context and invocation-envelope alignment, `ResumeByKey` reconcilable-operation fencing and `ReplayedFailure` short-circuiting, unchanged member-error propagation, post-call output-form verification, and pre-effect move recovery of unconsumed single-use inputs, plus reusable `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract test runners for resolution-stage concretes without leaking concrete, adapter, algebraic, or vendor types.
//!
//! Requirements:
//! - `PR-03`
//! - `PR-06`
//! - `PR-07`
//! - `PR-08`
//! - `PR-09`
//! - `PR-10`
//! - `PR-11`
//! - `PR-12`
//! - `LC-12`
//! - `SI-13`
//! - `SI-20`
//!
//! Architectural surface and owned types (with zero shared variant prefix or suffix across any closed enum, zero production `Default` implementations, checked integer arithmetic on every production count check, zero wildcard match arms over closed sets, zero locks held across `.await`, and zero per-function return wrapper around the direct two-arm `ResolutionStageCallReturn` inside `ResolutionStageCallFuture`):
//! - Injected collaborator dependency container `ResolutionStageCallDeps` (`Send + Sync`, zero production `Default`):
//!   - Holds `pub members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>>` keyed by closed `ResolutionStageIdentifier` from [`crate::declaration`] over dynamically dispatchable `IResolutionStagePort` from [`crate::port`].
//!   - Rationale: unique ownership via `Box<dyn IResolutionStagePort>` inside a deterministic `BTreeMap` avoids reference-counted handle sharing, keeps `&'a ResolutionStageCallDeps` borrowable across `ResolutionStageCallFuture<'a>`, and holds solely the port handles that `call_resolution_stage` dispatches to (`admit_resolution_stage_composition` is a pure in-package function from [`crate::acceptance`]).
//!   - Implements secret-free `std::fmt::Debug` rendering sorted `ResolutionStageIdentifier::name()` keys alone so concrete type identities and secret bytes never appear in diagnostics.
//! - Primary family-call function type alias and entrypoint:
//!   - `pub type CallResolutionStageFn = for<'a> fn(&'a ResolutionStageCallDeps, ResolutionStageCallParams, ResolutionStagePayload) -> ResolutionStageCallFuture<'a>;`
//!   - `pub fn call_resolution_stage<'a>(deps: &'a ResolutionStageCallDeps, params: ResolutionStageCallParams, payload: ResolutionStagePayload) -> ResolutionStageCallFuture<'a>` taking `ResolutionStageCallParams` and move-only `ResolutionStagePayload` from [`crate::declaration`] and returning `ResolutionStageCallFuture<'a>` (`ResolutionStageCallReturn = Result<ResolutionStageOutput, ResolutionStageError>`) from [`crate::port`] directly with zero per-function return wrapper.
//!   - Pre-dispatch conformance rationale: validating member presence, `SI-20` cache-only operation isolation, `admit_resolution_stage_composition` over `ResolutionStageMemberDeclaration::for_member(params.member_id)` and `expected_output_form`, execution-context and envelope form/operation alignment, and `ResumeByKey` lease-fencing and recorded-settlement invariants ahead of `IResolutionStagePort::invoke` guarantees fail-closed `ValueRefusal` with moved `ResolutionStageUnconsumedSingleUseInputs` recovery before any concrete executes or touches an inner port, and guarantees `ReplayedFailure` returns data-only `ObservedSettlementOutcome` records from [`boundary_wrappers::idempotency_primitives`] with zero single-use inputs remaining.
//!   - Oversized-batch fallback rationale: `ResolutionStageError::try_from_refusal` from [`crate::error`] caps carried single-use inputs at `MAX_GRANT_REQUEST_BATCH_SIZE` (`256`) per bucket; every valid `0..=MAX_GRANT_REQUEST_BATCH_SIZE` batch returns all unconsumed `SignedIntentProduct` values intact by move, while a malformed `Fresh(EnqueueGrantRequestBatch)` batch exceeding `MAX_GRANT_REQUEST_BATCH_SIZE` falls back cleanly without panicking to the same refusal detail with empty `ResolutionStageUnconsumedSingleUseInputs`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object builder `ResolutionStageCallDepsOverrides` (`Default`, empty because `members` is an injected port-handle collection taken as a handed leading parameter) and `build_resolution_stage_call_deps(members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>>, overrides: ResolutionStageCallDepsOverrides) -> ResolutionStageCallDeps`.
//!   - Standalone function mock `mock_call_resolution_stage<'a>(deps: &'a ResolutionStageCallDeps, params: ResolutionStageCallParams, payload: ResolutionStagePayload) -> ResolutionStageCallFuture<'a>` implementing `CallResolutionStageFn` with identical signature, identical return type, and zero extra parameters, returning a valid `Ok(ResolutionStageOutput)` matching `params.port_params.expected_output_form` built strictly through [`crate::declaration`] `test-support` builders (reusing upstream [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`] builders).
//!   - Reusable producer-contract and consumer-contract test-runner types and entrypoints (zero `port_substitute` because `resolution-stage-port` is an in-process application stage family):
//!     - Closed check-category identifier `ResolutionStageContractCheckKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ALL: [Self; 9]` in strictly ascending `Ord` order; canonical lowercase snake-case `const fn name(self) -> &'static str`): `AcceptedFormEmission`, `ResumeByKeyEmission`, `DeclaredBoundAdmission`, `OutOfBoundRefusal`, `UnacceptedFormRefusal`, `EnvelopeAlignmentRefusal`, `LeaseConflictRefusal`, `ReplayedFailureSurface`, and `MalformedPayloadValueRefusal`.
//!     - `ResolutionStageContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub member_id: ResolutionStageIdentifier, pub checked_accepted_forms: usize, pub checked_refusal_cases: usize, pub checked_resume_cases: usize, pub checked_single_use_recovery_cases: usize }`).
//!     - `ResolutionStageContractFailure` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error` with `source() == None`, `Send + Sync + 'static`; `{ pub check_kind: ResolutionStageContractCheckKind, pub operating_mode: ResolutionOperatingMode, pub operation_kind: ResolutionStageOperationKind, pub detail: String }`, strictly secret-free).
//!     - `ResolutionStageContractReturn = Result<ResolutionStageContractReport, ResolutionStageContractFailure>` and `ResolutionStageContractFuture<'a> = Pin<Box<dyn Future<Output = ResolutionStageContractReturn> + Send + 'a>>`.
//!     - `ResolutionStageProducerContractParams<'a>` (`{ pub member_id: ResolutionStageIdentifier, pub declaration: &'a ResolutionStageMemberDeclaration, pub deps: &'a ResolutionStageCallDeps }`), `ResolutionStageConsumerMalformedCase` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`; `{ pub params: ResolutionStageCallParams, pub payload: ResolutionStagePayload }`), and `ResolutionStageConsumerContractParams<'a>` (move-only `!Clone`, `!Copy`; `{ pub member_id: ResolutionStageIdentifier, pub declaration: &'a ResolutionStageMemberDeclaration, pub deps: &'a ResolutionStageCallDeps, pub malformed_payload_case: Option<ResolutionStageConsumerMalformedCase> }`).
//!     - `RunResolutionStageProducerContractFn = for<'a> fn(ResolutionStageProducerContractParams<'a>) -> ResolutionStageContractFuture<'a>` with `run_resolution_stage_producer_contract<'a>(params: ResolutionStageProducerContractParams<'a>) -> ResolutionStageContractFuture<'a>`.
//!     - `RunResolutionStageConsumerContractFn = for<'a> fn(ResolutionStageConsumerContractParams<'a>) -> ResolutionStageContractFuture<'a>` with `run_resolution_stage_consumer_contract<'a>(params: ResolutionStageConsumerContractParams<'a>) -> ResolutionStageContractFuture<'a>`.
//!     - Owned-object `<Type>Overrides` and `build_<type>` builders for `ResolutionStageProducerContractParams`, `ResolutionStageConsumerMalformedCase`, `ResolutionStageConsumerContractParams`, `ResolutionStageContractReport`, and `ResolutionStageContractFailure` (taking handed borrows ahead of `overrides` in field order, with zero enum builder on `ResolutionStageContractCheckKind`).
//!
//! Branches (`call_resolution_stage`):
//! - `BRANCH-CALL-UNSELECTED-MEMBER`: Condition: `deps.members.get(&params.member_id)` returns `None`.
//!   Decision: refuses dispatch before acceptance or port invocation because `params.member_id` is not wired in `deps.members`, moving any unconsumed single-use inputs out of `Fresh` (empty on `ResumeByKey`).
//!   Dependency: `BTreeMap::get`, `ResolutionStageFreshInput::into_unconsumed_single_use_inputs` (on `Fresh`), and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `ResolutionFailedCapability::FamilyDispatch`, `ResolutionRecoveryAction::AlignPlanDeclarationAndRetry`, `ResolutionStageRefusalDetail::UnselectedIdentifier { identifier: params.member_id }`, and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-CACHE-ONLY-FORBIDDEN-OPERATION`: Condition: `deps.members.get(&params.member_id)` is `Some`, `params.port_params.plan_parameters.operating_mode() == ResolutionOperatingMode::CacheOnly`, and any of `params.port_params.accepted_input_form.operation_kind()`, `payload.execution_context.operation_kind()`, the envelope's `operation_kind`, or the envelope's `input_form.operation_kind()` narrows via `DefaultHedgedOnlyOperation::try_from_operation_kind` to `Ok(forbidden_operation)` (`SynthesizeOutagePackument`, `EnqueueGrantRequestBatch`, or `PrefetchSetMatch`).
//!   Decision: enforces `SI-20` `PCN-CACHE-ONLY-MODE` isolation ahead of port invocation so zero chain identity, outage packument synthesis, grant-request batching, or ciphertext prefetch executes in cache-only mode, moving any unconsumed single-use inputs out of `Fresh` (empty on `ResumeByKey`).
//!   Dependency: `DefaultHedgedOnlyOperation::try_from_operation_kind`, `ResolutionStageFreshInput::into_unconsumed_single_use_inputs` (on `Fresh`), and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `ResolutionFailedCapability::CacheOnlyIsolation`, `ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode`, `ResolutionStageRefusalDetail::CacheOnlyModeViolation { forbidden_operation }`, and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-ACCEPTANCE-CROSS-SLOT-REFUSED`: Condition: member lookup and `SI-20` forbidden-operation gate pass, and `admit_resolution_stage_composition` over `ResolutionStageMemberDeclaration::for_member(params.member_id)`, `&params.port_params.plan_parameters`, and `params.port_params.accepted_input_form` returns `Err(ResolutionStageCompositionRefusal::CrossSlotRelationViolation { relation, .. })`.
//!   Decision: fails closed ahead of port invocation preserving `relation` (`ResolutionFailedCapability::CacheOnlyIsolation` when `relation == ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic`, else `ResolutionFailedCapability::ReceiptValidation`), moving any unconsumed single-use inputs out of `Fresh` (empty on `ResumeByKey`; `PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `ResolutionStageMemberDeclaration::for_member`, `admit_resolution_stage_composition`, `ResolutionStageFreshInput::into_unconsumed_single_use_inputs` (on `Fresh`), and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `failed_capability` (`CacheOnlyIsolation` or `ReceiptValidation`), `ResolutionRecoveryAction::AlignPlanDeclarationAndRetry`, `ResolutionStageRefusalDetail::CrossSlotRelationViolation { relation }`, and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-ACCEPTANCE-RECEIPT-FORM-REFUSED`: Condition: member lookup and `SI-20` forbidden-operation gate pass, and either `admit_resolution_stage_composition` returns any non-`CrossSlotRelationViolation` `ResolutionStageCompositionRefusal` variant (`UnsupportedOperatingMode`, `UnsupportedOperationKind`, `InputFormOperationMismatch`, `InputFormOperatingModeMismatch`, `UnacceptedInputForm`, `MissingRequiredInnerFamilySlot`, `MissingRequiredCrossSlotRelation`, `ConsentRequiredForOperation`, `ReleaseSetStatementFormIncompatible`, `ChainNamespacePrincipalMismatch`, `GrantBatchNamespaceMismatch`, `UnsupportedFinalityMode`, `InputFormFinalityModeMismatch`, `IrreversibleEffectDeclarationMismatch`, `IncompatibleCrashRepetitionPolicy`, `CompensableFinalityRequiredAfterEffect`, or `UndeclaredEmittedOutputForm`), or `admit_resolution_stage_composition` returns `Ok(computed_output_form)` disagreeing with `params.port_params.expected_output_form`.
//!   Decision: fails closed ahead of port invocation via exhaustive `match` over `ResolutionStageCompositionRefusal` (with zero wildcard arms) when pre-dispatch acceptance refuses the declared mode, consent, finality, or form descriptors or `expected_output_form` disagrees with `computed_output_form`, moving any unconsumed single-use inputs out of `Fresh` (empty on `ResumeByKey`; `PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `ResolutionStageMemberDeclaration::for_member`, `admit_resolution_stage_composition`, `ResolutionStageInputForm::input_slot`, `ResolutionStageFreshInput::into_unconsumed_single_use_inputs` (on `Fresh`), and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `ResolutionFailedCapability::ReceiptValidation`, `ResolutionRecoveryAction::AlignPlanDeclarationAndRetry`, `ResolutionStageRefusalDetail::ReceiptFormRefusal { expected_slot }`, and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-ENVELOPE-ALIGNMENT-REFUSED`: Condition: member lookup, `SI-20` forbidden-operation gate, and acceptance (with `computed_output_form == params.port_params.expected_output_form`) pass, and any of `payload.execution_context.operation_kind() != plan_operation_kind`, the envelope's `operation_kind != plan_operation_kind`, or the envelope's `input_form != params.port_params.accepted_input_form` holds.
//!   Decision: refuses misaligned execution-context or invocation-envelope headers ahead of port invocation without reading payload internals, moving any unconsumed single-use inputs out of `Fresh` (empty on `ResumeByKey`).
//!   Dependency: `ResolutionStageExecutionContext::operation_kind`, `ResolutionStageFreshInput::operation_kind`, `ResolutionStageFreshInput::input_form`, `ResolutionStageFreshInput::into_unconsumed_single_use_inputs` (on `Fresh`), `ResolutionStageInputForm::input_slot`, and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `ResolutionFailedCapability::ReceiptValidation`, `ResolutionRecoveryAction::AlignPlanDeclarationAndRetry`, `ResolutionStageRefusalDetail::ReceiptFormRefusal { expected_slot: params.port_params.accepted_input_form.input_slot() }`, and moved unconsumed single-use inputs.
//! - `BRANCH-CALL-RESUME-NON-RECONCILABLE-OPERATION-REFUSED`: Condition: pre-dispatch acceptance and envelope alignment pass, `payload.envelope` is `ResolutionStageInvocationEnvelope::ResumeByKey(_)`, and `!plan_operation_kind.requires_reconciliation_on_lease_lapse()` (`ResolvePackage`, `SynthesizeOutagePackument`, or `EvaluateIndependenceHealth`).
//!   Decision: restricts `ResumeByKey` strictly to lease-fenced write-path reconcilable operations (`EnqueueGrantRequestBatch` and `PrefetchSetMatch`) whose single-use inputs can reside in durable idempotency store custody (`PR-10`, `PR-11`, `LC-12`).
//!   Dependency: `ResolutionStageOperationKind::requires_reconciliation_on_lease_lapse`, `ResolutionStageInputForm::input_slot`, and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `ResolutionFailedCapability::ReceiptValidation`, `ResolutionRecoveryAction::AlignPlanDeclarationAndRetry`, `ResolutionStageRefusalDetail::ReceiptFormRefusal { expected_slot: params.port_params.accepted_input_form.input_slot() }`, and empty `ResolutionStageUnconsumedSingleUseInputs`.
//! - `BRANCH-CALL-RESUME-FENCING-TOKEN-CONFLICT`: Condition: `payload.envelope` is `ResolutionStageInvocationEnvelope::ResumeByKey(resume)` on a reconcilable operation (`EnqueueGrantRequestBatch` or `PrefetchSetMatch`), and `payload.execution_context.fencing_token()` is absent or `FencingToken::compare_to_grant(resume.expected_fencing_token)` returns `FencingTokenComparison::Superseded` or `FencingTokenComparison::AheadOfGrant`.
//!   Decision: enforces monotonic `FencingToken` lease agreement before resuming an in-flight grant-request batch or `SET_MATCH` prefetch so stale or unissued leases never reach the member port (`PR-10`, `PR-11`, `LC-12`).
//!   Dependency: `ResolutionStageExecutionContext::fencing_token`, `FencingToken::compare_to_grant`, and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `ResolutionFailedCapability::ReceiptValidation`, `ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect`, `ResolutionStageRefusalDetail::LiveLeaseConflict`, and empty `ResolutionStageUnconsumedSingleUseInputs`.
//! - `BRANCH-CALL-RESUME-REPLAYED-FAILURE-SHORT-CIRCUIT`: Condition: `payload.envelope` is `ResolutionStageInvocationEnvelope::ResumeByKey(resume)` on a reconcilable operation with matching `FencingToken` (`FencingTokenComparison::Current`), and `resume.recorded_settlement` is `Some(outcome)`.
//!   Decision: short-circuits ahead of port invocation when a data-only `ObservedSettlementOutcome` already settled under the key, projecting `disposition` exhaustively over `outcome.observation().fact_kind()` (`ValueRefusal` on `ObservedSettlementFactKind::NoEffectObserved`, `SettledPostEffectFailure` on `CounterpartyStateOccupied`, `DeadlineElapsedUnfulfilled`, and `RevertedOnServiceState`) and `failed_capability` exhaustively over `plan_operation_kind` (`GrantRequestBatching` on `EnqueueGrantRequestBatch`, `SetMatchPrefetch` on `PrefetchSetMatch`), carrying zero single-use inputs because the initial refusal already returned them (`PR-10`, `PR-11`, `LC-12`).
//!   Dependency: `ObservedSettlementOutcome::observation`, `ObservedServiceSettlement::fact_kind`, and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `disposition` (`ValueRefusal` or `SettledPostEffectFailure`), `failed_capability` (`GrantRequestBatching` or `SetMatchPrefetch`), `ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect`, `ResolutionStageRefusalDetail::ReplayedFailure { outcome }`, and empty `ResolutionStageUnconsumedSingleUseInputs`.
//! - `BRANCH-CALL-OVERSIZED-FRESH-SINGLE-USE-FALLBACK`: Condition: any pre-dispatch `ValueRefusal` occurs on a malformed `Fresh(EnqueueGrantRequestBatch)` envelope holding `signed_intents.len() > usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)` (`256`), causing the initial `ResolutionStageError::try_from_refusal` to return `Err(ResolutionStageErrorBuildError)` with `SingleUseInputCountExceedsMaximum`.
//!   Decision: honors `ResolutionStageError`'s bounded `MAX_GRANT_REQUEST_BATCH_SIZE` ceiling without panicking by re-invoking `ResolutionStageError::try_from_refusal` with the identical refusal detail, disposition, capability, recovery action, and empty `ResolutionStageUnconsumedSingleUseInputs` while preserving all moved single-use inputs on every `0..=MAX_GRANT_REQUEST_BATCH_SIZE` batch (`PR-10`, `LC-12`).
//!   Dependency: `ResolutionStageError::try_from_refusal` and `ResolutionStageUnconsumedSingleUseInputs::empty`.
//!   Outcome: returns `Err(ResolutionStageError)` carrying the original refusal detail and empty `ResolutionStageUnconsumedSingleUseInputs`.
//! - `BRANCH-CALL-DISPATCH-SUCCESS`: Condition: all pre-dispatch checks pass (`Fresh` on any admitted operation and mode, or `ResumeByKey` with `recorded_settlement: None` and matching `FencingToken` on `EnqueueGrantRequestBatch` or `PrefetchSetMatch`), `member.invoke(params.port_params, payload).await` returns `Ok(output)`, and `output.output_form() == expected_output_form`.
//!   Decision: invokes the selected `IResolutionStagePort` member with zero locks held across `.await`, verifies emitted `output.output_form()` equals the acceptance-computed `expected_output_form`, and returns `output` directly with zero per-function return wrapper (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `IResolutionStagePort::invoke` and `ResolutionStageOutput::output_form`.
//!   Outcome: returns `Ok(output)`.
//! - `BRANCH-CALL-DISPATCH-OUTPUT-FORM-MISMATCH`: Condition: all pre-dispatch checks pass, `member.invoke(params.port_params, payload).await` returns `Ok(output)`, and `output.output_form() != expected_output_form`.
//!   Decision: fails closed at the family call boundary when a member emits a `ResolutionStageOutput` whose `ResolutionStageOutputForm` contradicts the fold-admitted `expected_output_form`, returning empty `ResolutionStageUnconsumedSingleUseInputs` because the port already consumed `payload`.
//!   Dependency: `IResolutionStagePort::invoke`, `ResolutionStageOutput::output_form`, `ResolutionStageOutputForm::inherited_input_slot`, and `ResolutionStageError::try_from_refusal`.
//!   Outcome: returns `Err(ResolutionStageError)` with `ResolutionStageDisposition::ValueRefusal`, `ResolutionFailedCapability::ReceiptValidation`, `ResolutionRecoveryAction::AlignPlanDeclarationAndRetry`, `ResolutionStageRefusalDetail::ReceiptFormRefusal { expected_slot: expected_output_form.inherited_input_slot() }`, and empty `ResolutionStageUnconsumedSingleUseInputs`.
//! - `BRANCH-CALL-DISPATCH-MEMBER-ERROR-PROPAGATED`: Condition: all pre-dispatch checks pass and `member.invoke(params.port_params, payload).await` returns `Err(err)`.
//!   Decision: propagates `err` verbatim without altering its disposition, opaque member source downcastability, family refusal detail, or moved unconsumed single-use inputs (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `IResolutionStagePort::invoke`.
//!   Outcome: returns `Err(err)` unchanged.
//!
//! Branches (`ResolutionStageCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-SECRET-FREE`: Condition: `ResolutionStageCallDeps` is formatted via `std::fmt::Debug`.
//!   Decision: renders `ResolutionStageCallDeps` with its sorted `ResolutionStageIdentifier::name()` keys alone, emitting zero concrete type names and zero secret bytes.
//!   Dependency: `ResolutionStageIdentifier::name` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free member-key metadata and returns `std::fmt::Result`.
//!
//! Branches (`ResolutionStageContractCheckKind` ordering and `name`, plus `ResolutionStageContractFailure::fmt` and `Error::source`, behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CHECK-KIND-ORDER-AND-NAME`: Condition: `ResolutionStageContractCheckKind::ALL` is inspected for derived `Ord` order and `name(self)`.
//!   Decision: derived `Ord` matches strictly ascending `ALL` order and exhaustive `match` maps each of the nine variants to its distinct lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name(self)` returns the variant's distinct static spelling.
//! - `BRANCH-CONTRACT-FAILURE-DISPLAY-AND-SOURCE`: Condition: `ResolutionStageContractFailure` is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: renders `check_kind.name()`, `operating_mode.name()`, `operation_kind.name()`, and secret-free `detail`, and returns `None` from `Error::source()`.
//!   Dependency: closed identifier `name()` helpers and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text returning `std::fmt::Result`, or returns `None` from `Error::source()`.
//!
//! Branches (`run_resolution_stage_producer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-DECLARATION-REJECTED`: Condition: an input form in `params.declaration.accepted_input_forms()` fails `admit_resolution_stage_composition` under valid mode-, operation-, namespace-, release-set-, and slot-finality-aligned plan parameters with any `ResolutionStageCompositionRefusal` other than `CrossSlotRelationViolation` or `CompensableFinalityRequiredAfterEffect` (the expected refusals for structurally declared cross-slot-ineligible or post-effect-refusal `Resumable` entries in `ResolutionStageMemberDeclaration::for_member`), or zero forms in `params.declaration.accepted_input_forms()` are admitted by `admit_resolution_stage_composition`.
//!   Decision: fails the producer contract immediately when a member declaration fails family acceptance on capability, inner-slot, cross-slot-declaration, finality-support, crash-repetition, or emitted-output-form requirements or admits zero executable forms.
//!   Dependency: `admit_resolution_stage_composition`.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind: ResolutionStageContractCheckKind::AcceptedFormEmission`.
//! - `BRANCH-PRODUCER-CONTRACT-FRESH-EMISSION-FAILED`: Condition: `call_resolution_stage` over a constructed `Fresh` payload for a composition-admitted input form returns `Err(_)` or returns an `Ok(output)` violating `output.output_form() == expected_output_form` or operation-level output invariants (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`, including `SI-20` cache-only isolation, `PR-06` plaintext CAS no-decryption, `PR-07` ciphertext authorization, `PR-08` non-blocking ingest, `PR-09` best-effort `dist-tags`, `PR-10`/`LC-12` zero-authorization open request and batch bounds, `PR-11` `SET_MATCH` form inheritance, and `PR-12`/`SI-13` independence and active health readiness).
//!   Decision: fails the producer contract naming the failing `(operating_mode, operation_kind)` and invariant mismatch.
//!   Dependency: `call_resolution_stage` and [`crate::declaration`] output accessors.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind: ResolutionStageContractCheckKind::AcceptedFormEmission`.
//! - `BRANCH-PRODUCER-CONTRACT-RESUME-EMISSION-FAILED`: Condition: `call_resolution_stage` over a composition-admitted reconcilable `ResumeByKey` payload (`EnqueueGrantRequestBatch` or `PrefetchSetMatch` with matching `FencingToken` and `recorded_settlement: None`) returns `Err(_)` or a non-conforming `ResolutionStageOutput`.
//!   Decision: fails the producer contract when key-only resumption fails to emit a conforming output for an accepted reconcilable form.
//!   Dependency: `call_resolution_stage`.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind: ResolutionStageContractCheckKind::ResumeByKeyEmission`.
//! - `BRANCH-PRODUCER-CONTRACT-PASSED`: Condition: every composition-admitted input form in `params.declaration.accepted_input_forms()` (at least one) and every composition-admitted reconcilable `ResumeByKey` case succeeds through `call_resolution_stage` with a conforming `ResolutionStageOutput`.
//!   Decision: records checked counts across all admitted forms and resume cases in `ResolutionStageContractReport`.
//!   Dependency: `admit_resolution_stage_composition` and `call_resolution_stage`.
//!   Outcome: returns `Ok(ResolutionStageContractReport)`.
//!
//! Branches (`run_resolution_stage_consumer_contract` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-DECLARED-BOUND-FAILED`: Condition: `params.deps.members.get(&params.member_id)` is `None`, zero forms in `params.declaration.accepted_input_forms()` are admitted by `admit_resolution_stage_composition` (skipping forms rejected solely for `CrossSlotRelationViolation` or `CompensableFinalityRequiredAfterEffect`), or any composition-admitted accepted input form exercised at lower or upper declared bounds (`MIN_HEDGE_DELAY_MILLIS`/`MAX_HEDGE_DELAY_MILLIS`, `MIN_GRANT_WAIT_BUDGET_MILLIS`/`MAX_GRANT_WAIT_BUDGET_MILLIS`, `MIN_GRANT_REQUEST_BATCH_SIZE`/`MAX_GRANT_REQUEST_BATCH_SIZE`, `MIN_PREFETCH_CONCURRENCY`/`MAX_PREFETCH_CONCURRENCY`, `1`/`MAX_OUTAGE_PACKUMENT_VERSIONS`, and `MIN_HEALTH_PROBE_DEADLINE_MILLIS`/`MAX_HEALTH_PROBE_DEADLINE_MILLIS`) fails `admit_resolution_stage_composition` or `call_resolution_stage`.
//!   Decision: fails the consumer contract when the selected member is missing, admits zero forms, or fails acceptance or execution at a declared operational bound.
//!   Dependency: `BTreeMap::get`, `admit_resolution_stage_composition`, and `call_resolution_stage`.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind: ResolutionStageContractCheckKind::DeclaredBoundAdmission`.
//! - `BRANCH-CONSUMER-CONTRACT-OUT-OF-BOUND-ADMITTED`: Condition: either a [`crate::declaration`] plan-parameter policy constructed just outside a declared bound (`0` or `checked_add(1)` above its declared maximum) unexpectedly succeeds instead of returning `Err(ResolutionStageDeclarationError)`, or an out-of-bound `Fresh` payload under a composition-admitted operation (`SynthesizeOutagePackumentInput` with empty `candidate_roots`, `EnqueueGrantRequestBatchInput` with empty `asset_entries` or `asset_entries.len() > usize::from(MAX_GRANT_REQUEST_BATCH_SIZE)`, or `EvaluateIndependenceHealthInput` with empty `probe_components`) passed to `call_resolution_stage` returns `Ok(_)`, returns a non-`ValueRefusal` error, or fails to preserve moved `SignedIntentProduct` single-use inputs intact via `into_unconsumed_single_use_inputs()` on valid-count batches.
//!   Decision: fails the consumer contract when an out-of-bound descriptor, policy, or payload count is not refused closed with `ValueRefusal` and intact single-use recovery.
//!   Dependency: [`crate::declaration`] policy `try_new` constructors, `call_resolution_stage`, and `ResolutionStageError::into_unconsumed_single_use_inputs`.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind: ResolutionStageContractCheckKind::OutOfBoundRefusal`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-NOT-REFUSED`: Condition: an unaccepted input form descriptor, a `SI-20` cache-only forbidden operation, or a cross-slot descriptor violation passed directly to the selected member's `IResolutionStagePort::invoke` (and cross-checked through `call_resolution_stage`) returns `Ok(_)`, returns a non-`ValueRefusal` disposition, returns the wrong `ResolutionStageRefusalDetail` kind, or fails to return moved `SignedIntentProduct` single-use inputs intact via `into_unconsumed_single_use_inputs()`.
//!   Decision: fails the consumer contract when the member port or family call does not refuse an unaccepted form or mode/relation violation with intact pre-effect single-use move recovery.
//!   Dependency: `IResolutionStagePort::invoke`, `call_resolution_stage`, and `ResolutionStageError::into_unconsumed_single_use_inputs`.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind: ResolutionStageContractCheckKind::UnacceptedFormRefusal`.
//! - `BRANCH-CONSUMER-CONTRACT-ENVELOPE-OR-RESUME-FAILED`: Condition: any envelope-alignment (`ReceiptFormRefusal`), non-reconcilable `ResumeByKey` (`ReceiptFormRefusal`), `ResumeByKey` fencing conflict (`LiveLeaseConflict`), or `ResumeByKey` `ReplayedFailure` probe across all four `ObservedSettlementFactKind` variants passed directly to the selected member's `IResolutionStagePort::invoke` (and cross-checked through `call_resolution_stage`) returns `Ok(_)`, returns a wrong disposition or refusal detail, or violates single-use move recovery (intact on `Fresh` pre-effect refusal; empty on `ResumeByKey`, `LiveLeaseConflict`, and `ReplayedFailure`).
//!   Decision: fails the consumer contract with `EnvelopeAlignmentRefusal`, `LeaseConflictRefusal`, or `ReplayedFailureSurface` naming the violated contract check.
//!   Dependency: `IResolutionStagePort::invoke`, `call_resolution_stage`, and `ResolutionStageError::into_unconsumed_single_use_inputs`.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind` set to `EnvelopeAlignmentRefusal`, `LeaseConflictRefusal`, or `ReplayedFailureSurface`.
//! - `BRANCH-CONSUMER-CONTRACT-MALFORMED-VALUE-FAILED`: Condition: `params.malformed_payload_case` is `Some(case)` and either `admit_resolution_stage_composition` over `case.params` returns `Err(_)` or disagrees with `case.params.port_params.expected_output_form`, or `call_resolution_stage` returns `Ok(_)`, returns a non-`ValueRefusal` error, or fails to preserve the case's unconsumed `SignedIntentProduct` count inside `ResolutionStageError::into_unconsumed_single_use_inputs()`.
//!   Decision: fails the consumer contract when an accepted-form malformed payload fails pre-dispatch alignment or does not produce a `ValueRefusal` returning unconsumed single-use inputs.
//!   Dependency: `admit_resolution_stage_composition`, `call_resolution_stage`, and `ResolutionStageError::into_unconsumed_single_use_inputs`.
//!   Outcome: returns `Err(ResolutionStageContractFailure)` with `check_kind: ResolutionStageContractCheckKind::MalformedPayloadValueRefusal`.
//! - `BRANCH-CONSUMER-CONTRACT-PASSED`: Condition: every declared-bound admission, out-of-bound refusal, unaccepted-form refusal with single-use recovery, envelope/`ResumeByKey` fencing and `ReplayedFailure` check, and optional accepted-form malformed-payload `ValueRefusal` check succeeds.
//!   Decision: aggregates checked counts into `ResolutionStageContractReport`.
//!   Dependency: `IResolutionStagePort::invoke`, `admit_resolution_stage_composition`, and `call_resolution_stage`.
//!   Outcome: returns `Ok(ResolutionStageContractReport)`.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_probes;
#[cfg(any(test, feature = "test-support"))]
mod contract_helpers;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_dispatch_and_resume;
#[cfg(test)]
mod test_pre_dispatch;
#[cfg(test)]
mod test_resume;
#[cfg(test)]
mod test_support_port;

use std::fmt::{self, Debug, Formatter};

use crate::declaration::{ResolutionStageCallParams, ResolutionStagePayload};
use crate::port::ResolutionStageCallFuture;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_resolution_stage_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_resolution_stage_producer_contract;
pub use self::interface::{CallResolutionStageFn, ResolutionStageCallDeps};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    ResolutionStageConsumerContractParams, ResolutionStageConsumerMalformedCase,
    ResolutionStageContractCheckKind, ResolutionStageContractFailure,
    ResolutionStageContractFuture, ResolutionStageContractReport, ResolutionStageContractReturn,
    ResolutionStageProducerContractParams, RunResolutionStageConsumerContractFn,
    RunResolutionStageProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ResolutionStageCallDepsOverrides, ResolutionStageConsumerContractParamsOverrides,
    ResolutionStageConsumerMalformedCaseOverrides, ResolutionStageContractFailureOverrides,
    ResolutionStageContractReportOverrides, ResolutionStageProducerContractParamsOverrides,
    build_resolution_stage_call_deps, build_resolution_stage_consumer_contract_params,
    build_resolution_stage_consumer_malformed_case, build_resolution_stage_contract_failure,
    build_resolution_stage_contract_report, build_resolution_stage_producer_contract_params,
    mock_call_resolution_stage,
};

impl Debug for ResolutionStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_keys: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("ResolutionStageCallDeps")
            .field("members", &member_keys)
            .finish()
    }
}

/// Sole production family-call entrypoint into `resolution-stage-port`, enforcing member selection, `SI-20` cache-only isolation, pre-dispatch acceptance conformance, execution-context/envelope alignment, `ResumeByKey` reconcilable-operation fencing and `ReplayedFailure` short-circuiting, unchanged member-error propagation, post-call output-form verification, and pre-effect move recovery of unconsumed single-use inputs (`PR-03`, `PR-06` to `PR-12`, `LC-12`, `SI-13`, `SI-20`).
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-CALL-DEPS-DEBUG-SECRET-FREE, BRANCH-CALL-UNSELECTED-MEMBER, BRANCH-CALL-DISPATCH-SUCCESS
/// // Contract: call_resolution_stage refuses unregistered members with UnselectedIdentifier ahead of port execution, formats ResolutionStageCallDeps secret-free, and dispatches admitted CacheOnly calls directly to Ok(ResolutionStageOutput).
/// // Arrange: an empty ResolutionStageCallDeps, a wired ResolutionStageCallDeps with an inline CacheOnly port, and valid CacheOnly ResolvePackage call parameters and payload.
/// // Act: format deps via Debug, invoke call_resolution_stage on the empty deps and on the wired deps, and poll both Send futures to Ready.
/// // Assert: Debug exposes "hedged_resolution", the empty deps returns UnselectedIdentifier { identifier: HedgedResolution }, and the wired deps returns Ok(ResolutionStageOutput::ResolvedPackage(..)) matching expected_output_form.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
///     InputFingerprintConstructorParamsOverrides, SettlementOutcomeRecordVersion,
///     build_execution_stage_idempotency_key, build_input_fingerprint,
/// };
/// use protocol_products::merkle_commitment::{
///     CtMerkle512RootConstructorParamsOverrides, MerkleCodecKind, MerkleRootForm,
///     build_ct_merkle_512_root,
/// };
/// use resolution_stage_port::call::{ResolutionStageCallDeps, call_resolution_stage};
/// use resolution_stage_port::declaration::{
///     HealthProbeComponent, ResolutionConsentState, ResolutionConsentStateConstructorParams,
///     ResolutionHealthProbePolicy, ResolutionHealthProbePolicyConstructorParams,
///     ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParams,
///     ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage,
///     ResolutionStageCallParams, ResolutionStageExecutionContext,
///     ResolutionStageExecutionContextConstructorParams, ResolutionStageFinalityMode,
///     ResolutionStageFreshInput, ResolutionStageIdentifier, ResolutionStageInputForm,
///     ResolutionStageInvocationEnvelope, ResolutionStageOperationKind, ResolutionStageOutput,
///     ResolutionStageOutputForm, ResolutionStagePayload, ResolutionStagePlanParameters,
///     ResolutionStagePlanParametersConstructorParams, ResolutionStagePortParams,
///     ResolvePackageInput, ResolvedPackageOutput, ResolvedPackageOutputConstructorParams,
/// };
/// use resolution_stage_port::error::{
///     ResolutionFailedCapability, ResolutionStageDisposition, ResolutionStageRefusalDetail,
/// };
/// use resolution_stage_port::port::{
///     IResolutionStagePort, ResolutionStageCallFuture, ResolutionStageCallReturn,
/// };
///
/// struct CacheOnlyEchoPort;
///
/// impl IResolutionStagePort for CacheOnlyEchoPort {
///     fn invoke<'a>(
///         &'a self,
///         params: ResolutionStagePortParams,
///         _payload: ResolutionStagePayload,
///     ) -> ResolutionStageCallFuture<'a> {
///         let asset_root = build_ct_merkle_512_root(
///             CtMerkle512RootConstructorParamsOverrides::default(),
///         );
///         let output = ResolvedPackageOutput::try_new(ResolvedPackageOutputConstructorParams {
///             output_form: params.expected_output_form,
///             asset_root,
///             chosen_stage: ResolutionSourceStage::LocalPlaintextCas,
///             path_reason: ResolutionPathReason::PlaintextCasHit,
///             served_without_blocking_background: true,
///             decryption_authorized: false,
///             marked_deployment_dead: None,
///             background_grant_request_queued: false,
///             background_prefetch_queued: false,
///         });
///         Box::pin(async move {
///             match output {
///                 Ok(resolved) => Ok(ResolutionStageOutput::ResolvedPackage(resolved)),
///                 Err(_) => unreachable!("CacheOnly LocalPlaintextCas output is valid"),
///             }
///         })
///     }
/// }
///
/// fn poll_once(mut future: ResolutionStageCallFuture<'_>) -> Option<ResolutionStageCallReturn> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(res) => Some(res),
///         Poll::Pending => None,
///     }
/// }
///
/// // Arrange
/// let input_form = ResolutionStageInputForm::ResolvePackageCacheOnly {
///     plaintext_root_form: MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
/// };
/// let output_form = ResolutionStageOutputForm::ResolvedPackageCacheOnly {
///     plaintext_root_form: MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
/// };
/// let plan_parameters = ResolutionStagePlanParameters::try_new(
///     ResolutionStagePlanParametersConstructorParams {
///         operating_mode: ResolutionOperatingMode::CacheOnly,
///         operation_kind: ResolutionStageOperationKind::ResolvePackage,
///         consent_state: ResolutionConsentState::try_new(
///             ResolutionConsentStateConstructorParams {
///                 operating_mode: ResolutionOperatingMode::CacheOnly,
///                 automatic_grant_requests_consented: false,
///                 ciphertext_prefetch_consented: false,
///                 first_run_doubling_disclosed: false,
///             },
///         )?,
///         hedge_policy: ResolutionHedgeDeadlinePolicy::try_new(
///             ResolutionHedgeDeadlinePolicyConstructorParams {
///                 operating_mode: ResolutionOperatingMode::CacheOnly,
///                 hedge_delay_millis: 150,
///                 bounded_grant_wait_millis: 5_000,
///                 source_sequence: ResolutionOperatingMode::CacheOnly
///                     .canonical_source_sequence()
///                     .to_vec(),
///                 non_blocking_upstream_serve: true,
///             },
///         )?,
///         grant_batch_policy: None,
///         prefetch_policy: None,
///         health_probe_policy: ResolutionHealthProbePolicy::try_new(
///             ResolutionHealthProbePolicyConstructorParams {
///                 operating_mode: ResolutionOperatingMode::CacheOnly,
///                 probe_deadline_millis: 2_000,
///                 required_components: BTreeSet::from([
///                     HealthProbeComponent::PlaintextCas,
///                     HealthProbeComponent::IngestEndpoint,
///                 ]),
///             },
///         )?,
///         finality_mode: ResolutionStageFinalityMode::Compensable,
///         outage_packument_max_versions: 64,
///         admitted_release_set_form: None,
///     },
/// )?;
/// let call_params = ResolutionStageCallParams {
///     member_id: ResolutionStageIdentifier::HedgedResolution,
///     port_params: ResolutionStagePortParams {
///         plan_parameters,
///         accepted_input_form: input_form,
///         expected_output_form: output_form,
///     },
/// };
/// let execution_context = ResolutionStageExecutionContext::try_new(
///     ResolutionStageExecutionContextConstructorParams {
///         operation_kind: ResolutionStageOperationKind::ResolvePackage,
///         idempotency_key: build_execution_stage_idempotency_key(
///             ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///         ),
///         fencing_token: Some(FencingToken::initial()),
///         input_fingerprint: build_input_fingerprint(
///             InputFingerprintConstructorParamsOverrides::default(),
///         ),
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// )?;
/// let make_payload = || ResolutionStagePayload {
///     execution_context,
///     envelope: ResolutionStageInvocationEnvelope::Fresh(Box::new(
///         ResolutionStageFreshInput::ResolvePackage(ResolvePackageInput {
///             input_form,
///             expected_asset_root: Some(build_ct_merkle_512_root(
///                 CtMerkle512RootConstructorParamsOverrides::default(),
///             )),
///             hash_card: None,
///             release_set: None,
///             requester_principal: None,
///             ingest_available: true,
///         }),
///     )),
/// };
/// let empty_deps = ResolutionStageCallDeps {
///     members: BTreeMap::new(),
/// };
/// let mut wired_members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
///     BTreeMap::new();
/// wired_members.insert(
///     ResolutionStageIdentifier::HedgedResolution,
///     Box::new(CacheOnlyEchoPort),
/// );
/// let wired_deps = ResolutionStageCallDeps {
///     members: wired_members,
/// };
///
/// // Act
/// let debug_text = format!("{wired_deps:?}");
/// let unselected = poll_once(call_resolution_stage(
///     &empty_deps,
///     call_params.clone(),
///     make_payload(),
/// ));
/// let dispatched = poll_once(call_resolution_stage(
///     &wired_deps,
///     call_params,
///     make_payload(),
/// ));
///
/// // Assert
/// assert!(debug_text.contains("hedged_resolution"));
/// assert!(!debug_text.contains("CacheOnlyEchoPort"));
/// if let Some(Err(err)) = unselected {
///     assert_eq!(err.disposition(), ResolutionStageDisposition::ValueRefusal);
///     assert_eq!(err.failed_capability(), ResolutionFailedCapability::FamilyDispatch);
///     assert_eq!(
///         err.refusal_detail(),
///         Some(&ResolutionStageRefusalDetail::UnselectedIdentifier {
///             identifier: ResolutionStageIdentifier::HedgedResolution,
///         })
///     );
/// } else {
///     return Err("expected unselected member refusal".into());
/// }
/// if let Some(Ok(output)) = dispatched {
///     assert_eq!(output.output_form(), output_form);
/// } else {
///     return Err("expected CacheOnly dispatch success".into());
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_resolution_stage<'a>(
    deps: &'a ResolutionStageCallDeps,
    params: ResolutionStageCallParams,
    payload: ResolutionStagePayload,
) -> ResolutionStageCallFuture<'a> {
    let span = dispatch::make_call_span(&params, &payload);

    dispatch::execute_call_resolution_stage(deps, params, payload, span)
}
