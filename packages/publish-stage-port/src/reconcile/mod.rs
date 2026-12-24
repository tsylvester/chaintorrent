//! Lapsed-lease publication and dependency-closure reconciliation entrypoint over `idempotency-store-port` and `IPublishStagePort` (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//! Also cross-references [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//!
//! Coupled: `crate::call`
//!
//! This reconciliation folder sits in the write-path irreversible in-process application plan-stage package `publish-stage-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`idempotency_store_port::call`] with zero concrete, adapter, algebraic, or vendor dependencies, zero `port_substitute`, and zero direct operating-system clock, entropy, or filesystem reads other than the telemetry duration reading of `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]`, which feeds no decision or stored record.
//! It exposes `reconcile_publish_stage` as the sole lapsed-lease reconciliation entrypoint for `publish-stage-port`, reclaiming lapsed `FencingToken` leases exclusively through `idempotency_store_port::call::call_idempotency_store`, validating member selection and `admit_publish_stage_composition` (`PC-01` to `PC-03`, `FF-09`) ahead of store or port calls, querying external publication or dependency-closure settlement via `IPublishStagePort::observe_settlement`, persisting data-only `IdempotencyOutcomeRecord` settlements (`OutputProducts` or `ObservedServiceSettlement`, carrying zero stored errors or error codes), re-executing via key-only `IPublishStagePort::invoke` (`PublishInvocationEnvelope::ResumeByKey`) solely when `NoEffectRecorded` or plan-admitted crash repetition authorizes it, and surfacing unqueryable non-admitted lapsed records as explicit operator-escalation reports for `plan-orchestrator/completer` (`XA-03`).
//!
//! Requirements:
//! - `FF-09@v2`
//! - `PC-01@v2`
//! - `PC-02@v2`
//! - `PC-03@v2`
//! - `XA-03@v2`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across any multi-variant closed enum, zero production `Default` implementations, and zero per-function return wrappers):
//! - Named member-map, direct two-arm return, `Send`-future, and standalone function-pointer aliases in `interface.rs` (eliminating inline `BTreeMap<...>`, `Pin<Box<dyn Future<...>>>`, and composed `Result<...>` signatures):
//!   - `PublishStageReconcileMemberMap = BTreeMap<PublishStageIdentifier, PublishStageReconcileMember>` over `PublishStageIdentifier` from [`crate::declaration`] (ordered `BTreeMap` rather than `HashMap` so member lookup and diagnostics stay deterministic).
//!   - `PublishStageReconcileReturn = Result<PublishStageReconcileOutcome, PublishStageError>` over `PublishStageError` from [`crate::error`], returning the reconciled outcome or concrete-independent family error directly with zero per-function return wrapper.
//!   - `PublishStageReconcileFuture<'a> = Pin<Box<dyn Future<Output = PublishStageReconcileReturn> + Send + 'a>>` and `ReconcilePublishStageFn = for<'a> fn(&'a PublishStageReconcileDeps, PublishStageReconcileParams, PublishStageReconcilePayload) -> PublishStageReconcileFuture<'a>`.
//! - Closed reconciliation resolution, re-execution trigger, and operator-escalation identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` order and total canonical lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `PublishStageReconcileResolutionKind` (`AlreadySettledReplay`, `ObservedOutputSettled`, `ObservedDefinitiveRefusalSettled`, `ReexecutedAndSettled`, `RequiresOperatorEscalation`; `ALL: [Self; 5]`; spellings `"already_settled_replay"`, `"observed_output_settled"`, `"observed_definitive_refusal_settled"`, `"reexecuted_and_settled"`, `"requires_operator_escalation"`).
//!   - `PublishStageReexecutionTrigger` (`NoEffectRecorded`, `AdmittedCrashRepetition`; `ALL: [Self; 2]`; spellings `"no_effect_recorded"`, `"admitted_crash_repetition"`).
//!   - `PublishStageEscalationReason` (`UnqueryableWithoutCrashRepetitionAdmission`; `ALL: [Self; 1]`; spelling `"unqueryable_without_crash_repetition_admission"`).
//! - Four-slot standalone reconciliation inputs (`deps`, `params`, `payload`):
//!   - `PublishStageReconcileMember` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, custom metadata-only `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn IPublishStagePort`): `{ pub declaration: PublishStageMemberDeclaration, pub port: BoxedPublishStagePort }` over [`crate::declaration`] and [`crate::port`].
//!     Rationale: pairing `declaration` with uniquely owned `BoxedPublishStagePort` lets `reconcile_publish_stage` run `admit_publish_stage_composition`, read `PublishStageFinalityDeclaration::crash_repetition`, and invoke `IPublishStagePort::{observe_settlement, invoke}` without sharing concrete handles through `Arc` or `Rc`.
//!   - `PublishStageReconcileDeps` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, custom metadata-only `std::fmt::Debug` formatting `store_deps` and member declarations alone): `{ pub store_deps: IdempotencyStoreCallDeps, pub members: PublishStageReconcileMemberMap }` over [`idempotency_store_port::call`].
//!     Rationale: holding `IdempotencyStoreCallDeps` rather than a raw `IIdempotencyStorePort` ensures every durable lease reclamation and outcome settlement enters `idempotency-store-port` solely through `idempotency_store_port::call::call_idempotency_store`, holding no collaborator that no branch calls.
//!   - `PublishStageReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; zero production `Default`): `{ pub identifier: PublishStageIdentifier, pub plan_params: PublishStagePlanParams, pub input_forms: PublishStageInputForms, pub store_params: IdempotencyStoreCallParams, pub custodied_input_slots: Vec<SingleUseCustodySlotForm> }` over [`crate::declaration`], [`idempotency_store_port::call`], and [`idempotency_store_port::declaration`].
//!     Carries the selected publish-stage member identifier, fold-admitted `PublishStagePlanParams`, pre-fold `PublishStageInputForms` (checked via `admit_publish_stage_composition` ahead of any store or port call so `PC-01` to `PC-03` and `FF-09` invariants hold on reconciliation), holder-scoped `IdempotencyStoreCallParams`, and positional `custodied_input_slots` ordered by `0..slot_count` matching the recorded stage lease's single-use inputs where identical `SingleUseCustodySlotForm` entries may repeat across distinct positional slots (empty for zero-custody records or listing custody-eligible `SingleUseCustodySlotForm` entries such as `DeploymentAllocation`, `IssuanceSecret`, `SignedIntent`, `ClaimVoucher`, or `RawWrapper`).
//!   - `PublishStageReconcilePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; zero production `Default`): `{ pub execution_context: IdempotencyCallExecutionContext, pub idempotency_key: ExecutionStageIdempotencyKey, pub expected_fingerprint: Option<InputFingerprint>, pub target_deployment_id: Option<DeploymentId> }` over [`idempotency_store_port::call`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!     Uses narrowed `ExecutionStageIdempotencyKey` so `IdempotencyScopeKind::SagaRun` is unrepresentable on publish-stage reconciliation, supplies caller `clock-port`-issued `execution_context` so no OS clock is read for any reconciliation decision or record, forwards optional `expected_fingerprint` to `ResumeStageByKeyRequest` for retry `KeyPayloadMismatch` detection, and forwards optional `target_deployment_id` to `PublishStageSettlementQueryPayload`.
//! - Reconciled output payloads, escalation report, and closed outcome union (zero production `Default`, zero `Arc` or `Rc`, form-descriptor-only `Debug` on every single-use-bearing or secret-bearing type):
//!   - `ReconciledDerivePublisherKeysCustody` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): `{ pub deployment_id: DeploymentId, pub deployment_allocation_receipt: SingleUseCommitReceipt, pub parameter_set: ParameterSetProduct, pub derived_group_keys: Vec<DerivedPieceGroupKeyMaterial> }` over [`protocol_products::deployment_identity`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`], and [`crate::port`].
//!     Rationale: when `reconcile_publish_stage` settles a `DerivePublisherKeys` `PublishStageOutput` into `idempotency-store-port` under `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`, move-only `IssuanceSecretProduct` enters durable at-rest claim-once custody (`SettleStageOutcomeRequest::single_use_output_custody`) for at-most-once `ClaimSingleUseOutputs` delivery while returning the remaining derived key-hierarchy outputs intact without cloning or dropping move-only single-use material.
//!   - `PublishStageReconciledOutputPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): closed two-arm union enumerating `Complete(Box<PublishStageOutput>)` (for `PublicMultiUse` operations `PublishDeployment`, `BootstrapDependencyClosure`, and `SetDynamicPricingAndMint`, and for `DerivePublisherKeys` when `invoke(ResumeByKey)` settled internally and returned `settlement_outcome_envelope: None`) and `CustodiedDeriveKeys(Box<ReconciledDerivePublisherKeysCustody>)` (when `reconcile_publish_stage` moved `DerivePublisherKeysOutput::issuance_secret` into `idempotency-store-port` claim-once output custody).
//!   - `PublishStageAlreadySettledReplay` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub settled_replay: SettledStageReplay }` over [`boundary_wrappers::idempotency_primitives`] and [`idempotency_store_port::port`].
//!   - `PublishStageObservedOutputSettled` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub reclaimed_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub settled_output: PublishStageReconciledOutputPayload, pub settled_response: StageOutcomeSettledResponse }`.
//!   - `PublishStageObservedRefusalSettled` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub reclaimed_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub observed_outcome: ObservedSettlementOutcome, pub settled_response: StageOutcomeSettledResponse }` (carrying `settled_response.released_unconsumed_inputs: RecoveredSingleUseInputs` by move whenever `ObservedSettlementFactKind::NoEffectObserved` released custodied single-use inputs).
//!   - `PublishStageReexecutedAndSettled` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub reclaimed_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub trigger: PublishStageReexecutionTrigger, pub reexecuted_output: PublishStageReconciledOutputPayload, pub settled_response: Option<StageOutcomeSettledResponse> }` (`Some` when `reconcile_publish_stage` committed `output.settlement_outcome_envelope` via `SettleStageOutcome`; `None` when `IPublishStagePort::invoke` settled its store record internally and returned `settlement_outcome_envelope: None`).
//!   - `PublishStageEscalationReport` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation: PublishStageOperationKind, pub member_identifier: PublishStageIdentifier, pub finality_mode: PublishStageFinalityMode, pub reclaimed_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub recorded_input_fingerprint: InputFingerprint, pub recorded_deduplication_summary: Option<DeduplicationDescriptorSummary>, pub reason: PublishStageEscalationReason }` over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], and [`idempotency_store_port::error`] (carrying form-descriptor-only deduplication summaries with zero raw secrets, principal bytes, or host labels so `plan-orchestrator/completer` raises unresolvable alerts cleanly through `operator-escalation-port`).
//!   - `PublishStageReconcileOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`): closed five-arm union enumerating `AlreadySettledReplay(Box<PublishStageAlreadySettledReplay>)`, `ObservedOutputSettled(Box<PublishStageObservedOutputSettled>)`, `ObservedDefinitiveRefusalSettled(Box<PublishStageObservedRefusalSettled>)`, `ReexecutedAndSettled(Box<PublishStageReexecutedAndSettled>)`, and `RequiresOperatorEscalation(Box<PublishStageEscalationReport>)`, exposing `pub const fn resolution_kind(&self) -> PublishStageReconcileResolutionKind` and `pub fn stage_key(&self) -> ExecutionStageIdempotencyKey`.
//! - Uniquely owned secret-free reconciliation protocol error `PublishStageReconcileProtocolError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, boxed as `BoxedMemberError` inside `PublishStageError` and recoverable by reference via `PublishStageError::downcast_member_source::<PublishStageReconcileProtocolError>()`):
//!   - Enumerates `UnexpectedStoreOutputVariant { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`, `OutputOperationMismatch { expected_operation: PublishStageOperationKind, actual_operation: PublishStageOperationKind }`, `MissingSettlementOutcomeEnvelope { operation: PublishStageOperationKind }`, `SettlementEnvelopeFencingMismatch { expected_token: FencingToken, actual_token: FencingToken }`, `OutcomeRecordFormMismatch { operation: PublishStageOperationKind }`, `InvalidOutcomeRecord(IdempotencyStoreDeclarationError)` (exposed via `std::error::Error::source`), and `UnexpectedObservedSettlementArm { operation: PublishStageOperationKind }`.
//! - Single primary production entrypoint `reconcile_publish_stage<'a>(deps: &'a PublishStageReconcileDeps, params: PublishStageReconcileParams, payload: PublishStageReconcilePayload) -> PublishStageReconcileFuture<'a>` and direct workspace `tracing` instrumentation:
//!   - Runs every invocation, with its store calls and port calls, inside a `"publish_stage_reconcile"` `tracing::info_span!` attached across `.await` via `tracing::Instrument::instrument` (holding zero non-`Send` span guard and zero lock guard across any `.await`) carrying `run_key` (lowercase hex of `payload.idempotency_key.correlation_id()`), `stage_id` (lowercase hex of `payload.idempotency_key.stage_identity_digest()`), `member_identifier = params.identifier.name()`, `operation = params.plan_params.operation().name()`, `stage_namespace = params.store_params.plan_params.namespace().as_str()`, `run_key_scope = payload.execution_context.run_key.scope_kind().name()`, and `run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis()`.
//!   - Emits one structured outcome event in that span on every exit carrying `duration_millis`, `INFO` with `outcome = "ok"` and `resolution_kind` on `Ok`, and `WARN` with `outcome = "err"`, `disposition`, `failed_capability`, `recovery_action`, `refusal_detail_kind`, and `has_member_source` on `Err`, with zero raw secret or single-use payload bytes. `refusal_detail_kind` is the closed identifier `"none"` on a member-source cause; the member source's own `Display` text is never emitted.
//!   - `duration_millis` is the time elapsed from entry to exit by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`.
//!   - Emits an event with `setting = "timing_policy.lease_duration_millis"`, `lease_duration_millis`, and `policy_event_kind` whenever reconciliation observes `LiveLeaseConflict` (`"live_lease_conflict"`), reclaims a lapsed lease (`"lapsed_lease_reclaimed"`), re-executes (`"no_effect_recorded"` or `"admitted_crash_repetition"`), or escalates an unqueryable non-admitted lapsed lease (`"requires_operator_escalation"`).
//!   - `PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity`, the one composition refusal reporting a reached bound, emits a `WARN` event with `setting = "declaration.max_closure_dependencies"` (the member declaration's capacity, itself bounded by `MAX_DEPENDENCY_CLOSURE_ENTRIES`), `declared_count`, and `declaration_max_count`.
//!   - `call_idempotency_store` emits its own setting events for a `LeaseLapsed` refusal and for lease-window, retention-window, and custody-slot-count bound refusals; this folder emits no second copy of them.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders in `mock.rs` for every owned struct (`PublishStageReconcileMember` taking handed `port: BoxedPublishStagePort` ahead of `overrides`, `PublishStageReconcileDeps`, `PublishStageReconcileParams`, `PublishStageReconcilePayload`, `ReconciledDerivePublisherKeysCustody`, `PublishStageAlreadySettledReplay`, `PublishStageObservedOutputSettled`, `PublishStageObservedRefusalSettled`, `PublishStageReexecutedAndSettled`, and `PublishStageEscalationReport`), with zero enum builders for closed enums and zero `port_substitute` (unit tests in `test.rs` wire `IdempotencyStorePortSubstitute` from `idempotency_store_port::port_substitute` into `deps.store_deps` alongside an in-test `IPublishStagePort` stub).
//!   - Production-typed function mock `mock_reconcile_publish_stage` matching `ReconcilePublishStageFn` with identical signature, zero extra arguments, zero option bags, and zero call-recording state, returning a boxed ready `Send` future yielding `Ok(PublishStageReconcileOutcome::AlreadySettledReplay(...))` aligned with `payload.idempotency_key`.
//!
//! Branches (closed-set `Ord`, `ALL`, and `name` across `PublishStageReconcileResolutionKind`, `PublishStageReexecutionTrigger`, and `PublishStageEscalationReason`):
//! - `BRANCH-RECONCILE-CLOSED-SET-ORDER-AND-SPELLING`: Condition: `ALL` and `name(self)` on `PublishStageReconcileResolutionKind`, `PublishStageReexecutionTrigger`, and `PublishStageEscalationReason` are inspected across adjacent pairs, `BTreeSet` insertion, and every closed variant.
//!   Decision: derived `Ord` ranks every unit enum in strictly ascending `ALL` order and exhaustive `match` projects each variant onto its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name(self)` returns each variant's canonical static spelling.
//!
//! Branches (`PublishStageReconcileOutcome::resolution_kind` and `PublishStageReconcileOutcome::stage_key`):
//! - `BRANCH-RECONCILE-OUTCOME-PROJECTIONS`: Condition: `self` is any of the five closed `PublishStageReconcileOutcome` variants (`AlreadySettledReplay`, `ObservedOutputSettled`, `ObservedDefinitiveRefusalSettled`, `ReexecutedAndSettled`, or `RequiresOperatorEscalation`).
//!   Decision: exhaustive `match` projects each arm onto its matching `PublishStageReconcileResolutionKind` variant and its carried `ExecutionStageIdempotencyKey`.
//!   Dependency: none.
//!   Outcome: returns the arm's exact `PublishStageReconcileResolutionKind` or `ExecutionStageIdempotencyKey`.
//!
//! Branches (`PublishStageReconcileMember::fmt`, `PublishStageReconcileDeps::fmt`, and `PublishStageReconcileProtocolError` `Display` / `Error::source`):
//! - `BRANCH-RECONCILE-DIAGNOSTICS-SECRET-FREE`: Condition: `PublishStageReconcileMember` or `PublishStageReconcileDeps` is formatted via `Debug`, or `PublishStageReconcileProtocolError` is formatted via `Display` or inspected via `std::error::Error::source`.
//!   Decision: `Debug` renders `PublishStageMemberDeclaration` and `IdempotencyStoreCallDeps` metadata without touching `dyn IPublishStagePort` internals or raw secret bytes; `Display` formats closed operation spellings, `FencingToken` sequences, or `IdempotencyStoreDeclarationError` text; `Error::source` returns `Some(inner)` solely on `InvalidOutcomeRecord(inner)` and `None` on every direct variant.
//!   Dependency: `PublishStageOperationKind::name`, `IdempotencyStoreOperationKind::name`, `IdempotencyStoreDeclarationError::fmt`, and `std::fmt::Formatter::debug_struct` / `write_fmt`.
//!   Outcome: writes secret-free diagnostic text and preserves upstream `IdempotencyStoreDeclarationError` source chaining.
//!
//! Branches (`reconcile_publish_stage` — member selection, pre-reconcile form acceptance, and `idempotency-store-port` lease reclamation):
//! Every branch under this heading emits its outcome event, and any setting event, inside `"publish_stage_reconcile"` as the instrumentation contract states, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (target `"publish_stage_port::reconcile"`, bounded `max_records`, zero local subscriber, warm-up call, `set_global_default`/`with_default`, serialization lock, or harness).
//!
//! - `BRANCH-RECONCILE-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` is `None` or `member.declaration.member_id() != params.identifier`.
//!   Decision: refuses reconciliation for an unregistered or mismatched `PublishStageIdentifier` ahead of acceptance, store, or port calls (`XA-03`).
//!   Dependency: `BTreeMap::get`, `PublishStageMemberDeclaration::member_id`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: emits a structured outcome event and returns `Err(PublishStageError)` (`ValueRefusal`, `FamilyDispatch`, `AlignPlanDeclarationAndRetry`, `PublishStageRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, empty unconsumed single-use inputs).
//! - `BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2`: Condition: `member` is selected and `admit_publish_stage_composition(&member.declaration, &params.plan_params, &params.input_forms)` returns `Err(refusal)`.
//!   Decision: refuses non-compliant `PC-01` explicit-publisher, `PC-02` First Finder escrow, `PC-03` `CT-CLAIM-VOUCHER-V1`, or `FF-09` dependency-closure plans and input forms ahead of any store or port call, mapping each `PublishStageCompositionRefusal` variant onto its owning `PublishStageInputSlotRole`:
//!   - `ContentTerms` on `ContentTermsFormNotAccepted`, `ContentTermsFormMismatch`, `UnexpectedPaymentAssetForZeroPriceTier`, `MissingPaymentAssetForPricedTier`, and `NonCaip19PaymentAssetRefused`; `CompatibilityStatement` on `ChainNamespaceNotAccepted`, `PricingTierNotAccepted`, `StatementFormNotAccepted`, `CompatibilityStatementFormMismatch`, and `ReleaseSetDisallowsStatementForm`; `PieceGeometry` on `CounterLayoutMismatch` and `GroupIndexFormMismatch`; `MerkleCommitments` on `DisclosureModeNotAccepted`, `PlaintextDisclosureModeMismatch`, and `DisallowedCommitmentSchemeForCapability`.
//!   - `PublisherDerivationSecret` on `KeyLineageNotAccepted`, `KdfSuiteNotAccepted`, and `PublisherSeedFormMismatch`; `CredentialAndSidecar` on `CredentialFormNotAccepted`, `CredentialFormMismatch`, and `SidecarWrapSuiteMismatch`; `EnvelopeAndDelivery` on `DeliveryStatementDisallowsMintIssuance`; `SignedIntentAndLocators` on `EmittedSwarmLocatorFormNotAccepted`, `SignedIntentFormMismatch`, and `SignedIntentFormNotAccepted`; and `DependencyClosurePlan` on `ClosureModeNotAccepted` and `ClosureDependencyCountExceedsDeclarationCapacity`.
//!   - `PublisherAuthorityProof` on `MissingPublisherAuthorityProofClass`, `AuthorityProofClassNotAccepted`, `UnexpectedPublisherAuthorityProofForEscrow`, `UnexpectedClaimVoucherForEscrow`, `ClaimVoucherFormMismatch`, `ClaimVoucherFormNotAccepted`, `NonInitialPqKeyCommitmentForm`, and `HandshakeKeyCommitmentDisallowedForChain`; carried `slot` on `CommitmentSchemeSlotMismatch` and `SwarmLocatorFormNotAccepted`; and `DeploymentAllocation` on `OperationNotAccepted`, `FinalityModeNotDeclared`, `CrashRepetitionNotAdmitted`, `InvalidForwardExecutionScope`, `RequiredInnerFamilyMissing`, and `Declaration`.
//!
//!   Dependency: `admit_publish_stage_composition` from [`crate::acceptance`] and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: emits a structured outcome event and returns `Err(PublishStageError)` (`ValueRefusal`, `ReceiptValidation`, `AlignPlanDeclarationAndRetry`, `PublishStageRefusalDetail::ReceiptFormRefusal { expected_slot }`, empty unconsumed single-use inputs); a `ClosureDependencyCountExceedsDeclarationCapacity` refusal also emits the `"declaration.max_closure_dependencies"` setting event.
//! - `BRANCH-RECONCILE-STORE-LIVE-LEASE-CONFLICT@v2`: Condition: acceptance returns `Ok(output_forms)` and `expected_output_outcome_form` is built from `output_forms` via `OutcomeOutputSlotDeclaration::from_valid_slot` at `slot_index: 0` and `IdempotencyOutcomeRecordForm::from_single_output_slot`.
//!   Slot-kind mapping exhaustively projects `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` to `ValidOutcomeOutputSlotKind::IssuanceSecret(params.input_forms.issuance_secret_form())`, `PublicMultiUse` to `MultiUse(MultiUseOutputCustodyMode::PublicCanonical)`, `EncryptedMultiUse` to `MultiUse(MultiUseOutputCustodyMode::EncryptedAtRest)`, and `PublicSingleUseClaimOnce` to `DeploymentAllocation(params.input_forms.deployment_id_form())`; `call_idempotency_store` (`ResumeStageByKey`) then returns `Err(store_err)` with `store_err.refusal_detail() == Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_))`.
//!   Decision: refuses reconciliation while another holder's lease remains live and emits the `"timing_policy.lease_duration_millis"` event (`XA-03`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`, `IdempotencyStoreError::refusal_detail`, and `PublishStageError::from_ambiguous_live_lease_conflict`.
//!   Outcome: returns `Err(PublishStageError)` (`AmbiguousInFlightFailure`, `IdempotencyCustody`, `ReconcileInFlightPublicationLease`, `PublishStageRefusalDetail::LiveLeaseConflict`, zero single-use inputs).
//! - `BRANCH-RECONCILE-STORE-KEY-PAYLOAD-MISMATCH@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_err)` with `store_err.refusal_detail() == Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_))`.
//!   Decision: translates mismatched expected fingerprint reuse on an existing stage key into a family `KeyPayloadMismatch` value refusal (`XA-03`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`, `IdempotencyStoreError::refusal_detail`, and `PublishStageError::from_pre_effect_refusal`.
//!   Outcome: returns `Err(PublishStageError)` (`ValueRefusal`, `IdempotencyCustody`, `AlignPlanDeclarationAndRetry`, `PublishStageRefusalDetail::KeyPayloadMismatch`, empty unconsumed single-use inputs).
//! - `BRANCH-RECONCILE-STORE-REPLAYED-FAILURE@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_err)` with `store_err.refusal_detail() == Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_outcome_record))`.
//!   Decision: narrows `observed_outcome_record.record().envelope().clone().into_narrowing()` onto `SettlementOutcomeNarrowing::ObservedSettlement(outcome)` (failing closed with `PublishStageReconcileProtocolError::UnexpectedObservedSettlementArm` under `SettledPostEffect` if an `OutputProducts` envelope ever appeared) without reconstructing any stored error or error code (`XA-03`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`, `ObservedSettlementOutcomeRecord::record`, `IdempotencyOutcomeRecord::envelope`, `SettlementOutcomeEnvelope::into_narrowing`, and `PublishStageError::from_settled_refusal`.
//!   Outcome: returns `Err(PublishStageError)` (`SettledPostEffectFailure`, `IdempotencyCustody`, `InspectMemberDiagnosticsAndEscalate`, `PublishStageRefusalDetail::ReplayedFailure { outcome }`, zero single-use inputs).
//! - `BRANCH-RECONCILE-STORE-RESUME-FAILURE@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns any other `Err(store_err)` — specifically `IdempotencyStoreRefusalDetail` variants `RecordNotFound`, `ReceiptFormRefusal`, `UnselectedIdentifier`, `SupersededFencingToken`, `LeaseLapsed`, `RecordNotSettled`, `RecordAlreadySettled`, or `AlreadyClaimedSingleUseOutput`, or any opaque `MemberSource` error (such as an unreadable retained record version or custody cipher integrity failure).
//!   Decision: maps `store_err.disposition()` onto `PublishStageError` (`ValueRefusal` via `from_pre_effect_member_source` with `AlignPlanDeclarationAndRetry` and empty single-use inputs; `SettledPostEffectFailure` via `from_post_effect_member_source` with `InspectMemberDiagnosticsAndEscalate`; `PreEffectFailure` and `AmbiguousInFlightFailure` alike as `AmbiguousInFlightFailure` via `from_post_effect_member_source` with `ReconcileInFlightPublicationLease`), boxing `store_err` unchanged so callers recover `&IdempotencyStoreError` via `downcast_member_source::<IdempotencyStoreError>()` (`XA-03`). The stage under reconciliation is already in in-flight custody and unsettled, so a failure to reclaim it is never `PreEffectFailure`.
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`, `IdempotencyStoreError::disposition`, `PublishStageError::from_pre_effect_member_source`, and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (mapped disposition, `IdempotencyCustody`, mapped `PublishStageRecoveryAction`, opaque `MemberSource` downcastable to `IdempotencyStoreError`).
//! - `BRANCH-RECONCILE-STORE-UNEXPECTED-RESUME-OUTPUT@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Ok(store_output)` whose variant is not `IdempotencyStoreOutput::StageResumedOrReplay(_)`.
//!   Decision: fails closed ahead of any port call by boxing `PublishStageReconcileProtocolError::UnexpectedStoreOutputVariant { expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey, actual_operation }` under `AmbiguousInFlightFailure`, because the stage under reconciliation is already in in-flight custody and unsettled.
//!   Dependency: `idempotency_store_port::call::call_idempotency_store` and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (`AmbiguousInFlightFailure`, `IdempotencyCustody`, `ReconcileInFlightPublicationLease`, opaque `MemberSource` downcastable to `PublishStageReconcileProtocolError`).
//! - `BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(response))` with `StageResumeDecision::SettledReplay(settled_replay)`.
//!   Decision: returns the retained data-only `SettledStageReplay` directly without querying `IPublishStagePort::observe_settlement` or re-executing `IPublishStagePort::invoke` (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits a structured outcome event (`resolution_kind = "already_settled_replay"`) and returns `Ok(PublishStageReconcileOutcome::AlreadySettledReplay(Box::new(PublishStageAlreadySettledReplay { stage_key: payload.idempotency_key, settled_replay: *settled_replay })))`.
//!
//! Branches (`reconcile_publish_stage` — reclaimed lapsed-lease observation, settlement persistence, re-execution, and operator escalation):
//! Every branch under this heading emits its outcome event, and any setting event, inside `"publish_stage_reconcile"` as the instrumentation contract states, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` (target `"publish_stage_port::reconcile"`, bounded `max_records`, zero local subscriber, warm-up call, `set_global_default`/`with_default`, serialization lock, or harness).
//!
//! - `BRANCH-RECONCILE-OBSERVE-ERROR@v2`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `StageResumeDecision::ReclaimedInFlight(resumed)`, `"timing_policy.lease_duration_millis"` is emitted, in-memory `resumed.in_flight_custody_slots` are dropped (zeroizing copies while durable at-rest custody remains persisted in `idempotency-store-port`), and `member.port.observe_settlement(port_params, query_payload)` returns `Err(port_err)`.
//!   Decision: propagates the port's concrete-independent `PublishStageError` unchanged without mutating `idempotency-store-port` (`XA-03`).
//!   Dependency: `IPublishStagePort::observe_settlement`.
//!   Outcome: emits a structured outcome event and returns `Err(port_err)`.
//! - `BRANCH-RECONCILE-OBSERVED-OUTPUT-OPERATION-MISMATCH@v2`: Condition: `member.port.observe_settlement` returns `Ok(PublishStageSettlementObservation::Settled(output))` with `output.operation() != params.plan_params.operation()`.
//!   Decision: refuses an observed output whose operation disagrees with the planned explicit-publisher (`PC-01`, `PC-03`) or First Finder escrow (`PC-02`, `FF-09`) operation ahead of persisting any outcome record (`XA-03`); the refused report settles nothing, so the stage record remains unsettled in in-flight custody, and reconciling again does not correct a member's non-conforming report, so the recovery action escalates the member diagnostics.
//!   Dependency: `PublishStageOutput::operation`, `PublishStagePlanParams::operation`, and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (`AmbiguousInFlightFailure`, `ReceiptValidation`, `InspectMemberDiagnosticsAndEscalate`, opaque `MemberSource` downcastable to `PublishStageReconcileProtocolError::OutputOperationMismatch`).
//! - `BRANCH-RECONCILE-OBSERVED-OUTPUT-ENVELOPE-INVALID@v2`: Condition: `observe_settlement` returns `Ok(PublishStageSettlementObservation::Settled(output))` with matching `output.operation()`, and `output`'s `settlement_outcome_envelope` is `None` (`MissingSettlementOutcomeEnvelope`), carries `envelope.fencing_token() != resumed.active_fencing_token` (`SettlementEnvelopeFencingMismatch`), fails `IdempotencyOutcomeRecord::try_new` (`InvalidOutcomeRecord`), or fails `outcome_record.matches_form(&expected_output_outcome_form)` (`OutcomeRecordFormMismatch`).
//!   Decision: refuses settling an unverified, unfenced, or form-mismatched external observation ahead of moving any single-use output custody or calling `SettleStageOutcome` (`XA-03`); the refused report settles nothing, so the stage record remains unsettled in in-flight custody, and reconciling again does not correct a member's non-conforming report, so the recovery action escalates the member diagnostics.
//!   Dependency: `SettlementOutcomeEnvelope::fencing_token`, `IdempotencyOutcomeRecord::try_new`, `IdempotencyOutcomeRecord::matches_form`, and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (`AmbiguousInFlightFailure`, `IdempotencyCustody`, `InspectMemberDiagnosticsAndEscalate`, opaque `MemberSource` downcastable to `PublishStageReconcileProtocolError`).
//! - `BRANCH-RECONCILE-OBSERVED-OUTPUT-SETTLED@v2`: Condition: `observe_settlement` returns `Ok(PublishStageSettlementObservation::Settled(output))` with matching operation and valid `SettlementOutcomeEnvelope` matching `resumed.active_fencing_token` and `expected_output_outcome_form`, and `call_idempotency_store` (`SettleStageOutcome` with `observed_fact_kind: None`, moving `DerivePublisherKeysOutput::issuance_secret` into slot `0` via `SingleUseCustodySlot::from_protocol_product` on `DerivePublisherKeys` and passing empty `single_use_output_custody` on `PublishDeployment`, `BootstrapDependencyClosure`, and `SetDynamicPricingAndMint`) returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_response))`.
//!   Decision: persists the data-only `OutputProducts` outcome record under `resumed.active_fencing_token` (erasing durable in-flight input custody and encrypting any `DerivePublisherKeys` `IssuanceSecretProduct` output slot at rest) without re-executing `IPublishStagePort::invoke` (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
//!   Dependency: `IdempotencyOutcomeRecord::try_new`, `SingleUseCustodySlot::from_protocol_product`, and `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits a structured outcome event (`resolution_kind = "observed_output_settled"`) and returns `Ok(PublishStageReconcileOutcome::ObservedOutputSettled(Box::new(PublishStageObservedOutputSettled { .. })))` carrying `Complete(Box<PublishStageOutput>)` or `CustodiedDeriveKeys(Box<ReconciledDerivePublisherKeysCustody>)`.
//! - `BRANCH-RECONCILE-OBSERVED-REFUSAL-ENVELOPE-INVALID@v2`: Condition: `observe_settlement` returns `Ok(PublishStageSettlementObservation::DefinitiveRefusal(observed_outcome))` where `observed_outcome.fencing_token() != resumed.active_fencing_token` (`SettlementEnvelopeFencingMismatch`) or `ObservedSettlementOutcomeRecord::try_new` returns `Err(decl_err)` (`InvalidOutcomeRecord`).
//!   Decision: refuses persisting a fencing-mismatched or invalid external refusal observation ahead of calling `SettleStageOutcome` (`XA-03`); the refused report settles nothing, so the stage record remains unsettled in in-flight custody, and reconciling again does not correct a member's non-conforming report, so the recovery action escalates the member diagnostics.
//!   Dependency: `ObservedSettlementOutcome::fencing_token`, `ObservedSettlementOutcomeRecord::try_new`, and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (`AmbiguousInFlightFailure`, `IdempotencyCustody`, `InspectMemberDiagnosticsAndEscalate`, opaque `MemberSource` downcastable to `PublishStageReconcileProtocolError`).
//! - `BRANCH-RECONCILE-OBSERVED-DEFINITIVE-REFUSAL-SETTLED@v2`: Condition: `observe_settlement` returns `Ok(PublishStageSettlementObservation::DefinitiveRefusal(observed_outcome))` with valid `ObservedSettlementOutcomeRecord`, `outcome_form` is built via `IdempotencyOutcomeRecordForm::from_observed_settlement_form` allowing `Some(observed_outcome.observation().fact_kind())`, and `call_idempotency_store` (`SettleStageOutcome` with `observed_fact_kind: Some(fact_kind)` and empty `single_use_output_custody`) returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_response))`.
//!   Decision: persists the strictly data-only `ObservedServiceSettlement` outcome record (zero stored errors or error codes) under `resumed.active_fencing_token`, preserving `settled_response.released_unconsumed_inputs` by move whenever `ObservedSettlementFactKind::NoEffectObserved` released custodied single-use inputs (including `SingleUseDeploymentId`, `IssuanceSecretProduct`, `SignedIntentProduct`, and `PC-03` `ClaimVoucherProduct` slots) (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
//!   Dependency: `ObservedSettlementOutcomeRecord::try_new`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, and `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits a structured outcome event (`resolution_kind = "observed_definitive_refusal_settled"`) and returns `Ok(PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(Box::new(PublishStageObservedRefusalSettled { .. })))`.
//! - `BRANCH-RECONCILE-SETTLE-STORE-FAILURE@v2`: Condition: `call_idempotency_store` (`SettleStageOutcome`) on observed output settlement, observed definitive refusal settlement, or re-executed output settlement returns `Err(store_err)`.
//!   Decision: maps `store_err` under `PublishStagePostEffectDisposition::SettledPostEffect` (`InspectMemberDiagnosticsAndEscalate`) when the store reports the stage record settled (`store_err.disposition() == IdempotencyStoreDisposition::SettledPostEffectFailure`, or `store_err.refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(_))`) and under `PublishStagePostEffectDisposition::AmbiguousInFlight` (`ReconcileInFlightPublicationLease`) otherwise, because the stage record then remains unsettled in in-flight custody, boxing `store_err` unchanged for `downcast_member_source::<IdempotencyStoreError>()` (`XA-03`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`, `IdempotencyStoreError::disposition`, and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (`IdempotencyCustody`, opaque `MemberSource` downcastable to `IdempotencyStoreError`).
//! - `BRANCH-RECONCILE-STORE-UNEXPECTED-SETTLE-OUTPUT@v2`: Condition: `call_idempotency_store` (`SettleStageOutcome`) returns `Ok(store_output)` whose variant is not `IdempotencyStoreOutput::StageOutcomeSettled(_)`.
//!   Decision: fails closed by boxing `PublishStageReconcileProtocolError::UnexpectedStoreOutputVariant { expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome, actual_operation }` under `AmbiguousInFlight`, because the store reports no settlement of the stage record.
//!   Dependency: `idempotency_store_port::call::call_idempotency_store` and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (`AmbiguousInFlightFailure`, `IdempotencyCustody`, `ReconcileInFlightPublicationLease`, opaque `MemberSource` downcastable to `PublishStageReconcileProtocolError`).
//! - `BRANCH-RECONCILE-REEXECUTE-ERROR@v2`: Condition: `observe_settlement` returns `Ok(PublishStageSettlementObservation::NoEffectRecorded)` (`trigger = PublishStageReexecutionTrigger::NoEffectRecorded`), or returns `Ok(PublishStageSettlementObservation::IndeterminateUnqueryable)` while `finality_decl.crash_repetition() == PublishStageCrashRepetitionBehavior::MayRepeatAfterCrashRequiresPlanAdmission` and `params.plan_params.admit_crash_repetition()` is `true` (`trigger = PublishStageReexecutionTrigger::AdmittedCrashRepetition`); `"timing_policy.lease_duration_millis"` is emitted, and `member.port.invoke(port_params, PublishStagePayload { idempotency_key: payload.idempotency_key, fencing_token: Some(resumed.active_fencing_token), envelope: PublishInvocationEnvelope::ResumeByKey })` returns `Err(invoke_err)`.
//!   Decision: propagates the re-executed port call's `PublishStageError` unchanged without overwriting the store record (`XA-03`).
//!   Dependency: `PublishStageMemberDeclaration::finality_declaration_for`, `PublishStageFinalityDeclaration::crash_repetition`, `PublishStagePlanParams::admit_crash_repetition`, and `IPublishStagePort::invoke`.
//!   Outcome: emits a structured outcome event and returns `Err(invoke_err)`.
//! - `BRANCH-RECONCILE-REEXECUTE-OUTPUT-INVALID@v2`: Condition: re-executed `member.port.invoke(ResumeByKey)` returns `Ok(output)` whose `output.operation() != params.plan_params.operation()` (`OutputOperationMismatch`, `ReceiptValidation`), or whose `Some(envelope)` fails `envelope.fencing_token() == resumed.active_fencing_token` (`SettlementEnvelopeFencingMismatch`), `IdempotencyOutcomeRecord::try_new` (`InvalidOutcomeRecord`), or `outcome_record.matches_form(&expected_output_outcome_form)` (`OutcomeRecordFormMismatch`, `IdempotencyCustody`).
//!   Decision: refuses a mis-operated, unfenced, or form-mismatched re-execution output ahead of calling `SettleStageOutcome` (`XA-03`); the refused output settles nothing, so the stage record remains unsettled in in-flight custody although the re-executed effect has run, and reconciling again does not correct a member's non-conforming output, so the recovery action escalates the member diagnostics.
//!   Dependency: `PublishStageOutput::operation`, `IdempotencyOutcomeRecord::try_new`, `IdempotencyOutcomeRecord::matches_form`, and `PublishStageError::from_post_effect_member_source`.
//!   Outcome: returns `Err(PublishStageError)` (`AmbiguousInFlightFailure`, `ReceiptValidation` or `IdempotencyCustody`, `InspectMemberDiagnosticsAndEscalate`, opaque `MemberSource` downcastable to `PublishStageReconcileProtocolError`).
//! - `BRANCH-RECONCILE-REEXECUTE-SETTLED-BY-PORT@v2`: Condition: re-executed `member.port.invoke(ResumeByKey)` returns `Ok(output)` with matching `output.operation()` and `settlement_outcome_envelope == None`.
//!   Decision: accepts the member-internal settlement completed during `invoke(ResumeByKey)` without issuing a duplicate `SettleStageOutcome` write (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
//!   Dependency: `IPublishStagePort::invoke`.
//!   Outcome: emits a structured outcome event (`resolution_kind = "reexecuted_and_settled"`) and returns `Ok(PublishStageReconcileOutcome::ReexecutedAndSettled(Box::new(PublishStageReexecutedAndSettled { trigger, reexecuted_output: PublishStageReconciledOutputPayload::Complete(Box::new(output)), settled_response: None, .. })))`.
//! - `BRANCH-RECONCILE-REEXECUTE-SETTLED-BY-RECONCILE@v2`: Condition: re-executed `member.port.invoke(ResumeByKey)` returns `Ok(output)` with matching `output.operation()` and valid `Some(envelope)` matching `resumed.active_fencing_token` and `expected_output_outcome_form`, and `call_idempotency_store` (`SettleStageOutcome`, moving `DerivePublisherKeysOutput::issuance_secret` into slot `0` custody on `DerivePublisherKeys` and passing empty `single_use_output_custody` on `PublicMultiUse` operations) returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_response))`.
//!   Decision: persists the data-only `OutputProducts` outcome record under `resumed.active_fencing_token` and returns the reconciled output alongside `Some(*settled_response)` (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
//!   Dependency: `IPublishStagePort::invoke`, `IdempotencyOutcomeRecord::try_new`, `SingleUseCustodySlot::from_protocol_product`, and `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits a structured outcome event (`resolution_kind = "reexecuted_and_settled"`) and returns `Ok(PublishStageReconcileOutcome::ReexecutedAndSettled(Box::new(PublishStageReexecutedAndSettled { trigger, reexecuted_output, settled_response: Some(*settled_response), .. })))`.
//! - `BRANCH-RECONCILE-INDETERMINATE-ESCALATION@v2`: Condition: `observe_settlement` returns `Ok(PublishStageSettlementObservation::IndeterminateUnqueryable)` while `finality_decl.crash_repetition() == PublishStageCrashRepetitionBehavior::DeduplicatedByIdempotencyKey` (or `!params.plan_params.admit_crash_repetition()`).
//!   Decision: forbids unapproved repetition, leaves the unsettled lease unmutated in `idempotency-store-port`, emits the `"timing_policy.lease_duration_millis"` event, and builds a secret-free `PublishStageEscalationReport` projecting `resumed.recorded_deduplication` via `DeduplicationDescriptorSummary::from_identity` so `plan-orchestrator/completer` escalates the unresolvable lapsed lease through `operator-escalation-port` (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
//!   Dependency: `PublishStageMemberDeclaration::finality_declaration_for`, `PublishStageFinalityDeclaration::crash_repetition`, `PublishStagePlanParams::admit_crash_repetition`, and `DeduplicationDescriptorSummary::from_identity`.
//!   Outcome: emits a structured outcome event (`resolution_kind = "requires_operator_escalation"`) and returns `Ok(PublishStageReconcileOutcome::RequiresOperatorEscalation(Box::new(PublishStageEscalationReport { reason: PublishStageEscalationReason::UnqueryableWithoutCrashRepetitionAdmission, .. })))`.
//!
//! Branches (`mock_reconcile_publish_stage`, behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-MOCK-RECONCILE-PUBLISH-STAGE`: Condition: `mock_reconcile_publish_stage(_deps, _params, payload)` is called under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: constructs a ready `Send` future carrying a valid `PublishStageReconcileOutcome::AlreadySettledReplay` bound to `payload.idempotency_key` with zero call-recording state and zero collaborator invocations.
//!   Dependency: `build_publish_stage_already_settled_replay`.
//!   Outcome: resolves to `Ok(PublishStageReconcileOutcome::AlreadySettledReplay(_))` whose `stage_key()` equals `payload.idempotency_key`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod dispatch;
mod identifiers_and_diagnostics;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
mod settlement;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_escalation;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_observed_refusal_and_settle;
#[cfg(test)]
mod test_observed_settlement;
#[cfg(test)]
mod test_ports;
#[cfg(test)]
mod test_precheck_and_store;
#[cfg(test)]
mod test_reexecute_and_escalation;
#[cfg(test)]
mod test_settle_errors;
#[cfg(test)]
mod test_store_resume;
#[cfg(test)]
mod test_store_resume_failures;
#[cfg(test)]
mod test_telemetry;
mod validation;

use tracing::Instrument;

pub use interface::{
    PublishStageAlreadySettledReplay, PublishStageEscalationReason, PublishStageEscalationReport,
    PublishStageObservedOutputSettled, PublishStageObservedRefusalSettled,
    PublishStageReconcileDeps, PublishStageReconcileFuture, PublishStageReconcileMember,
    PublishStageReconcileMemberMap, PublishStageReconcileOutcome, PublishStageReconcileParams,
    PublishStageReconcilePayload, PublishStageReconcileProtocolError,
    PublishStageReconcileResolutionKind, PublishStageReconcileReturn,
    PublishStageReconciledOutputPayload, PublishStageReexecutedAndSettled,
    PublishStageReexecutionTrigger, ReconcilePublishStageFn, ReconciledDerivePublisherKeysCustody,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    PublishStageAlreadySettledReplayOverrides, PublishStageEscalationReportOverrides,
    PublishStageObservedOutputSettledOverrides, PublishStageObservedRefusalSettledOverrides,
    PublishStageReconcileDepsOverrides, PublishStageReconcileMemberOverrides,
    PublishStageReconcileParamsOverrides, PublishStageReconcilePayloadOverrides,
    PublishStageReexecutedAndSettledOverrides, ReconciledDerivePublisherKeysCustodyOverrides,
    build_publish_stage_already_settled_replay, build_publish_stage_escalation_report,
    build_publish_stage_observed_output_settled, build_publish_stage_observed_refusal_settled,
    build_publish_stage_reconcile_deps, build_publish_stage_reconcile_member,
    build_publish_stage_reconcile_params, build_publish_stage_reconcile_payload,
    build_publish_stage_reexecuted_and_settled, build_reconciled_derive_publisher_keys_custody,
    mock_reconcile_publish_stage,
};

/// Reclaims a lapsed `publish-stage-port` `FencingToken` lease through `idempotency_store_port::call::call_idempotency_store`, validates member selection and `admit_publish_stage_composition` (`PC-01` to `PC-03`, `FF-09`), queries external settlement via `IPublishStagePort::observe_settlement`, persists data-only settlement outcomes, re-executes key-only `ResumeByKey` solely when authorized, or emits a secret-free operator-escalation report (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: FF-09, PC-01, PC-02, PC-03, XA-03, BRANCH-RECONCILE-UNSELECTED-IDENTIFIER
/// // Contract: reconcile_publish_stage matches ReconcilePublishStageFn and refuses an unregistered PublishStageIdentifier with ValueRefusal/FamilyDispatch/UnselectedIdentifier ahead of store or port dispatch.
/// // Arrange: empty PublishStageReconcileDeps, default params selecting ExplicitPublisher, and a default PublishStageReconcilePayload.
/// // Act: assign reconcile_publish_stage to ReconcilePublishStageFn and poll the returned Send future to completion.
/// // Assert: resolves to Err(PublishStageError) equal to PreEffectRefusal(ValueRefusal, PublishDeployment, FamilyDispatch, AlignPlanDeclarationAndRetry, UnselectedIdentifier).
/// # #[cfg(feature = "test-support")]
/// # fn run() {
/// use std::task::{Context, Poll, Waker};
///
/// use publish_stage_port::declaration::{PublishStageIdentifier, PublishStageOperationKind};
/// use publish_stage_port::error::{
///     PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
///     PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
///     PublishStageRecoveryAction,
/// };
/// use publish_stage_port::reconcile::{
///     PublishStageReconcileDepsOverrides, PublishStageReconcileParamsOverrides,
///     PublishStageReconcilePayloadOverrides, ReconcilePublishStageFn,
///     build_publish_stage_reconcile_deps, build_publish_stage_reconcile_params,
///     build_publish_stage_reconcile_payload, reconcile_publish_stage,
/// };
///
/// // Arrange
/// let func: ReconcilePublishStageFn = reconcile_publish_stage;
/// let deps = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides::default());
/// let params =
///     build_publish_stage_reconcile_params(PublishStageReconcileParamsOverrides::default());
/// let payload =
///     build_publish_stage_reconcile_payload(PublishStageReconcilePayloadOverrides::default());
/// let expected = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
///     disposition: PublishStagePreEffectDisposition::ValueRefusal,
///     operation: PublishStageOperationKind::PublishDeployment,
///     failed_capability: PublishStageFailedCapability::FamilyDispatch,
///     recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
///     detail: PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
///         identifier: PublishStageIdentifier::ExplicitPublisher,
///     },
///     unconsumed_single_use_inputs: Vec::new(),
/// });
///
/// // Act
/// let mut fut = func(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("pre-dispatch refusal future unexpectedly pending"),
/// };
///
/// // Assert
/// assert_eq!(outcome, Err(expected));
/// # }
/// # #[cfg(feature = "test-support")]
/// # run();
/// ```
#[must_use]
pub fn reconcile_publish_stage<'a>(
    deps: &'a PublishStageReconcileDeps,
    params: PublishStageReconcileParams,
    payload: PublishStageReconcilePayload,
) -> PublishStageReconcileFuture<'a> {
    let span = telemetry::build_reconcile_span(&params, &payload);
    Box::pin(dispatch::reconcile_publish_stage_inner(deps, params, payload).instrument(span))
}
