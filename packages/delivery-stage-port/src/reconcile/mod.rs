//! Lapsed-lease delivery settlement reconciliation entrypoint over `idempotency-store-port` and `IDeliveryStagePort` (`XA-03`, `CD-01` to `CD-06`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//! Also cross-references [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//!
//! This reconciliation folder sits at the top of the write-path irreversible `delivery-stage-port` application stage family package and owns the sole production reconciliation entrypoint (`reconcile_delivery_stage`) alongside its collaborator bundle (`DeliveryStageReconcileDeps`), plan parameters (`DeliveryStageReconcileParams`), per-record payload (`DeliveryStageReconcilePayload`), move-only reconciliation outcome (`DeliveryStageReconcileOutcome`), closed escalation reasons (`DeliveryStageEscalationReason`), and concrete-independent typed error (`DeliveryStageReconcileError`).
//! Every reconciliation call reclaims lapsed `FencingToken` leases exclusively through `call_idempotency_store` from [`idempotency_store_port::call`], observes external delivery settlement read-only through `IDeliveryStagePort::inspect_settlement` from [`crate::port`], re-executes absent deliveries strictly through key-only `IDeliveryStagePort::invoke` (`DeliveryStageInvocationEnvelope::ResumeByKey`) when the admitted finality crash-repetition policy and plan parameters permit it, persists strictly data-only `IdempotencyOutcomeRecord` settlements (`OutputProducts` or `ObservedServiceSettlement`, carrying zero stored errors, zero error codes, and zero error text) under the reclaimed authoritative `FencingToken`, releases unconsumed single-use custody by move on `NoEffectObserved`, and classifies unresolvable records as `DeliveryStageReconcileOutcome::EscalationRequired` for `plan-orchestrator/completer` to raise through `operator-escalation-port`.
//! Because `delivery-stage-port` is an in-process application stage family whose outside-service boundaries live behind inner ports and whose dispatch entrypoint lives in its sibling call folder without depending on `reconcile`, this folder declares zero `port_substitute`, zero dependency on `delivery-stage-port/call`, zero concrete, adapter, algebraic, or vendor types, zero `Arc` or `Rc` handles on `IDeliveryStagePort`, zero production `Default` implementations, zero raw secret bytes in diagnostics, and zero shared word prefix or suffix across any closed enum's variants.
//!
//! Requirements:
//! - `XA-03@v3`
//! - `CD-01@v3`
//! - `CD-02@v3`
//! - `CD-03@v3`
//! - `CD-04@v3`
//! - `CD-05@v3`
//! - `CD-06@v3`
//!
//! Coupled: `crate::call`
//!
//! Architectural surface and owned types (zero concrete, adapter, algebraic, or vendor types; zero production `Default` implementations; zero per-function return wrappers; zero shared word prefix or suffix across any closed enum's variants):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `pub const ALL: [Self; N]` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `pub const fn name(self) -> &'static str`, boundary text admission `pub fn try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `pub const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized memory and scrubbed buffers never alias a valid variant), and boundary wire-code admission `pub fn try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`), returning `Result<Self, DeliveryStageReconcileIdentifierError>` via its named `*AdmissionReturn` alias:
//!   - `DeliveryStageReconcileDomain` (`DeliveryStageReconcileDomainAdmissionReturn`; `Domain`, `OutcomeKind`, `EscalationReason`, `ErrorKind`, `PortDefect`, spellings `"domain"`, `"outcome_kind"`, `"escalation_reason"`, `"error_kind"`, `"port_defect"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and invalid-wire-code refusals without holding closed-set names as text.
//!   - `DeliveryStageReconcileOutcomeKind` (`DeliveryStageReconcileOutcomeKindAdmissionReturn`; `AlreadySettledOutputs`, `AlreadySettledObservedRefusal`, `LiveLeaseHeld`, `RecordAbsentInStore`, `SettledFromExternalObservation`, `SettledAfterRerun`, `SettledObservedRefusal`, `StillPending`, `EscalationRequired`, spellings `"already_settled_outputs"`, `"already_settled_observed_refusal"`, `"live_lease_held"`, `"record_absent_in_store"`, `"settled_from_external_observation"`, `"settled_after_rerun"`, `"settled_observed_refusal"`, `"still_pending"`, `"escalation_required"`, wire codes `1_u8..=9_u8`):
//!     - Exposes `pub const fn is_terminal_for_key(self) -> bool` (`true` for `AlreadySettledOutputs`, `AlreadySettledObservedRefusal`, `RecordAbsentInStore`, `SettledFromExternalObservation`, `SettledAfterRerun`, and `SettledObservedRefusal`; `false` for `LiveLeaseHeld`, `StillPending`, and `EscalationRequired`) and `pub const fn requires_operator_escalation(self) -> bool` (`true` solely for `EscalationRequired`).
//!   - `DeliveryStageEscalationReason` (`DeliveryStageEscalationReasonAdmissionReturn`; `MissingDeduplicationIdentity`, `SingleUseOutputCustodyUnavailable`, `AmbiguousRerunOutcome`, spellings `"missing_deduplication_identity"`, `"single_use_output_custody_unavailable"`, `"ambiguous_rerun_outcome"`, wire codes `1_u8..=3_u8`) classifying unresolvable lapsed-lease delivery records handed to `plan-orchestrator/completer` for `operator-escalation-port` dispatch without storing errors or secrets.
//!   - `DeliveryStageReconcileErrorKind` (`DeliveryStageReconcileErrorKindAdmissionReturn`; `UnselectedDeliveryMember`, `ZeroReconcileStartTimestamp`, `AdmittedOutputFormsInconsistent`, `DeliveryOnlyOwnershipGuardMissing`, `ExecutionScopeDisallowed`, `ExpectedOutcomeFormInvalid`, `StorePlanMissingRequiredOperation`, `IdempotencyStore`, `DeliveryStageInspection`, `DeliveryStageRerun`, `NonConformantPortOutput`, spellings `"unselected_delivery_member"`, `"zero_reconcile_start_timestamp"`, `"admitted_output_forms_inconsistent"`, `"delivery_only_ownership_guard_missing"`, `"execution_scope_disallowed"`, `"expected_outcome_form_invalid"`, `"store_plan_missing_required_operation"`, `"idempotency_store"`, `"delivery_stage_inspection"`, `"delivery_stage_rerun"`, `"non_conformant_port_output"`, wire codes `1_u8..=11_u8`).
//!   - `DeliveryStageReconcilePortDefect` (`DeliveryStageReconcilePortDefectAdmissionReturn`; `SnapshotOperationMismatch`, `SettledSnapshotCarriesObservedRefusal`, `SettlementTimestampPrecedesKeyIssue`, `OutcomeEnvelopeDisagreesWithForm`, `RerunOutputArmMismatch`, `RerunTierBelowMinimum`, `HandoverSecretFormMismatch`, `RerunOutputCarriesObservedRefusal`, spellings `"snapshot_operation_mismatch"`, `"settled_snapshot_carries_observed_refusal"`, `"settlement_timestamp_precedes_key_issue"`, `"outcome_envelope_disagrees_with_form"`, `"rerun_output_arm_mismatch"`, `"rerun_tier_below_minimum"`, `"handover_secret_form_mismatch"`, `"rerun_output_carries_observed_refusal"`, wire codes `1_u8..=8_u8`).
//! - Secret-free identifier boundary-admission error `DeliveryStageReconcileIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `source()` returning `None`) enumerating `UnrecognizedName { domain: DeliveryStageReconcileDomain, unrecognized_name: String }` and `InvalidWireCode { domain: DeliveryStageReconcileDomain, wire_code: u8 }`.
//! - Four-slot reconciliation collaborators, plan parameters, payload, direct return/future aliases, and sole production entrypoint:
//!   - `DeliveryStageReconcileDeps` (`Send + Sync`, custom secret-free `std::fmt::Debug` rendering solely sorted `DeliveryStageIdentifier::name` keys from `delivery_members` alongside `IdempotencyStoreCallDeps`'s metadata-only `Debug`, zero `Clone`/`Copy`/`Default`):
//!     - Holds `pub delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>` over [`crate::declaration`] and [`crate::port`] and `pub idempotency_store: IdempotencyStoreCallDeps` over [`idempotency_store_port::call`], containing solely the two collaborator families `reconcile_delivery_stage` invokes with zero declaration or unused handles.
//!     - Rationale: owning `BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>` mirrors `delivery-stage-port`'s deterministic ordered dispatch without shared-ownership `Arc`/`Rc` handles on `IDeliveryStagePort`, while `IdempotencyStoreCallDeps` routes every store read, renewal, and settlement exclusively through `call_idempotency_store` so receipt acceptance and output-form checks are never bypassed.
//!   - `DeliveryStageReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, plain `pub` fields, zero production `Default`):
//!     - `pub admitted_output_forms: DeliveryStageOutputForms` (fold-admitted stage declaration projection from [`crate::acceptance`], carrying `member_id`, `admitted_form`, `compatibility_statement_form`, `release_form`, `operation_kind`, `finality`, `verified_verifier_form`, `output_slots`, and `output_custody_modes`).
//!     - `pub enforces_delivery_only_ownership_guard: bool` (plan-admitted delivery-only ownership transition guard propagated onto `DeliveryStagePortParams`).
//!     - `pub store_call_params: IdempotencyStoreCallParams` (selected `IdempotencyStoreIdentifier` and holder-scoped `IdempotencyStorePlanParams` from [`idempotency_store_port::call`] and [`idempotency_store_port::declaration`]).
//!     - `pub admit_crash_repetition_rerun: bool` (plan parameter explicitly governing whether an `Absent` external observation may trigger key-only `IDeliveryStagePort::invoke(ResumeByKey)` re-execution under `IdempotentUnderStageKey` or deduplication-backed `ReconcileLapsedLease` finality declarations; `SingleShotAtomicSettlement` never re-executes during background reconciliation).
//!     - Rationale: carrying `admitted_output_forms` from [`crate::acceptance`] constructs `DeliveryStagePortParams` directly from fold-admitted form descriptors without duplicating `selected_form`, `release_form`, `compatibility_statement_form`, `expected_verifier_form`, or `finality` across separate fields that could drift, while binding `ClaimLineage(IssuanceSecretHandover)` single-use output expectations to the fold-computed `DeliveryStageOutputSlotForm`.
//!   - `DeliveryStageReconcilePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, plain `pub` fields, zero raw secret bytes, zero production `Default`):
//!     - `pub execution_context: IdempotencyCallExecutionContext` (enclosing run key and `clock-port`-issued `call_started_at_unix_millis` from [`idempotency_store_port::call`] so reconciliation reads no operating-system clock).
//!     - `pub idempotency_key: ExecutionStageIdempotencyKey` (narrowed non-`SagaRun` stage, inner-call, finalizer, or compensation key from [`boundary_wrappers::idempotency_primitives`]).
//!     - `pub expected_fingerprint: Option<InputFingerprint>` (optional `64`-byte `KMAC256` input fingerprint from [`boundary_wrappers::idempotency_primitives`] verified on `ResumeStageByKey`).
//!     - `pub custodied_input_slots: Vec<SingleUseCustodySlotForm>` (positional `0..slot_count` declared single-use custody-slot forms from [`idempotency_store_port::declaration`] passed to `ResumeStageByKey` over [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`]).
//!     - `pub expected_outcome_form: IdempotencyOutcomeRecordForm` (declared `IdempotencyOutcomeArmForm::OutputProducts` outcome record schema from [`idempotency_store_port::declaration`] governing settled-product replay verification and `SettleStageOutcome` commits).
//!     - `pub deployment_id: DeploymentId`, `pub entitlement_id: Option<EntitlementId>`, `pub target_interval: Option<IntervalIndex>`, and `pub parameter_set_digest: Option<ParameterSetDigest>` over [`protocol_products::deployment_identity`] (read-only lookup keys assembling `DeliveryStageSettlementQuery` and `DeliveryStageResumeByKeyRequest` without duplicating `operation_kind`, which projects directly from `admitted_output_forms.admitted_form.operation_kind()`).
//!   - Direct two-arm return alias, heap-allocated `Send` future alias, function-type alias, and sole exported production function:
//!     - `pub type DeliveryStageReconcileReturn = Result<DeliveryStageReconcileOutcome, DeliveryStageReconcileError>;`
//!     - `pub type DeliveryStageReconcileFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = DeliveryStageReconcileReturn> + Send + 'a>>;`
//!     - `pub type DeliveryStageReconcileFn = for<'a> fn(&'a DeliveryStageReconcileDeps, DeliveryStageReconcileParams, DeliveryStageReconcilePayload) -> DeliveryStageReconcileFuture<'a>;`
//!     - `pub fn reconcile_delivery_stage<'a>(deps: &'a DeliveryStageReconcileDeps, params: DeliveryStageReconcileParams, payload: DeliveryStageReconcilePayload) -> DeliveryStageReconcileFuture<'a>`
//! - Structured reconciliation outcome structs and move-only closed nine-arm outcome enum `DeliveryStageReconcileOutcome` (zero stored error objects, zero error codes, zero error strings, zero raw secret bytes in `Debug`, zero `Arc`/`Rc` handles, zero production `Default`; move-only types omit `Clone` and `Copy` and gate constant-time `PartialEq`/`Eq` behind `#[cfg(any(test, feature = "test-support"))]`, delegating to `StageOutcomeSettledResponse`):
//!   - `ReconciledSettledReplay` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub settled_replay: SettledStageReplay }` over [`idempotency_store_port::port`].
//!   - `ReconciledObservedRefusalReplay` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub observed_outcome: ObservedSettlementOutcomeRecord }` over [`idempotency_store_port::declaration`].
//!   - `ReconciledLiveLease` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub active_fencing_token: FencingToken, pub lease_expires_at_unix_millis: u64 }`.
//!   - `ReconciledAbsentRecord` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind }`.
//!   - `ReconciledExternalSettlement` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))] PartialEq, Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub settled_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub observed_tier: SettlementTierIdentifier, pub settled_interval: Option<IntervalIndex>, pub outcome_digest: KeyedDigest, pub settled_response: StageOutcomeSettledResponse }` over [`boundary_wrappers::secret_wrapper`] and [`idempotency_store_port::port`].
//!   - `ReconciledRerunSettlement` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))] PartialEq, Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub settled_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub observed_tier: Option<SettlementTierIdentifier>, pub settled_response: StageOutcomeSettledResponse }`.
//!   - `ReconciledObservedRefusalSettlement` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))] PartialEq, Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub settled_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub observation: ObservedServiceSettlement, pub settled_response: StageOutcomeSettledResponse }` (delivering any unconsumed single-use inputs released on `ObservedSettlementFactKind::NoEffectObserved` once by move inside `settled_response.released_unconsumed_inputs`).
//!   - `ReconciledPendingSettlement` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub active_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub observed_tier: Option<SettlementTierIdentifier>, pub observed_at_unix_millis: std::num::NonZeroU64, pub lease_expires_at_unix_millis: u64 }`.
//!   - `DeliveryStageReconcileEscalation` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub operation_kind: DeliveryStageOperationKind, pub active_fencing_token: FencingToken, pub previous_lapsed_token: FencingToken, pub lease_expires_at_unix_millis: u64, pub input_fingerprint: InputFingerprint, pub reason: DeliveryStageEscalationReason, pub observed_tier: Option<SettlementTierIdentifier> }`.
//!   - `DeliveryStageReconcileOutcome` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `Send + Sync + 'static`, `#[cfg(any(test, feature = "test-support"))] PartialEq, Eq`; zero shared prefix or suffix across variants, boxing multi-field payloads so `DeliveryStageReconcileReturn` stays compact): `AlreadySettledOutputs(Box<ReconciledSettledReplay>)`, `AlreadySettledObservedRefusal(Box<ReconciledObservedRefusalReplay>)`, `LiveLeaseHeld(Box<ReconciledLiveLease>)`, `RecordAbsentInStore(ReconciledAbsentRecord)`, `SettledFromExternalObservation(Box<ReconciledExternalSettlement>)`, `SettledAfterRerun(Box<ReconciledRerunSettlement>)`, `SettledObservedRefusal(Box<ReconciledObservedRefusalSettlement>)`, `StillPending(Box<ReconciledPendingSettlement>)`, and `EscalationRequired(Box<DeliveryStageReconcileEscalation>)`, exposing `pub const fn kind(&self) -> DeliveryStageReconcileOutcomeKind`.
//! - Concrete-independent, move-only, thread-safe reconciliation error `DeliveryStageReconcileError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, secret-free `Debug` and `Display` rendering closed `.name()` identifiers and form descriptors alone, `PartialEq`, `Eq`, `std::error::Error`, boxing `IdempotencyStoreError` and `DeliveryStageError` so `Result` returns stay under the `clippy::result_large_err` threshold):
//!   - Pre-dispatch admission and authority variants: `UnselectedDeliveryMember { identifier: DeliveryStageIdentifier }`, `ZeroReconcileStartTimestamp`, `AdmittedOutputFormsInconsistent`, `DeliveryOnlyOwnershipGuardMissing { operation_kind: DeliveryStageOperationKind }`, `ExecutionScopeDisallowed { operation_kind: DeliveryStageOperationKind, finality_mode: DeliveryStageFinalityMode, declared_scope: ExecutionIdempotencyScopeKind, actual_scope: ExecutionIdempotencyScopeKind }`, `ExpectedOutcomeFormInvalid { operation_kind: DeliveryStageOperationKind }`, and `StorePlanMissingRequiredOperation { operation_kind: IdempotencyStoreOperationKind }`.
//!   - Callee-error and port-conformance variants: `IdempotencyStore { operation_kind: IdempotencyStoreOperationKind, source: Box<IdempotencyStoreError> }` over [`idempotency_store_port::error`], `DeliveryStageInspection { operation_kind: DeliveryStageOperationKind, active_fencing_token: FencingToken, source: Box<DeliveryStageError> }` and `DeliveryStageRerun { operation_kind: DeliveryStageOperationKind, active_fencing_token: FencingToken, source: Box<DeliveryStageError> }` over [`crate::error`], and `NonConformantPortOutput { defect: DeliveryStageReconcilePortDefect, active_fencing_token: FencingToken }`.
//!   - Exposes `pub const fn kind(&self) -> DeliveryStageReconcileErrorKind`, `pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `pub fn delivery_stage_error(&self) -> Option<&DeliveryStageError>`, `pub fn downcast_store_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `pub fn downcast_delivery_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, consuming `pub fn into_idempotency_store_error(self) -> Option<IdempotencyStoreError>`, consuming `pub fn into_delivery_stage_error(self) -> Option<DeliveryStageError>`, and `std::error::Error::source` returning `Some(source.as_ref())` on `IdempotencyStore`, `DeliveryStageInspection`, and `DeliveryStageRerun` and `None` on all leaf variants.
//! - Async cancel safety:
//!   - Holds zero lock guards across any `.await` point, so dropping `DeliveryStageReconcileFuture` cancels cleanly without blocking executor threads or losing durable store custody.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (zero `port_substitute`, zero mock variants on `DeliveryStageIdentifier`, zero `panic!`/`unwrap`/`expect`/`unsafe` on `--features test-support` library targets):
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`, using `Option<Option<T>>` for nullable `Option<T>` fields so callers distinguish omitted overrides from explicit `None`) and `build_<type>` builders for every owned struct exported by this folder: `DeliveryStageReconcileDeps`, `DeliveryStageReconcileParams`, `DeliveryStageReconcilePayload`, `ReconciledSettledReplay`, `ReconciledObservedRefusalReplay`, `ReconciledLiveLease`, `ReconciledAbsentRecord`, `ReconciledExternalSettlement`, `ReconciledRerunSettlement`, `ReconciledObservedRefusalSettlement`, `ReconciledPendingSettlement`, and `DeliveryStageReconcileEscalation`, with zero enum builders on closed identifiers, `DeliveryStageReconcileOutcome`, `DeliveryStageReconcileError`, or `DeliveryStageReconcileIdentifierError`.
//!   - Production-typed function mock `mock_reconcile_delivery_stage` implementing `DeliveryStageReconcileFn` with zero extra arguments, option bags, or call-recording state, returning a boxed ready `Send` future resolving to `Ok(DeliveryStageReconcileOutcome::RecordAbsentInStore(build_reconciled_absent_record(Default::default())))`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, and `wire_code` ordering across owned closed-set enums and totally ordered reconciliation parameter/outcome structs):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on every owned closed identifier (`DeliveryStageReconcileDomain`, `DeliveryStageReconcileOutcomeKind`, `DeliveryStageEscalationReason`, `DeliveryStageReconcileErrorKind`, `DeliveryStageReconcilePortDefect`) is inspected across adjacent pairs and `BTreeSet` insertion, and `DeliveryStageReconcileParams`, `ReconciledLiveLease`, `ReconciledAbsentRecord`, `ReconciledPendingSettlement`, and `DeliveryStageReconcileEscalation` instances are compared across single-field differences.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`) and orders totally ordered structs deterministically by fields in declared order.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL`, `BTreeSet` iteration order, and ascending `wire_code` agree identically, and struct comparisons order deterministically.
//!
//! Branches (`name`, `try_from_name`/`TryFrom<&str>`, `wire_code`, `try_from_wire_code`/`TryFrom<u8>`, and `DeliveryStageReconcileOutcomeKind` projections):
//! - `BRANCH-RECONCILE-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `DeliveryStageReconcileDomain`, `DeliveryStageReconcileOutcomeKind`, `DeliveryStageEscalationReason`, `DeliveryStageReconcileErrorKind`, or `DeliveryStageReconcilePortDefect` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`1_u8..=N_u8`, with `0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` wire code.
//! - `BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one declared spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no declared spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(DeliveryStageReconcileIdentifierError::UnrecognizedName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` wire code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or exceeds the target identifier's declared range.
//!   Decision: boundary admission fails closed on unrecognized wire code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(DeliveryStageReconcileIdentifierError::InvalidWireCode { domain, wire_code })`.
//! - `BRANCH-RECONCILE-OUTCOME-KIND-PROJECTIONS`: Condition: any closed `DeliveryStageReconcileOutcomeKind` variant is queried via `is_terminal_for_key(self)` or `requires_operator_escalation(self)`.
//!   Decision: exhaustive `match` classifies `AlreadySettledOutputs`, `AlreadySettledObservedRefusal`, `RecordAbsentInStore`, `SettledFromExternalObservation`, `SettledAfterRerun`, and `SettledObservedRefusal` as terminal (`true`), `LiveLeaseHeld`, `StillPending`, and `EscalationRequired` as non-terminal (`false`), and `EscalationRequired` alone as requiring operator escalation (`true`).
//!   Dependency: none.
//!   Outcome: returns the exact `bool`.
//!
//! Branches (`DeliveryStageReconcileDeps::fmt`, `DeliveryStageReconcileOutcome::kind`, `DeliveryStageReconcileError` accessors/extractors/`Display`/`source`, and `DeliveryStageReconcileIdentifierError`):
//! - `BRANCH-RECONCILE-DEPS-DEBUG-KEYS-ONLY`: Condition: `DeliveryStageReconcileDeps` is formatted via `std::fmt::Debug`.
//!   Decision: formats solely the sorted `DeliveryStageIdentifier::name` keys present in `self.delivery_members` alongside `self.idempotency_store`'s metadata-only `Debug`, exposing zero concrete port internals or raw secret bytes.
//!   Dependency: `BTreeMap::keys`, `DeliveryStageIdentifier::name`, `IdempotencyStoreCallDeps::fmt`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free collaborator diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-RECONCILE-OUTCOME-KIND-AND-SAFE-DEBUG`: Condition: any `DeliveryStageReconcileOutcome` variant is queried via `kind(&self)` or formatted via `std::fmt::Debug`.
//!   Decision: exhaustive `match` maps each of the nine arms to its matching `DeliveryStageReconcileOutcomeKind`, and `Debug` formats closed identifiers, form descriptors, and non-secret timestamps/digests alone without reading or emitting raw secret or single-use payload bytes.
//!   Dependency: `StageOutcomeSettledResponse::fmt` and closed identifier `name()` methods.
//!   Outcome: returns the exact `DeliveryStageReconcileOutcomeKind` or writes secret-free diagnostic output.
//! - `BRANCH-RECONCILE-ERROR-PROJECTIONS-DISPLAY-AND-SOURCE`: Condition: any `DeliveryStageReconcileError` variant is inspected via `kind`, `idempotency_store_error`, `delivery_stage_error`, `downcast_store_member_source`, `downcast_delivery_member_source`, `into_idempotency_store_error`, `into_delivery_stage_error`, `Display`, `Debug`, or `std::error::Error::source` (or `DeliveryStageReconcileIdentifierError` via `Display`/`source`).
//!   Decision: exhaustive `match` maps each error arm to its exact `DeliveryStageReconcileErrorKind`, delegates `source()` and `downcast_*_member_source` solely on `IdempotencyStore`, `DeliveryStageInspection`, and `DeliveryStageRerun` (`None` on all leaf variants), preserves moved inner errors intact through `into_idempotency_store_error` and `into_delivery_stage_error`, and renders `Display`/`Debug` strictly from closed `.name()` identifiers and non-secret metadata without raw secret bytes or opaque member error text.
//!   Dependency: `IdempotencyStoreError::downcast_member_source`, `DeliveryStageError::downcast_member_source`, and closed identifier `name()` methods.
//!   Outcome: returns the exact projection, downcast reference, moved inner error, `source()`, or secret-free diagnostic output.
//!
//! Branches (`reconcile_delivery_stage` — pre-dispatch member, timestamp, form, guard, scope, outcome-schema, and store-authority validation):
//! - `BRANCH-RECONCILE-UNSELECTED-DELIVERY-MEMBER@v3`: Condition: `deps.delivery_members.get(&params.admitted_output_forms.member_id)` returns `None`.
//!   Decision: refuses reconciliation ahead of any idempotency-store or delivery-port call (`XA-03`).
//!   Dependency: `BTreeMap::get`.
//!   Outcome: returns `DeliveryStageReconcileFuture<'a>` resolving directly to `Err(DeliveryStageReconcileError::UnselectedDeliveryMember { identifier: params.admitted_output_forms.member_id })`.
//! - `BRANCH-RECONCILE-ZERO-START-TIMESTAMP@v3`: Condition: delivery member is registered and `payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: refuses an uninitialized zero caller clock timestamp ahead of any store or port invocation (`XA-03`).
//!   Dependency: `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::ZeroReconcileStartTimestamp)`.
//! - `BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS@v3`: Condition: delivery member is registered, start timestamp is valid, and `params.admitted_output_forms` violates internal consistency (`operation_kind != admitted_form.operation_kind()`, `verified_verifier_form != admitted_form.verifier_form()`, `!release_form.admits_statement_form(compatibility_statement_form)`, classical `SuiteChainFormsIdentifier::Evm` paired with `release_form != ReleaseCompatibilitySetFormDescriptor::DualStage`, or `ClaimLineage(IssuanceSecretHandover)` lacking `DeliveryStageOutputSlotForm::HandedOverIssuanceSecret` at `DeliveryStageOutputSlot::HandedOverIssuanceSecret` in `output_slots`).
//!   Decision: fails closed ahead of any store reclamation or port call so drifted or hand-forged `DeliveryStageOutputForms` never govern settlement reconciliation (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `DeliveryStageFormDescriptor::operation_kind`, `DeliveryStageFormDescriptor::verifier_form`, `DeliveryStageFormDescriptor::chain_forms`, and `ReleaseCompatibilitySetFormDescriptor::admits_statement_form`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::AdmittedOutputFormsInconsistent)`.
//! - `BRANCH-RECONCILE-OWNERSHIP-GUARD-MISSING@v3`: Condition: `params.admitted_output_forms` is consistent, `params.admitted_output_forms.admitted_form.requires_delivery_only_ownership_transition()` is `true` (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ClaimLineage(VoluntaryReplacement)`), and `!params.enforces_delivery_only_ownership_guard`.
//!   Decision: refuses reconciliation missing the mandatory delivery-only ownership guard ahead of any store or port invocation (`CD-01`, `CD-02`, `CD-03`, `CD-05`, `CD-06`).
//!   Dependency: `DeliveryStageFormDescriptor::requires_delivery_only_ownership_transition`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::DeliveryOnlyOwnershipGuardMissing { operation_kind })`.
//! - `BRANCH-RECONCILE-EXECUTION-SCOPE-DISALLOWED@v3`: Condition: prior checks pass and `payload.idempotency_key.execution_scope_kind()` disagrees with `params.admitted_output_forms.finality.execution_scope_kind()` while either `!params.admitted_output_forms.finality.finality_mode().requires_finalizer_and_compensation()` or `actual_scope` is neither `ExecutionIdempotencyScopeKind::SagaFinalizer` nor `ExecutionIdempotencyScopeKind::SagaCompensation`.
//!   Decision: refuses disallowed primary or child-hook execution scopes ahead of store reclamation (`XA-03`).
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind`, `DeliveryStageFinalityDeclaration::execution_scope_kind`, `DeliveryStageFinalityDeclaration::finality_mode`, and `DeliveryStageFinalityMode::requires_finalizer_and_compensation`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::ExecutionScopeDisallowed { operation_kind, finality_mode, declared_scope, actual_scope })`.
//! - `BRANCH-RECONCILE-EXPECTED-OUTCOME-FORM-INVALID@v3`: Condition: execution scope is admitted and `payload.expected_outcome_form.arm_form()` is not `IdempotencyOutcomeArmForm::OutputProducts { output_slots }`, OR on primary-scope `ClaimLineage(IssuanceSecretHandover)` `output_slots` does not declare exactly one single-use claim-once slot with `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` and `Some(SingleUseCustodySlotForm::IssuanceSecret(expected_form))` matching `admitted_output_forms.output_slots`'s `HandedOverIssuanceSecret` descriptor, OR on any non-handover primary operation or `SagaFinalizer`/`SagaCompensation` hook `output_slots` declares any single-use claim-once slot (`custody_mode().is_single_use()`).
//!   Decision: enforces alignment between `payload.expected_outcome_form` and the fold-admitted output custody model ahead of reclaiming the store lease (`XA-03`, `CD-06`).
//!   Dependency: `IdempotencyOutcomeRecordForm::arm_form`, `OutcomeOutputSlotDeclaration::custody_mode`, `OutcomeOutputSlotDeclaration::single_use_custody_form`, and `OutputSlotCustodyMode::is_single_use`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid { operation_kind })`.
//! - `BRANCH-RECONCILE-STORE-PLAN-OPERATION-MISSING@v3`: Condition: prior checks pass and inspecting `[IdempotencyStoreOperationKind::ResumeStageByKey, IdempotencyStoreOperationKind::RenewStageLease, IdempotencyStoreOperationKind::SettleStageOutcome]` in ascending order finds an operation absent from `params.store_call_params.plan_params.admitted_operations()`.
//!   Decision: fails closed ahead of reclaiming any lease when the holder's `IdempotencyStorePlanParams` lacks any operation required to reclaim, renew, or settle a delivery-stage record (guaranteeing `StageLeasesAndOutcomes` table admission by `IdempotencyStorePlanParams` construction) (`XA-03`).
//!   Dependency: `IdempotencyStorePlanParams::admitted_operations`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::StorePlanMissingRequiredOperation { operation_kind: missing_operation })`.
//!
//! Branches (`reconcile_delivery_stage` — `idempotency-store-port/call` `ResumeStageByKey` reclamation and already-resolved short circuits):
//! - `BRANCH-RECONCILE-ALREADY-SETTLED-OUTPUTS@v3`: Condition: pre-dispatch checks succeed and `call_idempotency_store` (`ResumeStageByKey`) resolves to `Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))` carrying `StageResumeDecision::SettledReplay(settled_replay)`.
//!   Decision: short-circuits without invoking `IDeliveryStagePort` because durable store custody already holds the settled `OutputProducts` record for `payload.idempotency_key` (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::AlreadySettledOutputs(Box::new(ReconciledSettledReplay { stage_key: payload.idempotency_key, operation_kind, settled_replay: *settled_replay })))`.
//! - `BRANCH-RECONCILE-ALREADY-SETTLED-OBSERVED-REFUSAL@v3`: Condition: `call_idempotency_store` (`ResumeStageByKey`) resolves to `Err(store_error)` whose `refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_outcome))`.
//!   Decision: preserves the strictly data-only `ObservedSettlementOutcomeRecord` without reconstructing any member error or calling `IDeliveryStagePort` (`XA-03`).
//!   Dependency: `call_idempotency_store` and `IdempotencyStoreError::refusal_detail`.
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::AlreadySettledObservedRefusal(Box::new(ReconciledObservedRefusalReplay { stage_key: payload.idempotency_key, operation_kind, observed_outcome })))`.
//! - `BRANCH-RECONCILE-LIVE-LEASE-HELD@v3`: Condition: `call_idempotency_store` (`ResumeStageByKey`) resolves to `Err(store_error)` whose `refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx))`.
//!   Decision: leaves the active holder's live fencing lease undisturbed without inspecting or re-running `IDeliveryStagePort` (`XA-03`).
//!   Dependency: `call_idempotency_store`, `IdempotencyStoreError::refusal_detail`, `LiveLeaseConflictContext::active_fencing_token`, and `LiveLeaseConflictContext::lease_expires_at_unix_millis`.
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::LiveLeaseHeld(Box::new(ReconciledLiveLease { stage_key: payload.idempotency_key, operation_kind, active_fencing_token: ctx.active_fencing_token(), lease_expires_at_unix_millis: ctx.lease_expires_at_unix_millis() })))`.
//! - `BRANCH-RECONCILE-RECORD-ABSENT-IN-STORE@v3`: Condition: `call_idempotency_store` (`ResumeStageByKey`) resolves to `Err(store_error)` whose `refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::RecordNotFound(_))`.
//!   Decision: reports absence in the holder's durable namespace without calling `IDeliveryStagePort` (`XA-03`).
//!   Dependency: `call_idempotency_store` and `IdempotencyStoreError::refusal_detail`.
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::RecordAbsentInStore(ReconciledAbsentRecord { stage_key: payload.idempotency_key, operation_kind }))`.
//! - `BRANCH-RECONCILE-STORE-RESUME-ERROR@v3`: Condition: `call_idempotency_store` (`ResumeStageByKey`) resolves to any other `Err(store_error)` (such as `KeyPayloadMismatch`, `ReceiptFormRefusal`, `UnselectedIdentifier`, or an opaque store `MemberSource` error).
//!   Decision: preserves `store_error` unchanged (retaining disposition, refusal detail, and downcastable opaque member source) (`XA-03`).
//!   Dependency: `call_idempotency_store`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::IdempotencyStore { operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey, source: Box::new(store_error) })`.
//!
//! Branches (`reconcile_delivery_stage` — external read-only observation via `IDeliveryStagePort::inspect_settlement` after reclaiming a lapsed lease):
//! - `BRANCH-RECONCILE-INSPECTION-ERROR@v3`: Condition: `ResumeStageByKey` reclaims a lapsed lease (`StageResumeDecision::ReclaimedInFlight(resumed)`), and `member.inspect_settlement(port_params, DeliveryStageSettlementQuery { idempotency_key: payload.idempotency_key, input_fingerprint: Some(resumed.recorded_fingerprint.composite_fingerprint()), operation_kind, deployment_id: payload.deployment_id, entitlement_id: payload.entitlement_id, target_interval: payload.target_interval, parameter_set_digest: payload.parameter_set_digest })` resolves to `Err(delivery_error)`.
//!   Decision: preserves `delivery_error` unchanged (retaining disposition, capability, recovery action, refusal detail, and downcastable opaque concrete member source) without settling or mutating store custody so the lease may lapse cleanly to a later retry (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `IDeliveryStagePort::inspect_settlement`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::DeliveryStageInspection { operation_kind, active_fencing_token: resumed.active_fencing_token, source: Box::new(delivery_error) })`.
//! - `BRANCH-RECONCILE-SNAPSHOT-OPERATION-OR-TIMESTAMP-DEFECT@v3`: Condition: `member.inspect_settlement` resolves to `Ok(snapshot)` whose `operation_kind` disagrees with `admitted_output_forms.admitted_form.operation_kind()` (`SnapshotOperationMismatch`), OR whose observation timestamp (`snapshot.observed_at_unix_millis.get()`, `pending.observed_at_unix_millis.get()`, `absent.observed_at_unix_millis.get()`, or `obs.observation.observed_at_unix_millis()`) is strictly less than `payload.idempotency_key.issued_at_unix_millis()` (`SettlementTimestampPrecedesKeyIssue`).
//!   Decision: rejects the non-conformant port snapshot fail-closed ahead of any lease renewal, re-run, or durable settlement commit (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `ExecutionStageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::NonConformantPortOutput { defect, active_fencing_token: resumed.active_fencing_token })`.
//! - `BRANCH-RECONCILE-SETTLED-BELOW-MINIMUM-TIER-RENEWED@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::Settled(snapshot))` passing operation and timestamp checks, `admitted_output_forms.admitted_form` declares a `minimum_settlement_tier` (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, or `ArchiveEnvelopePickup`) with `!snapshot.observed_tier.satisfies_minimum(minimum_tier)`, and `call_idempotency_store` (`RenewStageLease` under `resumed.active_fencing_token`) succeeds.
//!   Decision: refuses to commit durable settlement before the required settlement finality depth (`Soft` / `Hard` / `Settled`) is reached, extends the fencing lease under `resumed.active_fencing_token`, and returns `StillPending` (`XA-03`, `CD-01`, `CD-02`, `CD-04`, `CD-05`).
//!   Dependency: `SettlementTierIdentifier::satisfies_minimum` and `call_idempotency_store` (`RenewStageLease`).
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::StillPending(Box::new(ReconciledPendingSettlement { stage_key: payload.idempotency_key, operation_kind, active_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, observed_tier: Some(snapshot.observed_tier), observed_at_unix_millis: snapshot.observed_at_unix_millis, lease_expires_at_unix_millis })))`.
//! - `BRANCH-RECONCILE-SETTLED-SINGLE-USE-CUSTODY-UNAVAILABLE@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::Settled(snapshot))` passing operation, timestamp, and finality-tier checks, `snapshot.outcome_envelope` narrows to `SettlementOutcomeNarrowing::OutputProducts(_)`, and `payload.expected_outcome_form` declares a single-use claim-once output slot (primary-scope `ClaimLineage(IssuanceSecretHandover)`'s `HandedOverIssuanceSecret`).
//!   Decision: refuses to fabricate a live move-only `SingleUseCustodySlot` from a read-only settlement snapshot and leaves the reclaimed lease fenced (`XA-03`, `CD-06`).
//!   Dependency: `SettlementOutcomeEnvelope::into_narrowing`.
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::EscalationRequired(Box::new(DeliveryStageReconcileEscalation { stage_key: payload.idempotency_key, operation_kind, active_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, lease_expires_at_unix_millis: resumed.lease_expires_at_unix_millis, input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(), reason: DeliveryStageEscalationReason::SingleUseOutputCustodyUnavailable, observed_tier: Some(snapshot.observed_tier) })))`.
//! - `BRANCH-RECONCILE-SETTLED-SNAPSHOT-NON-CONFORMANT@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::Settled(snapshot))` passing operation, timestamp, and finality-tier checks, and either `snapshot.outcome_envelope.into_narrowing()` yields `SettlementOutcomeNarrowing::ObservedSettlement(_)` (`SettledSnapshotCarriesObservedRefusal`), OR on multi-use `payload.expected_outcome_form` re-framing the `OutputProducts` payload under `(admitted_output_forms.finality.outcome_record_version(), resumed.active_fencing_token, snapshot.observed_at_unix_millis.get())` into `IdempotencyOutcomeRecord::try_new` with `expected_outcome_form`'s `output_slot_declarations` fails or disagrees with `IdempotencyOutcomeRecord::matches_form(&payload.expected_outcome_form)` (`OutcomeEnvelopeDisagreesWithForm`).
//!   Decision: refuses non-conformant external settlement encodings fail-closed ahead of `SettleStageOutcome` (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `SettlementOutcomeEnvelope::into_narrowing`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `IdempotencyOutcomeRecord::matches_form`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::NonConformantPortOutput { defect, active_fencing_token: resumed.active_fencing_token })`.
//! - `BRANCH-RECONCILE-SETTLED-FROM-EXTERNAL-OBSERVATION@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::Settled(snapshot))` passing operation, timestamp, finality-tier, multi-use output, and `IdempotencyOutcomeRecord::matches_form` checks, and `call_idempotency_store` (`SettleStageOutcome` under `resumed.active_fencing_token` with `single_use_output_custody: Vec::new()`) resolves to `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_response))`.
//!   Decision: durably commits the data-only `OutputProducts` record under the authoritative reclaimed fencing token, erasing in-flight single-use input custody (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store` (`SettleStageOutcome`).
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::SettledFromExternalObservation(Box::new(ReconciledExternalSettlement { stage_key: payload.idempotency_key, operation_kind, settled_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, observed_tier: snapshot.observed_tier, settled_interval: snapshot.settled_interval, outcome_digest: snapshot.outcome_digest, settled_response: *settled_response })))`.
//! - `BRANCH-RECONCILE-PENDING-LEASE-RENEWED@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::Pending(pending))` passing operation and timestamp checks, and `call_idempotency_store` (`RenewStageLease` under `resumed.active_fencing_token`) succeeds.
//!   Decision: extends the reclaimed fencing lease while external settlement remains pending confirmation and returns `StillPending` without re-running or escalating (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `call_idempotency_store` (`RenewStageLease`).
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::StillPending(Box::new(ReconciledPendingSettlement { stage_key: payload.idempotency_key, operation_kind, active_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, observed_tier: pending.observed_tier, observed_at_unix_millis: pending.observed_at_unix_millis, lease_expires_at_unix_millis })))`.
//! - `BRANCH-RECONCILE-OBSERVED-REFUSAL-SETTLED@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::ObservedRefusal(observed_refusal))` passing operation and timestamp checks, and `call_idempotency_store` (`SettleStageOutcome` under `resumed.active_fencing_token` carrying `SettlementOutcomePayload::ObservedSettlement(observed_refusal.observation)` at `settled_at_unix_millis = observed_refusal.observation.observed_at_unix_millis()` with `IdempotencyOutcomeRecordForm::from_observed_settlement_form` and `observed_fact_kind: Some(observed_refusal.observation.fact_kind())`) succeeds.
//!   Decision: durably settles the strictly data-only outside-service refusal fact without storing errors or error codes, releasing unconsumed single-use custody by move inside `settled_response.released_unconsumed_inputs` when `fact_kind == ObservedSettlementFactKind::NoEffectObserved` (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store` (`SettleStageOutcome`).
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::SettledObservedRefusal(Box::new(ReconciledObservedRefusalSettlement { stage_key: payload.idempotency_key, operation_kind, settled_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, observation: observed_refusal.observation, settled_response: *settled_response })))`.
//!
//! Branches (`reconcile_delivery_stage` — `Absent` external state policy, key-only `IDeliveryStagePort::invoke(ResumeByKey)` re-execution, and post-reclaim store error propagation):
//! - `BRANCH-RECONCILE-ABSENT-SETTLED-NO-EFFECT@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::Absent(absent))` passing operation and timestamp checks, AND either `admitted_output_forms.finality.crash_repetition() == DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement` or `!params.admit_crash_repetition_rerun`, and `call_idempotency_store` (`SettleStageOutcome` with `ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams { fact_kind: ObservedSettlementFactKind::NoEffectObserved, observed_at_unix_millis: absent.observed_at_unix_millis.get(), observed_fact_bytes: Vec::new() })`) succeeds.
//!   Decision: closes the lapsed lease as a strictly data-only `NoEffectObserved` settlement without re-executing `IDeliveryStagePort::invoke`, erasing durable custody and returning any unconsumed single-use inputs once by move inside `settled_response.released_unconsumed_inputs` (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store` (`SettleStageOutcome`).
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::SettledObservedRefusal(Box::new(ReconciledObservedRefusalSettlement { stage_key: payload.idempotency_key, operation_kind, settled_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, observation, settled_response: *settled_response })))`.
//! - `BRANCH-RECONCILE-ABSENT-MISSING-DEDUPLICATION-ESCALATED@v3`: Condition: `member.inspect_settlement` resolves to `Ok(DeliveryStageSettlementSnapshot::Absent(_))` passing operation and timestamp checks, `params.admit_crash_repetition_rerun` is `true`, `admitted_output_forms.finality.crash_repetition() == DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease`, and `resumed.recorded_deduplication.is_none()`.
//!   Decision: refuses to re-run a deduplication-dependent delivery stage without a recorded `ServiceDeduplicationIdentity` and leaves the lease fenced (`XA-03`).
//!   Dependency: none.
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::EscalationRequired(Box::new(DeliveryStageReconcileEscalation { stage_key: payload.idempotency_key, operation_kind, active_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, lease_expires_at_unix_millis: resumed.lease_expires_at_unix_millis, input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(), reason: DeliveryStageEscalationReason::MissingDeduplicationIdentity, observed_tier: None })))`.
//! - `BRANCH-RECONCILE-RERUN-TRANSIENT-OR-CONFLICT-ERROR@v3`: Condition: `Absent` external state admits key-only re-execution (`params.admit_crash_repetition_rerun == true` under `IdempotentUnderStageKey`, or under `ReconcileLapsedLease` with `resumed.recorded_deduplication.is_some()`), invokes `member.invoke(port_params, payload)` with `fencing_token: Some(resumed.active_fencing_token)`, `input_fingerprint: Some(resumed.recorded_fingerprint.composite_fingerprint())`, and `DeliveryStageInvocationEnvelope::ResumeByKey`, and receives `Err(delivery_error)` with `delivery_error.disposition() == DeliveryStageDisposition::PreEffectFailure` (including `LiveLeaseConflict`) and non-`ReplayedFailure` refusal detail.
//!   Decision: preserves `delivery_error` unchanged without permanently settling the idempotency key so a subsequent completer pass can retry cleanly (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `IDeliveryStagePort::invoke`, `DeliveryStageError::disposition`, and `DeliveryStageError::refusal_detail`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::DeliveryStageRerun { operation_kind, active_fencing_token: resumed.active_fencing_token, source: Box::new(delivery_error) })`.
//! - `BRANCH-RECONCILE-RERUN-DEFINITIVE-VALUE-OR-REPLAYED-REFUSAL-SETTLED@v3`: Condition: key-only `member.invoke(ResumeByKey)` resolves to `Err(delivery_error)` carrying either `Some(DeliveryStageRefusalDetail::ReplayedFailure { outcome })` (whose `outcome.observation().observed_at_unix_millis() >= payload.idempotency_key.issued_at_unix_millis()`) or non-`ReplayedFailure` `delivery_error.disposition() == DeliveryStageDisposition::ValueRefusal`, and `call_idempotency_store` (`SettleStageOutcome` carrying `outcome.observation().clone()` on `ReplayedFailure` or `ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams { fact_kind: ObservedSettlementFactKind::NoEffectObserved, observed_at_unix_millis: absent.observed_at_unix_millis.get(), observed_fact_bytes: Vec::new() })` on non-`ReplayedFailure` `ValueRefusal`) succeeds.
//!   Decision: settles the definitive no-effect or replayed service observation as strictly data-only `ObservedServiceSettlement` under `resumed.active_fencing_token` without storing errors or error codes, releasing unconsumed single-use custody by move on `NoEffectObserved` (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `IDeliveryStagePort::invoke`, `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store` (`SettleStageOutcome`).
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::SettledObservedRefusal(Box::new(ReconciledObservedRefusalSettlement { stage_key: payload.idempotency_key, operation_kind, settled_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, observation, settled_response: *settled_response })))`.
//! - `BRANCH-RECONCILE-RERUN-AMBIGUOUS-OR-POST-EFFECT-ESCALATED@v3`: Condition: key-only `member.invoke(ResumeByKey)` resolves to `Err(delivery_error)` carrying non-`ReplayedFailure` `DeliveryStageDisposition::AmbiguousInFlightFailure` or `DeliveryStageDisposition::SettledPostEffectFailure`.
//!   Decision: classifies the unsettled or diverged post-effect re-run failure as unresolvable without fabricating a data-only outcome record and leaves the lease fenced (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `IDeliveryStagePort::invoke`, `DeliveryStageError::disposition`, and `DeliveryStageError::refusal_detail`.
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::EscalationRequired(Box::new(DeliveryStageReconcileEscalation { stage_key: payload.idempotency_key, operation_kind, active_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, lease_expires_at_unix_millis: resumed.lease_expires_at_unix_millis, input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(), reason: DeliveryStageEscalationReason::AmbiguousRerunOutcome, observed_tier: None })))`.
//! - `BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT@v3`: Condition: key-only `member.invoke(ResumeByKey)` resolves to `Err(delivery_error)` with `ReplayedFailure { outcome }` whose `observed_at_unix_millis < payload.idempotency_key.issued_at_unix_millis()` (`SettlementTimestampPrecedesKeyIssue`), OR resolves to `Ok(output)` violating arm alignment (`RerunOutputArmMismatch`), `minimum_settlement_tier` (`RerunTierBelowMinimum`), handover `IssuanceSecretFormDescriptor` (`HandoverSecretFormMismatch`), `OutputProducts` narrowing (`RerunOutputCarriesObservedRefusal`), `settled_at_unix_millis >= issued_at_unix_millis` (`SettlementTimestampPrecedesKeyIssue`), or `IdempotencyOutcomeRecord::try_new` / `matches_form` (`OutcomeEnvelopeDisagreesWithForm`).
//!   Decision: refuses non-conformant re-run output across execution scope, operation kind, `ClaimLineageMode`, `ArchiveRecoveryChannel`, finality tier, handover secret form, envelope narrowing, timestamp, and `expected_outcome_form` checks fail-closed ahead of `SettleStageOutcome` (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `IDeliveryStagePort::invoke`, `SettlementTierIdentifier::satisfies_minimum`, `IssuanceSecretProduct::form_descriptor`, `SettlementOutcomeEnvelope::into_narrowing`, `IdempotencyOutcomeRecord::try_new`, and `IdempotencyOutcomeRecord::matches_form`.
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::NonConformantPortOutput { defect, active_fencing_token: resumed.active_fencing_token })`.
//! - `BRANCH-RECONCILE-RERUN-SETTLED@v3`: Condition: key-only `member.invoke(ResumeByKey)` resolves to a conformant `Ok(output)` across `Mint` (`CD-01`, `CD-03`), `ResaleTransfer` (`CD-02`, `CD-03`), `AssetScopeGrant` (`CD-05`, `CD-03`), `ArchiveEnvelopePickup` (`CD-04`), `ClaimLineage` (`SidecarAddition`, `IssuanceSecretHandover` wrapping `handed_over_issuance_secret` into `SingleUseCustodySlot::from_protocol_product` at the declared claim-once slot index, `VoluntaryReplacement`, `ParameterSetRetirement`; `CD-06`, `CD-03`), `Finalized`, or `Compensated`, and `call_idempotency_store` (`SettleStageOutcome` under `resumed.active_fencing_token` carrying the re-framed `IdempotencyOutcomeRecord` and `single_use_output_custody`) resolves to `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_response))`.
//!   Decision: durably commits the re-run output record under the authoritative reclaimed fencing token, erasing in-flight single-use input custody and persisting any claim-once `HandedOverIssuanceSecret` output under at-rest encryption (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `IDeliveryStagePort::invoke`, `SingleUseCustodySlot::from_protocol_product`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store` (`SettleStageOutcome`).
//!   Outcome: resolves directly to `Ok(DeliveryStageReconcileOutcome::SettledAfterRerun(Box::new(ReconciledRerunSettlement { stage_key: payload.idempotency_key, operation_kind, settled_fencing_token: resumed.active_fencing_token, previous_lapsed_token: resumed.previous_lapsed_token, observed_tier, settled_response: *settled_response })))`.
//! - `BRANCH-RECONCILE-STORE-RENEW-OR-SETTLE-ERROR@v3`: Condition: after reclaiming a lapsed lease, `call_idempotency_store` for `RenewStageLease` or `SettleStageOutcome` resolves to `Err(store_error)` (including `SupersededFencingToken` when a newer reconciler superseded `resumed.active_fencing_token`, `RecordAlreadySettled`, or an opaque store `MemberSource` error).
//!   Decision: propagates `store_error` verbatim (preserving disposition, refusal detail, downcastable opaque store-member source, and any unconsumed `SingleUseCustodySlot`s returned on a pre-custody `SettleStageOutcome` refusal) (`XA-03`, `CD-01` to `CD-06`).
//!   Dependency: `call_idempotency_store` (`RenewStageLease` or `SettleStageOutcome`).
//!   Outcome: resolves directly to `Err(DeliveryStageReconcileError::IdempotencyStore { operation_kind: store_operation_kind, source: Box::new(store_error) })`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]

mod dispatch;
mod dispatch_rerun;
mod error_impls;
mod identifiers;
mod interface;
mod interface_errors;
mod interface_identifiers;
mod interface_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
mod settlement;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_errors_and_mock;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_inspect_commit_and_refusal;
#[cfg(test)]
mod test_inspect_settlement;
#[cfg(test)]
mod test_ports_and_telemetry;
#[cfg(test)]
mod test_pre_dispatch;
#[cfg(test)]
mod test_pre_dispatch_forms_and_plan;
#[cfg(test)]
mod test_rerun;
#[cfg(test)]
mod test_rerun_absent;
#[cfg(test)]
mod test_rerun_claim_lineage;
#[cfg(test)]
mod test_rerun_non_conformant;
#[cfg(test)]
mod test_rerun_settled_and_store;
#[cfg(test)]
mod test_store_errors;
#[cfg(test)]
mod test_store_resume;
mod validation;

pub use self::dispatch::reconcile_delivery_stage;

pub use self::interface::{
    DeliveryStageEscalationReason, DeliveryStageEscalationReasonAdmissionReturn,
    DeliveryStageReconcileDeps, DeliveryStageReconcileDomain,
    DeliveryStageReconcileDomainAdmissionReturn, DeliveryStageReconcileError,
    DeliveryStageReconcileErrorKind, DeliveryStageReconcileErrorKindAdmissionReturn,
    DeliveryStageReconcileEscalation, DeliveryStageReconcileFn, DeliveryStageReconcileFuture,
    DeliveryStageReconcileIdentifierError, DeliveryStageReconcileOutcome,
    DeliveryStageReconcileOutcomeKind, DeliveryStageReconcileOutcomeKindAdmissionReturn,
    DeliveryStageReconcileParams, DeliveryStageReconcilePayload, DeliveryStageReconcilePortDefect,
    DeliveryStageReconcilePortDefectAdmissionReturn, DeliveryStageReconcileReturn,
    ReconciledAbsentRecord, ReconciledExternalSettlement, ReconciledLiveLease,
    ReconciledObservedRefusalReplay, ReconciledObservedRefusalSettlement,
    ReconciledPendingSettlement, ReconciledRerunSettlement, ReconciledSettledReplay,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileEscalationOverrides,
    DeliveryStageReconcileParamsOverrides, DeliveryStageReconcilePayloadOverrides,
    ReconciledAbsentRecordOverrides, ReconciledExternalSettlementOverrides,
    ReconciledLiveLeaseOverrides, ReconciledObservedRefusalReplayOverrides,
    ReconciledObservedRefusalSettlementOverrides, ReconciledPendingSettlementOverrides,
    ReconciledRerunSettlementOverrides, ReconciledSettledReplayOverrides,
    build_delivery_stage_reconcile_deps, build_delivery_stage_reconcile_escalation,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
    build_reconciled_absent_record, build_reconciled_external_settlement,
    build_reconciled_live_lease, build_reconciled_observed_refusal_replay,
    build_reconciled_observed_refusal_settlement, build_reconciled_pending_settlement,
    build_reconciled_rerun_settlement, build_reconciled_settled_replay,
    mock_reconcile_delivery_stage,
};
