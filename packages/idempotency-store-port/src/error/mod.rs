//! Concrete-independent failure dispositions, lease-conflict and replay refusal details, and thread-safe idempotency-store family error with pre-custody single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port error folder owns the single concrete-independent error surface for `idempotency-store-port` with zero concrete, adapter, or vendor types so `port_substitute`, `adapter-idempotency-store-redb`, irreversible family `reconcile` entrypoints, stage concretes, and `plan-orchestrator` observe identical protocol-level refusal semantics without coupling callers to an adapter package.
//! Every store failure pairs a closed `IdempotencyStoreDisposition` with a closed `IdempotencyStoreCause` holding either a uniquely owned thread-safe opaque member error (`Box<dyn std::error::Error + Send + Sync + 'static>`, recoverable by reference via `std::error::Error::source` downcasting or `IdempotencyStoreError::downcast_member_source`) or a structured `IdempotencyStoreRefusalDetail`, and carries unconsumed move-only single-use custody slots by move solely on pre-custody `ValueRefusal` and `PreEffectFailure` outcomes (never on `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, or `ReplayedFailure`).
//!
//! Requirements:
//! - `XA-03`
//!
//! Architectural surface and owned types (satisfying `clippy::enum_variant_names` with zero shared word prefix or suffix across error enums):
//! - Named opaque-source and return aliases in `interface.rs` (eliminating inline `Box<dyn ...>` and composed `Result<...>` signatures):
//!   - Opaque error handles and borrows: `BoxedMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`, uniquely owned with zero `Arc` or `Rc`), `DynErrorSourceRef<'a>` (`&'a (dyn std::error::Error + 'static)`), and `DynSendSyncErrorRef<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`).
//!   - Named two-arm admission and constructor return aliases: `IdempotencyStoreErrorDomainAdmissionReturn`, `IdempotencyStoreDispositionAdmissionReturn`, `IdempotencyStoreSlotKindAdmissionReturn`, `IdempotencyStoreCauseKindAdmissionReturn`, `IdempotencyStoreRefusalKindAdmissionReturn`, `ReceiptFormRefusalContextReturn`, `LiveLeaseConflictContextReturn`, `SupersededFencingTokenContextReturn`, `LeaseLapsedContextReturn`, `KeyPayloadMismatchContextReturn`, `RecordNotFoundContextReturn`, `RecordNotSettledContextReturn`, `RecordAlreadySettledContextReturn`, `AlreadyClaimedOutputContextReturn`, `IdempotencyStoreRefusalDetailReturn`, and `IdempotencyStoreErrorTryNewReturn` (`Result<IdempotencyStoreError, IdempotencyStoreErrorRejectedError>`).
//! - Closed error-domain, failure-disposition, slot, cause, and refusal-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str` (so direct workspace instrumentation emits structured failure events as canonical identifier spellings rather than `Debug` or `Display` text), boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized or scrubbed buffers never alias a valid identifier), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`):
//!   - `IdempotencyStoreErrorDomain` (`Domain`, `FailureDisposition`, `StoreSlot`, `CauseKind`, `RefusalKind`, spellings `"domain"`, `"failure_disposition"`, `"store_slot"`, `"cause_kind"`, `"refusal_kind"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as raw text.
//!   - `IdempotencyStoreDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`), exposing `const fn permits_single_use_recovery(self) -> bool` returning `true` on `ValueRefusal` and `PreEffectFailure` and `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure` (because settled records have already consumed or erased custodied inputs and ambiguous unsettled records retain single-use inputs inside durable store custody for key-only `ResumeStageByKey` reconciliation).
//!   - `IdempotencyStoreSlotKind` (`HolderNamespace`, `TargetTable`, `OperationInputForm`, `TimingWindow`, `InputFingerprintRecord`, `SingleUseCustodyBatch`, `ServiceDeduplicationSlot`, `OutcomeRecordEnvelope`, `SagaProgressCheckpoint`, `EmittedOutputForm`, spellings `"holder_namespace"` through `"emitted_output_form"`, wire codes `1_u8..=10_u8`), typing `ReceiptFormRefusal` slots as closed identifiers rather than `&'static str` over [`crate::declaration`]:
//!     Exposes `const fn admits_operation(self, operation_kind: IdempotencyStoreOperationKind) -> bool` admitting `HolderNamespace`, `TargetTable`, `OperationInputForm`, `TimingWindow`, and `EmittedOutputForm` across all eight `IdempotencyStoreOperationKind` variants, admitting `InputFingerprintRecord`, `SingleUseCustodyBatch`, `ServiceDeduplicationSlot`, and `OutcomeRecordEnvelope` solely on `StageLeasesAndOutcomes` operations (`AcquireStageLease`..=`ClaimSingleUseOutputs`), and admitting `SagaProgressCheckpoint` solely on `CheckpointSagaRun`.
//!   - `IdempotencyStoreCauseKind` (`MemberSource`, `RefusalDetail`, spellings `"member_source"` and `"refusal_detail"`, wire codes `1_u8` and `2_u8`) and `IdempotencyStoreRefusalKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, `SupersededFencingToken`, `LeaseLapsed`, `KeyPayloadMismatch`, `RecordNotFound`, `RecordNotSettled`, `RecordAlreadySettled`, `AlreadyClaimedSingleUseOutput`, `ReplayedFailure`, spellings `"receipt_form_refusal"` through `"replayed_failure"`, wire codes `1_u8..=11_u8`).
//! - Compile-time disposition, single-use output custody, and operation-scoped slot selectors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL` on every unit-variant set) encoding valid total constructor inputs without wire codes:
//!   - `IdempotencyStorePreCustodyDisposition` (`ValueRefusal`, `PreEffectFailure`; `ALL`, `const fn to_disposition(self) -> IdempotencyStoreDisposition`, `const fn name(self) -> &'static str`) and `IdempotencyStorePostCustodyDisposition` (`SettledPostEffect`, `AmbiguousInFlight`; `ALL`, `const fn to_disposition(self) -> IdempotencyStoreDisposition` mapping to `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, `const fn name(self) -> &'static str`), partitioning `IdempotencyStoreDisposition` at compile time into pre-custody recovery-admitting and post-custody zero-recovery dispositions.
//!   - `SingleUseOutputCustodyMode` (`PublicClaimOnce`, `EncryptedClaimOnce`; `ALL`, `const fn to_custody_mode(self) -> OutputSlotCustodyMode` mapping to `OutputSlotCustodyMode::PublicSingleUseClaimOnce` and `OutputSlotCustodyMode::EncryptedSingleUseClaimOnce` from [`boundary_wrappers::idempotency_primitives`], `const fn name(self) -> &'static str` mapping to `"public_claim_once"` and `"encrypted_claim_once"`), narrowing `OutputSlotCustodyMode` to its single-use claim-once subset (`is_single_use() == true`) for `AlreadyClaimedOutputContext::from_claimed_slot`.
//!   - `IdempotencyStoreUniversalSlotKind` (`HolderNamespace`, `TargetTable`, `OperationInputForm`, `TimingWindow`, `EmittedOutputForm`; `ALL`, `const fn to_slot_kind(self) -> IdempotencyStoreSlotKind`), `IdempotencyStoreStageOperationKind` (`AcquireStageLease`, `ResumeStageByKey`, `RenewStageLease`, `SettleStageOutcome`, `ClaimSingleUseOutputs`; `ALL`, `const fn to_operation_kind(self) -> IdempotencyStoreOperationKind`), and `IdempotencyStoreStageSlotKind` (`InputFingerprintRecord`, `SingleUseCustodyBatch`, `ServiceDeduplicationSlot`, `OutcomeRecordEnvelope`; `ALL`, `const fn to_slot_kind(self) -> IdempotencyStoreSlotKind`).
//!   - `OperationScopedReceiptSlot` (`Universal { operation_kind: IdempotencyStoreOperationKind, rejected_slot: IdempotencyStoreUniversalSlotKind }`, `StageTable { stage_operation: IdempotencyStoreStageOperationKind, rejected_slot: IdempotencyStoreStageSlotKind }`, `SagaProgressCheckpoint`), exposing `const fn operation_kind(self) -> IdempotencyStoreOperationKind` and `const fn rejected_slot(self) -> IdempotencyStoreSlotKind` in one-to-one correspondence with every `(operation_kind, rejected_slot)` pair satisfying `rejected_slot.admits_operation(operation_kind)`.
//! - Error-construction validation types preserving move-only single-use custody on rejected constructions:
//!   - Secret-free uniquely owned validation error `IdempotencyStoreErrorBuildReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` and zero raw secret bytes, `std::error::Error::source` returning `None`):
//!     - Identifier-boundary and refusal-context variants: `UnknownIdentifierName { domain, unrecognized_name }`, `UnknownWireCode { domain, wire_code }`, `SlotNotApplicableToOperation { operation_kind, rejected_slot }`, `ScopeNotAdmittedByTable { table_kind, scope_kind }`, `LeaseExpiryNotAfterKeyIssue { issued_at_unix_millis, lease_expires_at_unix_millis }`, `FencingTokenMatchesActiveGrant { active_grant }`, `LeaseStillLiveAtObservation { lease_expires_at_unix_millis, observed_at_unix_millis }`, `IdenticalKeyPayloadNotMismatched`, `SettlementPrecedesKeyIssue { issued_at_unix_millis, settled_at_unix_millis }`, `OutcomeKindTableMismatch { table_kind }`, `MultiUseOutputCannotBeAlreadyClaimed { custody_mode }`, and `ReplayedFailureRequiresObservedSettlement`.
//!     - Family-error assembly variants: `RefusalDetailRequiresPreEffectOrValueDisposition { disposition, refusal_kind }`, `OperationKindMismatch { error_operation, detail_operation }`, `ReplayedFailureForbidsSingleUseRecovery { slot_count }`, and `SingleUseRecoveryForbiddenForDisposition { disposition, slot_count }`.
//!   - Move-only constructor-rejection error `IdempotencyStoreErrorRejectedError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) carrying private `reason: IdempotencyStoreErrorBuildReason` and `unconsumed_single_use_slots: Vec<SingleUseCustodySlot>`:
//!     Constructed infallibly via `IdempotencyStoreErrorRejectedError::from_parts(params: IdempotencyStoreErrorRejectedParams) -> Self` (`IdempotencyStoreErrorRejectedParams { pub reason: IdempotencyStoreErrorBuildReason, pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot> }`, `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) and exposing `reason(&self) -> &IdempotencyStoreErrorBuildReason`, `unconsumed_single_use_slots(&self) -> &[SingleUseCustodySlot]`, and consuming `into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot>` so rejected `IdempotencyStoreError::try_new` calls never strand move-only single-use wrappers.
//! - Validated protocol-level refusal context types and `IdempotencyStoreRefusalDetail` over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`] (boxing multi-field context structs and `ObservedSettlementOutcomeRecord` inside `IdempotencyStoreRefusalDetail` via uniquely owned `Box<...>` with zero `Arc`/`Rc` so every variant stays pointer-sized beside `1`-byte `UnselectedIdentifier` without `clippy::large_enum_variant` stack inflation):
//!   - `ReceiptFormRefusalContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `operation_kind: IdempotencyStoreOperationKind`, `rejected_slot: IdempotencyStoreSlotKind`, `declaration_error: Option<IdempotencyStoreDeclarationError>`), constructed totally via `ReceiptFormRefusalContext::from_scoped_slot(params: ScopedReceiptFormRefusalParams) -> Self` (`ScopedReceiptFormRefusalParams { pub target: OperationScopedReceiptSlot, pub declaration_error: Option<IdempotencyStoreDeclarationError> }`) or fallibly via `ReceiptFormRefusalContext::try_new(params: ReceiptFormRefusalContextConstructorParams) -> ReceiptFormRefusalContextReturn` enforcing `rejected_slot.admits_operation(operation_kind)` and preserving any upstream `IdempotencyStoreDeclarationError` intact, exposing `operation_kind`, `rejected_slot`, and `declaration_error`.
//!   - `LiveLeaseConflictContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `table_kind: IdempotencyRecordTableKind`, `stage_key: StageIdempotencyKey`, `active_fencing_token: FencingToken`, `lease_expires_at_unix_millis: u64`), constructed infallibly via `LiveLeaseConflictContext::from_in_flight_lease(params: LiveLeaseConflictFromLeaseParams) -> Self` (`LiveLeaseConflictFromLeaseParams { pub lease: InFlightRecordLease }` over `InFlightRecordLease` from [`crate::declaration`]) or fallibly via `LiveLeaseConflictContext::try_new(params: LiveLeaseConflictContextConstructorParams) -> LiveLeaseConflictContextReturn` enforcing `table_kind.admits_scope_kind(stage_key.scope_kind())` and `lease_expires_at_unix_millis > stage_key.issued_at_unix_millis()`, exposing `namespace`, `table_kind`, `stage_key`, `active_fencing_token`, and `lease_expires_at_unix_millis`.
//!   - `SupersededFencingTokenContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `table_kind: IdempotencyRecordTableKind`, `stage_key: StageIdempotencyKey`, `presented_token: FencingToken`, `current_grant: FencingToken`, `comparison: FencingTokenComparison`), constructed infallibly via `SupersededFencingTokenContext::from_non_current_witness(params: SupersededTokenFromWitnessParams) -> Self` (`SupersededTokenFromWitnessParams { pub witness: NonCurrentFencingWitness }` over `NonCurrentFencingWitness` from [`crate::declaration`]) or fallibly via `SupersededFencingTokenContext::try_new(params: SupersededFencingTokenContextConstructorParams) -> SupersededFencingTokenContextReturn` computing `comparison = presented_token.compare_to_grant(current_grant)` and refusing `FencingTokenComparison::Current` alongside cross-table key scopes, exposing `namespace`, `table_kind`, `stage_key`, `presented_token`, `current_grant`, and `comparison`.
//!   - `LeaseLapsedContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `table_kind: IdempotencyRecordTableKind`, `stage_key: StageIdempotencyKey`, `lapsed_fencing_token: FencingToken`, `lease_expires_at_unix_millis: u64`, `observed_at_unix_millis: u64`), constructed infallibly via `LeaseLapsedContext::from_lapsed_lease(params: LeaseLapsedFromWitnessParams) -> Self` (`LeaseLapsedFromWitnessParams { pub lapsed_lease: LapsedRecordLease }` over `LapsedRecordLease` from [`crate::declaration`]) or fallibly via `LeaseLapsedContext::try_new(params: LeaseLapsedContextConstructorParams) -> LeaseLapsedContextReturn` enforcing `table_kind.admits_scope_kind(stage_key.scope_kind())`, `lease_expires_at_unix_millis > stage_key.issued_at_unix_millis()`, and `observed_at_unix_millis >= lease_expires_at_unix_millis`, exposing `namespace`, `table_kind`, `stage_key`, `lapsed_fencing_token`, `lease_expires_at_unix_millis`, and `observed_at_unix_millis`.
//!   - Form-descriptor-only deduplication projections (exposing zero raw principal bytes or host resource labels):
//!     - `DeduplicationDescriptorSummary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; public closed-identifier and form-descriptor fields `deduplication_form: ServiceDeduplicationForm`, `replay_keying_mode: Option<ReplayKeyingModeIdentifier>`, `caip2_namespace: Option<Caip2ChainNamespace>`, `principal_form: Option<PrincipalIdFormDescriptor>`, `deployment_id_form: Option<DeploymentIdFormDescriptor>`, `minimum_settlement_tier: Option<SettlementTierIdentifier>`, `pq_commitment_form: Option<PqKeyCommitmentFormDescriptor>`, `rotation_signer_scheme: Option<SignatureSchemeId>`, `commitment_scheme: Option<CommitmentSchemeId>`), projected via `DeduplicationDescriptorSummary::from_identity(identity: &ServiceDeduplicationIdentity) -> DeduplicationDescriptorSummary`.
//!     - `DeduplicationConflictProjection` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub recorded: Option<DeduplicationDescriptorSummary>`, `pub presented: Option<DeduplicationDescriptorSummary>`).
//!   - `KeyPayloadMismatchContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `stage_key: StageIdempotencyKey`, `recorded_fingerprint: InputFingerprint`, `presented_fingerprint: InputFingerprint`, `recorded_deduplication: Option<ServiceDeduplicationIdentity>`, `presented_deduplication: Option<ServiceDeduplicationIdentity>`):
//!     Constructed infallibly via `KeyPayloadMismatchContext::from_mismatch_witness(params: KeyPayloadMismatchFromWitnessParams) -> Self` (`KeyPayloadMismatchFromWitnessParams { pub witness: StagePayloadMismatchWitness }` over `StagePayloadMismatchWitness` from [`crate::declaration`]) or fallibly via `KeyPayloadMismatchContext::try_new(params: KeyPayloadMismatchContextConstructorParams) -> KeyPayloadMismatchContextReturn` enforcing `StageLeasesAndOutcomes.admits_scope_kind(stage_key.scope_kind())` and `recorded_fingerprint != presented_fingerprint || recorded_deduplication != presented_deduplication`, exposing `namespace`, `stage_key`, `recorded_fingerprint`, `presented_fingerprint`, `recorded_deduplication`, `presented_deduplication`, `fingerprints_differ`, `deduplication_identities_differ`, and `project_deduplication_descriptors(&self) -> DeduplicationConflictProjection`.
//!   - Lifecycle-state refusal contexts and `SettledRecordConflictSource`:
//!     - `RecordNotFoundContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `table_kind: IdempotencyRecordTableKind`, `stage_key: StageIdempotencyKey`), constructed infallibly via `RecordNotFoundContext::from_record_key(params: RecordNotFoundFromKeyParams) -> Self` (`RecordNotFoundFromKeyParams { pub record_key: NamespacedRecordKey }` over `NamespacedRecordKey` from [`crate::declaration`]) or fallibly via `RecordNotFoundContext::try_new(params: RecordNotFoundContextConstructorParams) -> RecordNotFoundContextReturn` enforcing `table_kind.admits_scope_kind(stage_key.scope_kind())`, exposing `namespace`, `table_kind`, and `stage_key`.
//!     - `RecordNotSettledContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `stage_key: StageIdempotencyKey`, `current_grant: FencingToken`, `lease_expires_at_unix_millis: u64`), constructed infallibly via `RecordNotSettledContext::from_in_flight_stage(params: RecordNotSettledFromStageLeaseParams) -> Self` (`RecordNotSettledFromStageLeaseParams { pub lease: InFlightStageLease }` over `InFlightStageLease` from [`crate::declaration`]) or fallibly via `RecordNotSettledContext::try_new(params: RecordNotSettledContextConstructorParams) -> RecordNotSettledContextReturn` enforcing `StageLeasesAndOutcomes` scope admission and `lease_expires_at_unix_millis > stage_key.issued_at_unix_millis()`, exposing `namespace`, `stage_key`, `current_grant`, and `lease_expires_at_unix_millis`.
//!     - `SettledRecordConflictSource` (`Clone`, `Debug`, `PartialEq`, `Eq`; `StageOutcome(Box<IdempotencyOutcomeRecord>)`, `SagaRun(Box<SagaRunProgressRecord>)` over [`crate::declaration`], exposing `namespace`, `const fn table_kind`, `stage_key`, `settled_fencing_token`, `settled_at_unix_millis`, and `outcome_kind`) and `RecordAlreadySettledContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `table_kind: IdempotencyRecordTableKind`, `stage_key: StageIdempotencyKey`, `settled_fencing_token: FencingToken`, `settled_at_unix_millis: u64`, `outcome_kind: Option<SettlementOutcomeKind>`):
//!       Constructed infallibly via `RecordAlreadySettledContext::from_settled_record(params: RecordAlreadySettledFromRecordParams) -> Self` (`RecordAlreadySettledFromRecordParams { pub source: SettledRecordConflictSource }`) or fallibly via `RecordAlreadySettledContext::try_new(params: RecordAlreadySettledContextConstructorParams) -> RecordAlreadySettledContextReturn` enforcing `table_kind.admits_scope_kind(stage_key.scope_kind())`, `settled_at_unix_millis >= stage_key.issued_at_unix_millis()`, `Some(_)` `outcome_kind` on `StageLeasesAndOutcomes`, and `None` `outcome_kind` on `SagaRuns`, exposing `namespace`, `table_kind`, `stage_key`, `settled_fencing_token`, `settled_at_unix_millis`, and `outcome_kind`.
//!     - `AlreadyClaimedOutputContext` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `namespace: IdempotencyNamespace`, `stage_key: StageIdempotencyKey`, `slot_index: u16`, `custody_mode: OutputSlotCustodyMode`), constructed infallibly via `AlreadyClaimedOutputContext::from_claimed_slot(params: AlreadyClaimedOutputFromSlotParams) -> Self` (`AlreadyClaimedOutputFromSlotParams { pub stage_key: NamespacedStageKey, pub slot_index: u16, pub custody_mode: SingleUseOutputCustodyMode }` over `NamespacedStageKey` from [`crate::declaration`]) or fallibly via `AlreadyClaimedOutputContext::try_new(params: AlreadyClaimedOutputContextConstructorParams) -> AlreadyClaimedOutputContextReturn` enforcing `StageLeasesAndOutcomes` scope admission and `custody_mode.is_single_use()`, exposing `namespace`, `stage_key`, `slot_index`, and `custody_mode`.
//!   - Closed pre-custody non-receipt, non-replay refusal union `IdempotencyStorePreCustodyRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`; `UnselectedIdentifier { identifier: IdempotencyStoreIdentifier }`, `LiveLeaseConflict(Box<LiveLeaseConflictContext>)`, `SupersededFencingToken(Box<SupersededFencingTokenContext>)`, `LeaseLapsed(Box<LeaseLapsedContext>)`, `KeyPayloadMismatch(Box<KeyPayloadMismatchContext>)`, `RecordNotFound(Box<RecordNotFoundContext>)`, `RecordNotSettled(Box<RecordNotSettledContext>)`, `RecordAlreadySettled(Box<RecordAlreadySettledContext>)`, `AlreadyClaimedSingleUseOutput(Box<AlreadyClaimedOutputContext>)`), exposing `refusal_kind(&self) -> IdempotencyStoreRefusalKind` and `into_refusal_detail(self) -> IdempotencyStoreRefusalDetail`.
//!   - Closed family-level refusal union `IdempotencyStoreRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) enumerating `ReceiptFormRefusal(Box<ReceiptFormRefusalContext>)`, `UnselectedIdentifier { identifier: IdempotencyStoreIdentifier }`, `LiveLeaseConflict(Box<LiveLeaseConflictContext>)`, `SupersededFencingToken(Box<SupersededFencingTokenContext>)`, `LeaseLapsed(Box<LeaseLapsedContext>)`, `KeyPayloadMismatch(Box<KeyPayloadMismatchContext>)`, `RecordNotFound(Box<RecordNotFoundContext>)`, `RecordNotSettled(Box<RecordNotSettledContext>)`, `RecordAlreadySettled(Box<RecordAlreadySettledContext>)`, `AlreadyClaimedSingleUseOutput(Box<AlreadyClaimedOutputContext>)`, and `ReplayedFailure(Box<ObservedSettlementOutcomeRecord>)` over `ObservedSettlementOutcomeRecord` from [`crate::declaration`]:
//!     Exposes total `IdempotencyStoreRefusalDetail::from_replayed_failure(observed_outcome: ObservedSettlementOutcomeRecord) -> IdempotencyStoreRefusalDetail` alongside fallible `IdempotencyStoreRefusalDetail::try_replayed_failure(outcome: IdempotencyOutcomeRecord) -> IdempotencyStoreRefusalDetailReturn` (classifying `outcome` via `ObservedSettlementOutcomeRecord::classify` from [`crate::declaration`] so data-only observed outside-service settlements replay as `ReplayedFailure` without error reconstruction while `ClassifiedOutcomeRecord::OutputProducts` records fail closed with `ReplayedFailureRequiresObservedSettlement` and can never inhabit `ReplayedFailure`), `refusal_kind(&self) -> IdempotencyStoreRefusalKind`, `observed_fact_kind(&self) -> Option<ObservedSettlementFactKind>`, and `deduplication_conflict(&self) -> Option<DeduplicationConflictProjection>`.
//! - Closed family cause, pre-custody single-use recovery bundles, structured instrumentation view, `IdempotencyStoreError`, and `test-support` builders:
//!   - Closed family-level cause `IdempotencyStoreCause` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `Debug`, `Display`, `PartialEq`, `Eq`) enumerating `MemberSource(BoxedMemberError)` and `RefusalDetail(IdempotencyStoreRefusalDetail)`:
//!     Exposes `IdempotencyStoreCause::from_member_error<E: std::error::Error + Send + Sync + 'static>(source: E) -> IdempotencyStoreCause`, `cause_kind(&self) -> IdempotencyStoreCauseKind`, `refusal_detail(&self) -> Option<&IdempotencyStoreRefusalDetail>`, `refusal_kind(&self) -> Option<IdempotencyStoreRefusalKind>`, `member_source(&self) -> Option<DynSendSyncErrorRef<'_>>`, and `downcast_member_ref<E: std::error::Error + 'static>(&self) -> Option<&E>`, comparing `MemberSource(_) == MemberSource(_)` as `true`, `RefusalDetail(lhs) == RefusalDetail(rhs)` via `lhs == rhs`, and cross-variant pairs as `false`.
//!   - Form-descriptor-only slot summary `RecoveredSingleUseSlotSummary` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; public fields `slot_index: u16`, `slot_form: SingleUseCustodySlotForm`, `single_use_scope: SingleUseScope`, `secret_material_kind: Option<SecretMaterialKind>`, `secret_custody_class: Option<SecretCustodyClass>`, `raw_secret_form: Option<SecretFormDescriptor>`, `requires_at_rest_encryption: bool`), projected via `RecoveredSingleUseSlotSummary::from_slot_form(slot_index: u16, slot_form: SingleUseCustodySlotForm) -> RecoveredSingleUseSlotSummary` over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`] without reading private secret or single-use payload bytes.
//!   - Move-only typed recovery slot records and partitioned recovery bundle (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` and `Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) over [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`]:
//!     - Indexed slot wrappers: `RecoveredRawWrapperSlot` (`pub slot_index: u16`, `pub slot_form: SingleUseFormDescriptor`, `pub wrapper: SingleUseWrapper`), `RecoveredDeploymentAllocationSlot` (`pub slot_index: u16`, `pub slot_form: DeploymentIdFormDescriptor`, `pub product: SingleUseDeploymentId`), `RecoveredIssuanceSecretSlot` (`pub slot_index: u16`, `pub slot_form: IssuanceSecretFormDescriptor`, `pub product: IssuanceSecretProduct`), `RecoveredSignedIntentSlot` (`pub slot_index: u16`, `pub slot_form: SignedIntentFormDescriptor`, `pub product: SignedIntentProduct`), and `RecoveredClaimVoucherSlot` (`pub slot_index: u16`, `pub slot_form: ClaimVoucherFormDescriptor`, `pub product: ClaimVoucherProduct`).
//!     - Partitioned bundle `RecoveredSingleUseInputs` (`pub raw_wrappers: Vec<RecoveredRawWrapperSlot>`, `pub deployment_allocations: Vec<RecoveredDeploymentAllocationSlot>`, `pub issuance_secrets: Vec<RecoveredIssuanceSecretSlot>`, `pub signed_intents: Vec<RecoveredSignedIntentSlot>`, `pub claim_vouchers: Vec<RecoveredClaimVoucherSlot>`), constructed via `RecoveredSingleUseInputs::from_custody_slots(slots: Vec<SingleUseCustodySlot>) -> RecoveredSingleUseInputs` preserving encounter order per partition across any slot count or `slot_index` ordering and exposing `is_empty(&self) -> bool` and `total_slot_count(&self) -> usize` via `usize::saturating_add`.
//!   - Secret-free structured telemetry projection `IdempotencyStoreErrorInstrumentationView` (`Clone`, `Debug`, `PartialEq`, `Eq`; public fields `disposition: IdempotencyStoreDisposition`, `operation_kind: IdempotencyStoreOperationKind`, `member_identifier: Option<IdempotencyStoreIdentifier>`, `cause_kind: IdempotencyStoreCauseKind`, `refusal_kind: Option<IdempotencyStoreRefusalKind>`, `rejected_slot: Option<IdempotencyStoreSlotKind>`, `replayed_fact_kind: Option<ObservedSettlementFactKind>`, `deduplication_conflict: Option<DeduplicationConflictProjection>`, `unconsumed_slots: Vec<RecoveredSingleUseSlotSummary>`):
//!     Renders failure dispositions, refusal details, and unconsumed custody slots solely as closed identifiers and form descriptors, where `unconsumed_slots` preserves `unconsumed_single_use_slots` encounter order and may repeat identical `RecoveredSingleUseSlotSummary` entries when a rejected pre-custody batch contains duplicate `(slot_index, slot_form)` slots.
//!   - Thread-safe family error `IdempotencyStoreError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, `PartialEq`, `Eq`, form-descriptor-only `Debug` and `Display`, `std::error::Error`; private `disposition: IdempotencyStoreDisposition`, `operation_kind: IdempotencyStoreOperationKind`, `member_identifier: Option<IdempotencyStoreIdentifier>`, `cause: IdempotencyStoreCause`, `unconsumed_single_use_slots: Vec<SingleUseCustodySlot>`), constructed via `IdempotencyStoreError::try_new(params: IdempotencyStoreErrorConstructorParams) -> IdempotencyStoreErrorTryNewReturn` alongside six total, infallible arm constructors encoding valid `(disposition, cause, unconsumed_single_use_slots)` combinations by type:
//!     - Pre-custody total constructors preserving any `Vec<SingleUseCustodySlot>` batch (including `> MAX_SINGLE_USE_CUSTODY_SLOTS` and duplicate or out-of-order `slot_index` batches) verbatim in encounter order:
//!       - `from_pre_custody_member(params: PreCustodyMemberErrorParams) -> IdempotencyStoreError` (`PreCustodyMemberErrorParams { pub disposition: IdempotencyStorePreCustodyDisposition, pub operation_kind: IdempotencyStoreOperationKind, pub member_identifier: Option<IdempotencyStoreIdentifier>, pub source: BoxedMemberError, pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot> }`).
//!       - `from_pre_custody_receipt_refusal(params: PreCustodyReceiptRefusalErrorParams) -> IdempotencyStoreError` (`PreCustodyReceiptRefusalErrorParams { pub disposition: IdempotencyStorePreCustodyDisposition, pub member_identifier: Option<IdempotencyStoreIdentifier>, pub receipt_refusal: ReceiptFormRefusalContext, pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot> }`, deriving `operation_kind` from `receipt_refusal.operation_kind()`).
//!       - `from_pre_custody_refusal(params: PreCustodyRefusalErrorParams) -> IdempotencyStoreError` (`PreCustodyRefusalErrorParams { pub disposition: IdempotencyStorePreCustodyDisposition, pub operation_kind: IdempotencyStoreOperationKind, pub member_identifier: Option<IdempotencyStoreIdentifier>, pub refusal: IdempotencyStorePreCustodyRefusal, pub unconsumed_single_use_slots: Vec<SingleUseCustodySlot> }`).
//!     - Zero-slot replay and post-custody total constructors omitting `unconsumed_single_use_slots` by type:
//!       - `from_replayed_failure(params: ReplayedFailureErrorParams) -> IdempotencyStoreError` (`ReplayedFailureErrorParams { pub disposition: IdempotencyStorePreCustodyDisposition, pub operation_kind: IdempotencyStoreOperationKind, pub member_identifier: Option<IdempotencyStoreIdentifier>, pub observed_outcome: ObservedSettlementOutcomeRecord }`).
//!       - `from_post_custody_member(params: PostCustodyMemberErrorParams) -> IdempotencyStoreError` (`PostCustodyMemberErrorParams { pub disposition: IdempotencyStorePostCustodyDisposition, pub operation_kind: IdempotencyStoreOperationKind, pub member_identifier: Option<IdempotencyStoreIdentifier>, pub source: BoxedMemberError }`).
//!       - `from_post_custody_emitted_output_refusal(params: PostCustodyEmittedOutputRefusalParams) -> IdempotencyStoreError` (`PostCustodyEmittedOutputRefusalParams { pub disposition: IdempotencyStorePostCustodyDisposition, pub operation_kind: IdempotencyStoreOperationKind, pub member_identifier: Option<IdempotencyStoreIdentifier>, pub declaration_error: Option<IdempotencyStoreDeclarationError> }`, binding `ReceiptFormRefusalContext` to `(operation_kind, IdempotencyStoreSlotKind::EmittedOutputForm, declaration_error)`).
//!     - Exposes non-consuming inspectors `disposition`, `operation_kind`, `member_identifier`, `cause`, `cause_kind`, `refusal_detail`, `refusal_kind`, `downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, `unconsumed_single_use_slots`, `has_unconsumed_single_use_inputs`, `unconsumed_slot_summaries`, and `instrumentation_summary`, plus `std::error::Error::source(&self) -> Option<DynErrorSourceRef<'_>>` delegating to `BoxedMemberError` on `MemberSource` and to `IdempotencyStoreDeclarationError` when `ReceiptFormRefusal` carries `Some(declaration_error)`.
//!     - Exposes consuming by-value single-use extractors `into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot>` (preserving encounter order), `into_partitioned_single_use_inputs(self) -> RecoveredSingleUseInputs`, and `split_unconsumed_single_use_inputs(self) -> IdempotencyStoreErrorSplit` (`IdempotencyStoreErrorSplit { pub error_without_inputs: IdempotencyStoreError, pub recovered_inputs: RecoveredSingleUseInputs }`, `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!       Splitting by move lets an enclosing stage concrete or `plan-orchestrator` hoist recovered single-use wrappers into its outer error while carrying `IdempotencyStoreError` and its uniquely owned `!Clone` opaque `BoxedMemberError` unchanged.
//!     - Outer `PartialEq` and `Eq` hold across all feature configurations over `disposition`, `operation_kind`, `member_identifier`, and `cause` (ignoring opaque member sources), comparing `unconsumed_single_use_slots` via `SingleUseCustodySlot`'s constant-time content-and-descriptor equality under `#[cfg(any(test, feature = "test-support"))]` and via `(slot_index, slot_form)` descriptor pairs under `#[cfg(not(any(test, feature = "test-support")))]` so downstream concretes and reconciliation modules carrying `IdempotencyStoreError` unchanged derive member-error equality in production builds while production code never compares raw secret or single-use payload bytes.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!     - `<Type>Overrides` and `build_<type>` builders in `mock.rs` for every owned context constructor-params, infallible `from_*` params (`ScopedReceiptFormRefusalParams`, `LiveLeaseConflictFromLeaseParams`, `SupersededTokenFromWitnessParams`, `LeaseLapsedFromWitnessParams`, `KeyPayloadMismatchFromWitnessParams`, `RecordNotFoundFromKeyParams`, `RecordNotSettledFromStageLeaseParams`, `RecordAlreadySettledFromRecordParams`, `AlreadyClaimedOutputFromSlotParams`), and context struct.
//!     - `<Type>Overrides` and `build_<type>` builders for `IdempotencyStoreErrorRejectedParams`, `IdempotencyStoreErrorConstructorParams` and the six total arm parameter structs, summary/projection struct, move-only recovery slot and bundle, `IdempotencyStoreErrorRejectedError`, `IdempotencyStoreError`, and `IdempotencyStoreErrorSplit`, closed-union builders (`build_operation_scoped_receipt_slot`, `build_settled_record_conflict_source`, `build_idempotency_store_pre_custody_refusal`, `build_idempotency_store_refusal_detail`, `build_idempotency_store_cause`), and thread-safe `SampleIdempotencyMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) for proving opaque member-source downcasting across unit and port-contract tests.
//!
//! Branches (`IdempotencyStoreErrorDomain`, `IdempotencyStoreDisposition`, `IdempotencyStoreSlotKind`, `IdempotencyStoreCauseKind`, `IdempotencyStoreRefusalKind`, and `SingleUseOutputCustodyMode` `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `permits_single_use_recovery`, `to_custody_mode`, and `admits_operation`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `IdempotencyStoreErrorDomain`, `IdempotencyStoreDisposition`, `IdempotencyStoreSlotKind`, `IdempotencyStoreCauseKind`, or `IdempotencyStoreRefusalKind` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling and nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique closed variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning closed variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check fails closed at the boundary.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY`: Condition: `self` is `IdempotencyStoreDisposition::ValueRefusal` or `IdempotencyStoreDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` admits pre-custody and definitive no-effect refusal dispositions for by-move unconsumed single-use input recovery.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY`: Condition: `self` is `IdempotencyStoreDisposition::SettledPostEffectFailure` or `IdempotencyStoreDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` forbids single-use input recovery after settlement or while an unsettled stage remains under durable store custody.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-SLOT-KIND-ADMITS-OPERATION`: Condition: `(self, operation_kind)` pairs `HolderNamespace | TargetTable | OperationInputForm | TimingWindow | EmittedOutputForm` with any `IdempotencyStoreOperationKind`, `InputFingerprintRecord | SingleUseCustodyBatch | ServiceDeduplicationSlot | OutcomeRecordEnvelope` with `AcquireStageLease | ResumeStageByKey | RenewStageLease | SettleStageOutcome | ClaimSingleUseOutputs`, or `SagaProgressCheckpoint` with `CheckpointSagaRun`.
//!   Decision: exhaustive `(self, operation_kind)` match admits applicable slot-operation combinations.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-SLOT-KIND-REFUSES-INAPPLICABLE-OPERATION`: Condition: `(self, operation_kind)` pairs a `StageLeasesAndOutcomes` slot with `CheckpointSagaRun | ListLapsedRecords | PurgeExpiredRecords`, or pairs `SagaProgressCheckpoint` with any operation other than `CheckpointSagaRun`.
//!   Decision: exhaustive `(self, operation_kind)` match rejects cross-operation slot attribution.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-NARROWED-DISPOSITION-AND-SCOPED-SLOT-PROJECTIONS`: Condition: any closed variant of `IdempotencyStorePreCustodyDisposition`, `IdempotencyStorePostCustodyDisposition`, `SingleUseOutputCustodyMode`, `IdempotencyStoreUniversalSlotKind`, `IdempotencyStoreStageOperationKind`, `IdempotencyStoreStageSlotKind`, or `OperationScopedReceiptSlot` is projected onto its canonical `IdempotencyStoreDisposition`, `OutputSlotCustodyMode`, `&'static str` spelling, `IdempotencyStoreOperationKind`, or `IdempotencyStoreSlotKind`.
//!   Decision: exhaustive `match` maps each narrowed disposition to its `IdempotencyStoreDisposition` (`permits_single_use_recovery() == true` for `IdempotencyStorePreCustodyDisposition` and `false` for `IdempotencyStorePostCustodyDisposition`), maps `SingleUseOutputCustodyMode` (`PublicClaimOnce`, `EncryptedClaimOnce`) to single-use `OutputSlotCustodyMode` (`is_single_use() == true`) and `"public_claim_once"` / `"encrypted_claim_once"`, and maps each `OperationScopedReceiptSlot` to one of the `61` `(operation_kind, rejected_slot)` pairs satisfying `rejected_slot.admits_operation(operation_kind)`.
//!   Dependency: `IdempotencyStoreDisposition::name`, `IdempotencyStoreUniversalSlotKind::to_slot_kind`, `IdempotencyStoreStageOperationKind::to_operation_kind`, and `IdempotencyStoreStageSlotKind::to_slot_kind`.
//!   Outcome: returns the projected `IdempotencyStoreDisposition`, `OutputSlotCustodyMode`, `&'static str`, `IdempotencyStoreOperationKind`, or `IdempotencyStoreSlotKind`.
//!
//! Branches (`ReceiptFormRefusalContext::from_scoped_slot` / `try_new`, `LiveLeaseConflictContext::from_in_flight_lease` / `try_new`, `SupersededFencingTokenContext::from_non_current_witness` / `try_new`, and `LeaseLapsedContext::from_lapsed_lease` / `try_new`):
//! - `BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT`: Condition: `ScopedReceiptFormRefusalParams { target, declaration_error }` passed to `ReceiptFormRefusalContext::from_scoped_slot` with `OperationScopedReceiptSlot::Universal`, `StageTable`, or `SagaProgressCheckpoint`.
//!   Decision: projects `(target.operation_kind(), target.rejected_slot())` — guaranteed by type to satisfy `admits_operation` — and stores `declaration_error` without returning an outer `Result`.
//!   Dependency: `OperationScopedReceiptSlot::operation_kind` and `OperationScopedReceiptSlot::rejected_slot`.
//!   Outcome: returns `ReceiptFormRefusalContext`.
//! - `BRANCH-RECEIPT-REFUSAL-SLOT-INAPPLICABLE`: Condition: `!params.rejected_slot.admits_operation(params.operation_kind)`.
//!   Decision: rejects receipt-form refusal attributing an inapplicable slot to `params.operation_kind`.
//!   Dependency: `IdempotencyStoreSlotKind::admits_operation`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::SlotNotApplicableToOperation { operation_kind: params.operation_kind, rejected_slot: params.rejected_slot })`.
//! - `BRANCH-RECEIPT-REFUSAL-VALID`: Condition: `params.rejected_slot.admits_operation(params.operation_kind)`.
//!   Decision: constructs `ReceiptFormRefusalContext` preserving any upstream `IdempotencyStoreDeclarationError` intact.
//!   Dependency: `IdempotencyStoreSlotKind::admits_operation`.
//!   Outcome: returns `Ok(ReceiptFormRefusalContext)`.
//! - `BRANCH-LEASE-AND-FENCING-CONTEXTS-INFALLIBLE`: Condition: `LiveLeaseConflictContext::from_in_flight_lease(LiveLeaseConflictFromLeaseParams { lease })`, `SupersededFencingTokenContext::from_non_current_witness(SupersededTokenFromWitnessParams { witness })`, or `LeaseLapsedContext::from_lapsed_lease(LeaseLapsedFromWitnessParams { lapsed_lease })` constructs a refusal context from a validated [`crate::declaration`] witness.
//!   Decision: maps `InFlightRecordLease` (`Stage` or `Saga`), `NonCurrentFencingWitness` (`Superseded` or `AheadOfGrant`), or `LapsedRecordLease` (`Stage` or `Saga`) fields directly into the target context struct with zero runtime checks.
//!   Dependency: `InFlightRecordLease::table_kind`, `NonCurrentFencingWitness::comparison`, `NonCurrentFencingWitness::into_record_key`, `NamespacedRecordKey::into_parts`, and `LapsedRecordLease::table_kind`.
//!   Outcome: returns `LiveLeaseConflictContext`, `SupersededFencingTokenContext`, or `LeaseLapsedContext`.
//! - `BRANCH-LIVE-LEASE-SCOPE-OR-EXPIRY-INVALID`: Condition: `!params.table_kind.admits_scope_kind(params.stage_key.scope_kind())` or `params.lease_expires_at_unix_millis <= params.stage_key.issued_at_unix_millis()`.
//!   Decision: refuses cross-table key scope or live-lease deadline not strictly after the key's issue timestamp.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, and `StageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable { .. })` or `Err(IdempotencyStoreErrorBuildReason::LeaseExpiryNotAfterKeyIssue { .. })`.
//! - `BRANCH-LIVE-LEASE-VALID`: Condition: `params.table_kind.admits_scope_kind(params.stage_key.scope_kind())` and `params.lease_expires_at_unix_millis > params.stage_key.issued_at_unix_millis()`.
//!   Decision: constructs `LiveLeaseConflictContext`.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, and `StageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: returns `Ok(LiveLeaseConflictContext)`.
//! - `BRANCH-SUPERSEDED-TOKEN-SCOPE-INVALID`: Condition: `!params.table_kind.admits_scope_kind(params.stage_key.scope_kind())`.
//!   Decision: refuses cross-table key scope on a fencing-token rejection context.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind` and `StageIdempotencyKey::scope_kind`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable { table_kind: params.table_kind, scope_kind: params.stage_key.scope_kind() })`.
//! - `BRANCH-SUPERSEDED-TOKEN-MATCHES-ACTIVE-GRANT`: Condition: `params.table_kind.admits_scope_kind(params.stage_key.scope_kind())` and `params.presented_token.compare_to_grant(params.current_grant) == FencingTokenComparison::Current`.
//!   Decision: refuses fencing-token rejection when `presented_token` equals `current_grant`.
//!   Dependency: `FencingToken::compare_to_grant`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::FencingTokenMatchesActiveGrant { active_grant: params.current_grant })`.
//! - `BRANCH-SUPERSEDED-TOKEN-VALID`: Condition: `params.table_kind.admits_scope_kind(params.stage_key.scope_kind())` and `params.presented_token.compare_to_grant(params.current_grant)` is `FencingTokenComparison::Superseded` or `FencingTokenComparison::AheadOfGrant`.
//!   Decision: records computed `comparison` alongside `presented_token` and `current_grant` inside `SupersededFencingTokenContext`.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind` and `FencingToken::compare_to_grant`.
//!   Outcome: returns `Ok(SupersededFencingTokenContext)`.
//! - `BRANCH-LEASE-LAPSED-SCOPE-OR-TIMESTAMPS-INVALID`: Condition: `!params.table_kind.admits_scope_kind(params.stage_key.scope_kind())`, `params.lease_expires_at_unix_millis <= params.stage_key.issued_at_unix_millis()`, or `params.observed_at_unix_millis < params.lease_expires_at_unix_millis`.
//!   Decision: refuses cross-table key scope, non-causal lease deadline, or observation timestamp preceding lease expiry.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, and `StageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable { .. })`, `Err(IdempotencyStoreErrorBuildReason::LeaseExpiryNotAfterKeyIssue { .. })`, or `Err(IdempotencyStoreErrorBuildReason::LeaseStillLiveAtObservation { .. })`.
//! - `BRANCH-LEASE-LAPSED-VALID`: Condition: `params.table_kind.admits_scope_kind(params.stage_key.scope_kind())` and `params.stage_key.issued_at_unix_millis() < params.lease_expires_at_unix_millis <= params.observed_at_unix_millis`.
//!   Decision: constructs `LeaseLapsedContext`.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, and `StageIdempotencyKey::issued_at_unix_millis`.
//!   Outcome: returns `Ok(LeaseLapsedContext)`.
//!
//! Branches (`DeduplicationDescriptorSummary::from_identity`, `KeyPayloadMismatchContext::from_mismatch_witness` / `try_new`, `RecordNotFoundContext::from_record_key` / `try_new`, `RecordNotSettledContext::from_in_flight_stage` / `try_new`, `SettledRecordConflictSource`, `RecordAlreadySettledContext::from_settled_record` / `try_new`, `AlreadyClaimedOutputContext::from_claimed_slot` / `try_new`, `IdempotencyStorePreCustodyRefusal`, and `IdempotencyStoreRefusalDetail::from_replayed_failure` / `try_replayed_failure` / projections):
//! - `BRANCH-DEDUPLICATION-SUMMARY-PROJECTION`: Condition: any `ServiceDeduplicationIdentity` variant (`ChainIntent`, `ClaimVoucher`, `KeyRotation`, `RegistryDeployment`, `MerkleArtifact`, or `HostResource`) is summarized via `DeduplicationDescriptorSummary::from_identity`.
//!   Decision: exhaustive `match` projects `ServiceDeduplicationForm`, `Option<ReplayKeyingModeIdentifier>`, `Option<Caip2ChainNamespace>`, `Option<PrincipalIdFormDescriptor>`, `Option<DeploymentIdFormDescriptor>`, `Option<SettlementTierIdentifier>`, `Option<PqKeyCommitmentFormDescriptor>`, `Option<SignatureSchemeId>`, and `Option<CommitmentSchemeId>` without exposing raw principal bytes or host resource labels.
//!   Dependency: `ServiceDeduplicationIdentity::form_descriptor`, `ServiceDeduplicationIdentity::replay_keying_mode`, `Caip2ChainId::namespace`, `PrincipalId::form_descriptor`, `DeploymentId::form_descriptor`, and `MerkleRoot::scheme_id`.
//!   Outcome: returns `DeduplicationDescriptorSummary`.
//! - `BRANCH-MISMATCH-AND-LIFECYCLE-CONTEXTS-INFALLIBLE`: Condition: `KeyPayloadMismatchContext::from_mismatch_witness`, `RecordNotFoundContext::from_record_key`, `RecordNotSettledContext::from_in_flight_stage`, `RecordAlreadySettledContext::from_settled_record`, or `AlreadyClaimedOutputContext::from_claimed_slot` constructs a refusal context from typed [`crate::declaration`] and in-folder witnesses.
//!   Decision: projects `StagePayloadMismatchWitness::into_parts`, `NamespacedRecordKey::into_parts`, `InFlightStageLease`, `SettledRecordConflictSource` (`StageOutcome` -> `Some(outcome_kind)`, `SagaRun` -> `None`), and `(NamespacedStageKey, slot_index, SingleUseOutputCustodyMode::to_custody_mode)` directly into the target context struct with zero runtime checks.
//!   Dependency: `StagePayloadMismatchWitness::into_parts`, `NamespacedRecordKey::into_parts`, `InFlightStageLease::active_fencing_token`, `SettledRecordConflictSource::outcome_kind`, and `SingleUseOutputCustodyMode::to_custody_mode`.
//!   Outcome: returns `KeyPayloadMismatchContext`, `RecordNotFoundContext`, `RecordNotSettledContext`, `RecordAlreadySettledContext`, or `AlreadyClaimedOutputContext`.
//! - `BRANCH-KEY-PAYLOAD-MISMATCH-INVALID-SCOPE-OR-IDENTICAL`: Condition: `!IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(params.stage_key.scope_kind())`, or `params.recorded_fingerprint == params.presented_fingerprint && params.recorded_deduplication == params.presented_deduplication`.
//!   Decision: refuses `SagaRun` key scope or vacuous mismatch where both input fingerprints and deduplication identities match.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind` and `StageIdempotencyKey::scope_kind`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable { .. })` or `Err(IdempotencyStoreErrorBuildReason::IdenticalKeyPayloadNotMismatched)`.
//! - `BRANCH-KEY-PAYLOAD-MISMATCH-VALID`: Condition: `StageLeasesAndOutcomes` admits `params.stage_key.scope_kind()`, and `recorded_fingerprint != presented_fingerprint` or `recorded_deduplication != presented_deduplication`.
//!   Decision: constructs `KeyPayloadMismatchContext` (`project_deduplication_descriptors` maps `recorded_deduplication` and `presented_deduplication` via `DeduplicationDescriptorSummary::from_identity`).
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, and `DeduplicationDescriptorSummary::from_identity`.
//!   Outcome: returns `Ok(KeyPayloadMismatchContext)`.
//! - `BRANCH-LIFECYCLE-CONTEXTS-INVALID`: Condition: `RecordNotFoundContext::try_new`, `RecordNotSettledContext::try_new`, or `RecordAlreadySettledContext::try_new` receives an unadmitted `(table_kind, stage_key.scope_kind())` pair, `lease_expires_at_unix_millis <= issued_at_unix_millis`, `settled_at_unix_millis < issued_at_unix_millis`, or mismatched `(table_kind, outcome_kind.is_some())`, or `AlreadyClaimedOutputContext::try_new` receives `!custody_mode.is_single_use()` or a `SagaRun` key.
//!   Decision: rejects lifecycle or claim-once refusal context violating table-scope isolation, causal timestamp order, or single-use output custody classification.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, `StageIdempotencyKey::issued_at_unix_millis`, and `OutputSlotCustodyMode::is_single_use`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable { .. })`, `Err(IdempotencyStoreErrorBuildReason::LeaseExpiryNotAfterKeyIssue { .. })`, `Err(IdempotencyStoreErrorBuildReason::SettlementPrecedesKeyIssue { .. })`, `Err(IdempotencyStoreErrorBuildReason::OutcomeKindTableMismatch { .. })`, or `Err(IdempotencyStoreErrorBuildReason::MultiUseOutputCannotBeAlreadyClaimed { .. })`.
//! - `BRANCH-LIFECYCLE-CONTEXTS-VALID`: Condition: table scope, causal timestamp order, table-specific `outcome_kind`, and single-use `OutputSlotCustodyMode` hold for the target context constructor.
//!   Decision: constructs `RecordNotFoundContext`, `RecordNotSettledContext`, `RecordAlreadySettledContext`, or `AlreadyClaimedOutputContext`.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, `StageIdempotencyKey::issued_at_unix_millis`, and `OutputSlotCustodyMode::is_single_use`.
//!   Outcome: returns `Ok(<Context>)`.
//! - `BRANCH-REPLAYED-FAILURE-REJECTS-OUTPUT-PRODUCTS`: Condition: `ObservedSettlementOutcomeRecord::classify(outcome)` from [`crate::declaration`] yields `ClassifiedOutcomeRecord::OutputProducts(_)` in `IdempotencyStoreRefusalDetail::try_replayed_failure`.
//!   Decision: refuses committed `OutputProducts` settlement outcome inside `ReplayedFailure`.
//!   Dependency: `ObservedSettlementOutcomeRecord::classify`.
//!   Outcome: returns `Err(IdempotencyStoreErrorBuildReason::ReplayedFailureRequiresObservedSettlement)`.
//! - `BRANCH-OBSERVED-OUTCOME-CLASSIFY-AND-PRE-CUSTODY-REFUSAL`: Condition: `IdempotencyStoreRefusalDetail::from_replayed_failure` wraps an `ObservedSettlementOutcomeRecord` from [`crate::declaration`], or `IdempotencyStorePreCustodyRefusal` is projected via `refusal_kind` or `into_refusal_detail`.
//!   Decision: `from_replayed_failure` boxes `ObservedSettlementOutcomeRecord` into `IdempotencyStoreRefusalDetail::ReplayedFailure(Box::new(observed_outcome))` without `Result`, and `IdempotencyStorePreCustodyRefusal` maps each of its nine variants to `IdempotencyStoreRefusalKind` and `IdempotencyStoreRefusalDetail`.
//!   Dependency: `Box::new`.
//!   Outcome: returns `IdempotencyStoreRefusalDetail` or `IdempotencyStoreRefusalKind`.
//! - `BRANCH-REPLAYED-FAILURE-VALID-AND-DETAIL-PROJECTIONS`: Condition: `ObservedSettlementOutcomeRecord::classify(outcome)` yields `ClassifiedOutcomeRecord::ObservedSettlement(observed)` in `try_replayed_failure` (and any `IdempotencyStoreRefusalDetail` variant queried via `refusal_kind`, `observed_fact_kind`, `deduplication_conflict`, or `Display::fmt`).
//!   Decision: wraps `observed` into `IdempotencyStoreRefusalDetail::ReplayedFailure(observed)`; exhaustive `match` projects `IdempotencyStoreRefusalKind`, `Option<ObservedSettlementFactKind>` via `ObservedSettlementOutcomeRecord::fact_kind`, `Option<DeduplicationConflictProjection>`, and secret-free `Display` output.
//!   Dependency: `ObservedSettlementOutcomeRecord::classify`, `ObservedSettlementOutcomeRecord::fact_kind`, and `KeyPayloadMismatchContext::project_deduplication_descriptors`.
//!   Outcome: returns `Ok(IdempotencyStoreRefusalDetail::ReplayedFailure(_))` (and the projected identifier, summary, or `std::fmt::Result`).
//!
//! Branches (`IdempotencyStoreCause`, `RecoveredSingleUseSlotSummary::from_slot_form`, and `RecoveredSingleUseInputs::from_custody_slots` / `is_empty` / `total_slot_count`):
//! - `BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-HIT`: Condition: `IdempotencyStoreCause::from_member_error` wraps concrete error `E: std::error::Error + Send + Sync + 'static`, or `self` is `IdempotencyStoreCause::MemberSource(source)` holding concrete type `E: std::error::Error + 'static`.
//!   Decision: boxes `source` into uniquely owned `BoxedMemberError` without `as` casts and delegates typed reference recovery to `<(dyn std::error::Error + 'static)>::downcast_ref::<E>()` without cloning or altering the member error.
//!   Dependency: `Box::new` and `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `IdempotencyStoreCause::MemberSource` or `Some(&E)`.
//! - `BRANCH-CAUSE-OPAQUE-MEMBER-DOWNCAST-MISS-OR-REFUSAL`: Condition: `self` is `IdempotencyStoreCause::MemberSource(source)` holding a concrete error type distinct from `E`, or `self` is `IdempotencyStoreCause::RefusalDetail(_)`.
//!   Decision: exhaustive `match` returns absent reference when the opaque source type differs from `E` or when the cause is a family refusal detail.
//!   Dependency: `<(dyn std::error::Error + 'static)>::downcast_ref`.
//!   Outcome: returns `None`.
//! - `BRANCH-CAUSE-OUTER-EQUALITY`: Condition: two `IdempotencyStoreCause` values compared via `PartialEq::eq`.
//!   Decision: exhaustive `(self, other)` match returns `true` on `(MemberSource(_), MemberSource(_))` (ignoring opaque member sources), delegates `(RefusalDetail(lhs), RefusalDetail(rhs))` to `IdempotencyStoreRefusalDetail::eq`, and returns `false` across distinct arms.
//!   Dependency: `IdempotencyStoreRefusalDetail::eq`.
//!   Outcome: returns `bool`.
//! - `BRANCH-RECOVERED-SLOT-SUMMARY-AND-PARTITION`: Condition: `RecoveredSingleUseSlotSummary::from_slot_form` summarizes `(slot_index, slot_form)` or `RecoveredSingleUseInputs::from_custody_slots` consumes `Vec<SingleUseCustodySlot>` of any count or `slot_index` order.
//!   Decision: `from_slot_form` projects `SingleUseScope`, `Option<SecretMaterialKind>`, `Option<SecretCustodyClass>`, `Option<SecretFormDescriptor>`, and `requires_at_rest_encryption` from descriptor metadata alone; `from_custody_slots` consumes each slot via `SingleUseCustodySlot::into_value` and partitions `RawWrapper`, `DeploymentAllocation`, `IssuanceSecret`, `SignedIntent`, and `ClaimVoucher` into typed slot vectors preserving encounter order per partition (`total_slot_count` sums lengths via `usize::saturating_add`).
//!   Dependency: `SingleUseCustodySlotForm::single_use_scope`, `SingleUseCustodySlotForm::requires_at_rest_encryption`, `SingleUseFormDescriptor::material_kind`, `SingleUseFormDescriptor::secret_form`, `SecretMaterialKind::custody_class`, `SingleUseCustodySlot::into_value`, and `usize::saturating_add`.
//!   Outcome: returns `RecoveredSingleUseSlotSummary` or `RecoveredSingleUseInputs` (and `bool` or `usize`).
//!
//! Branches (total `IdempotencyStoreError` arm constructors, `IdempotencyStoreError::try_new`, and `IdempotencyStoreErrorRejectedError::from_parts` / `into_unconsumed_single_use_slots`):
//! - `BRANCH-ERROR-TOTAL-PRE-CUSTODY-CONSTRUCTORS`: Condition: `IdempotencyStoreError::from_pre_custody_member`, `from_pre_custody_receipt_refusal`, or `from_pre_custody_refusal` is invoked with `IdempotencyStorePreCustodyDisposition` and any `unconsumed_single_use_slots: Vec<SingleUseCustodySlot>` batch (including `> MAX_SINGLE_USE_CUSTODY_SLOTS` and duplicate or non-ascending `slot_index` entries).
//!   Decision: maps `disposition.to_disposition()`, derives `operation_kind` from `receipt_refusal.operation_kind()` on `from_pre_custody_receipt_refusal`, converts `IdempotencyStorePreCustodyRefusal` via `into_refusal_detail`, and stores `unconsumed_single_use_slots` verbatim in encounter order without returning an outer `Result`.
//!   Dependency: `IdempotencyStorePreCustodyDisposition::to_disposition`, `ReceiptFormRefusalContext::operation_kind`, and `IdempotencyStorePreCustodyRefusal::into_refusal_detail`.
//!   Outcome: returns `IdempotencyStoreError`.
//! - `BRANCH-ERROR-TOTAL-REPLAY-AND-POST-CUSTODY-CONSTRUCTORS`: Condition: `IdempotencyStoreError::from_replayed_failure`, `from_post_custody_member`, or `from_post_custody_emitted_output_refusal` is invoked.
//!   Decision: constructs `IdempotencyStoreError` with empty `unconsumed_single_use_slots` by type, wrapping `ObservedSettlementOutcomeRecord` from [`crate::declaration`] in `IdempotencyStoreRefusalDetail::ReplayedFailure` on `from_replayed_failure` and binding `ReceiptFormRefusalContext` to `(params.operation_kind, IdempotencyStoreSlotKind::EmittedOutputForm, params.declaration_error)` under `SettledPostEffectFailure` or `AmbiguousInFlightFailure` on `from_post_custody_emitted_output_refusal` without returning an outer `Result`.
//!   Dependency: `IdempotencyStorePreCustodyDisposition::to_disposition`, `IdempotencyStorePostCustodyDisposition::to_disposition`, `IdempotencyStoreRefusalDetail::from_replayed_failure`, and `ReceiptFormRefusalContext::from_scoped_slot`.
//!   Outcome: returns `IdempotencyStoreError`.
//! - `BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-INVALID-DISPOSITION`: Condition: `params.cause` is `IdempotencyStoreCause::RefusalDetail(detail)` with `!params.disposition.permits_single_use_recovery()`, and `detail` is not `IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx)` with `ctx.rejected_slot() == IdempotencyStoreSlotKind::EmittedOutputForm`.
//!   Decision: refuses pairing any pre-write family refusal detail or pre-call input-slot `ReceiptFormRefusal` with `SettledPostEffectFailure` or `AmbiguousInFlightFailure` (while admitting post-invoke `EmittedOutputForm` `ReceiptFormRefusal`), returning `params.unconsumed_single_use_slots` intact by move via `IdempotencyStoreErrorRejectedError::from_parts`.
//!   Dependency: `IdempotencyStoreDisposition::permits_single_use_recovery`, `IdempotencyStoreRefusalDetail::refusal_kind`, `ReceiptFormRefusalContext::rejected_slot`, and `IdempotencyStoreErrorRejectedError::from_parts`.
//!   Outcome: returns `Err(IdempotencyStoreErrorRejectedError)` with `reason == RefusalDetailRequiresPreEffectOrValueDisposition { disposition: params.disposition, refusal_kind: detail.refusal_kind() }`.
//! - `BRANCH-ERROR-TRY-NEW-OPERATION-KIND-MISMATCH`: Condition: `params.cause` is `RefusalDetail(ReceiptFormRefusal(ctx))` (under a pre-custody disposition, or under `SettledPostEffectFailure` / `AmbiguousInFlightFailure` with `ctx.rejected_slot() == IdempotencyStoreSlotKind::EmittedOutputForm`) and `ctx.operation_kind() != params.operation_kind`.
//!   Decision: refuses outer `operation_kind` disagreeing with `ReceiptFormRefusalContext::operation_kind`, preserving `params.unconsumed_single_use_slots` by move via `IdempotencyStoreErrorRejectedError::from_parts`.
//!   Dependency: `ReceiptFormRefusalContext::operation_kind`, `ReceiptFormRefusalContext::rejected_slot`, and `IdempotencyStoreErrorRejectedError::from_parts`.
//!   Outcome: returns `Err(IdempotencyStoreErrorRejectedError)` with `reason == OperationKindMismatch { error_operation: params.operation_kind, detail_operation: ctx.operation_kind() }`.
//! - `BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-INVALID`: Condition: `params.cause` is `RefusalDetail(ReplayedFailure(_))` (holding `Box<ObservedSettlementOutcomeRecord>` from [`crate::declaration`]) with `params.disposition.permits_single_use_recovery()`, and `!params.unconsumed_single_use_slots.is_empty()`.
//!   Decision: forbids attaching single-use wrappers to `ReplayedFailure` (having returned them on the initial refusal), preserving `params.unconsumed_single_use_slots` by move via `IdempotencyStoreErrorRejectedError::from_parts`.
//!   Dependency: `IdempotencyStoreErrorRejectedError::from_parts`.
//!   Outcome: returns `Err(IdempotencyStoreErrorRejectedError)` with `reason == ReplayedFailureForbidsSingleUseRecovery { slot_count: params.unconsumed_single_use_slots.len() }`.
//! - `BRANCH-ERROR-TRY-NEW-SINGLE-USE-RECOVERY-FORBIDDEN-DISPOSITION`: Condition: `!params.disposition.permits_single_use_recovery()`, `params.cause` is `IdempotencyStoreCause::MemberSource(_)` or an admitted `EmittedOutputForm` `ReceiptFormRefusal` matching `params.operation_kind`, and `!params.unconsumed_single_use_slots.is_empty()`.
//!   Decision: refuses returning unconsumed single-use custody slots on `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, moving `params.unconsumed_single_use_slots` into `IdempotencyStoreErrorRejectedError::from_parts` (`into_unconsumed_single_use_slots` recovers the slots by move).
//!   Dependency: `IdempotencyStoreDisposition::permits_single_use_recovery` and `IdempotencyStoreErrorRejectedError::from_parts`.
//!   Outcome: returns `Err(IdempotencyStoreErrorRejectedError)` with `reason == SingleUseRecoveryForbiddenForDisposition { disposition: params.disposition, slot_count: params.unconsumed_single_use_slots.len() }`.
//! - `BRANCH-ERROR-TRY-NEW-ARBITRARY-PRE-CUSTODY-SLOT-BATCH`: Condition: `params.disposition.permits_single_use_recovery()` holds with a valid non-replay cause, and `params.unconsumed_single_use_slots` carries `> MAX_SINGLE_USE_CUSTODY_SLOTS` (`16`) slots or duplicate or non-ascending `slot_index` entries.
//!   Decision: admits oversized, duplicate, and out-of-order pre-custody `unconsumed_single_use_slots` batches without count ceiling or `slot_index` ordering rejection, preserving encounter order for by-move caller recovery.
//!   Dependency: `IdempotencyStoreDisposition::permits_single_use_recovery`.
//!   Outcome: returns `Ok(IdempotencyStoreError)`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: disposition, cause-disposition compatibility (including zero-slot post-invoke `EmittedOutputForm` `ReceiptFormRefusal` under `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), operation-kind alignment, `ReplayedFailure` zero-slot rule over `ObservedSettlementOutcomeRecord`, and single-use recovery disposition eligibility all hold.
//!   Decision: constructs uniquely owned thread-safe `IdempotencyStoreError` preserving `params.unconsumed_single_use_slots` in encounter order.
//!   Dependency: `IdempotencyStoreDisposition::permits_single_use_recovery` and `ReceiptFormRefusalContext::rejected_slot`.
//!   Outcome: returns `Ok(IdempotencyStoreError)`.
//!
//! Branches (`IdempotencyStoreError` inspectors, `instrumentation_summary`, consuming single-use extractors, `PartialEq::eq`, `Debug::fmt`, `Display::fmt`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-INSPECT-AND-INSTRUMENTATION-SUMMARY`: Condition: `IdempotencyStoreError` borrowed by shared reference via its inspectors, `downcast_member_source::<E>()`, `unconsumed_slot_summaries()`, or `instrumentation_summary()`.
//!   Decision: borrows owned fields without consumption, delegates `downcast_member_source` to `IdempotencyStoreCause::downcast_member_ref`, projects `unconsumed_slot_summaries` in `unconsumed_single_use_slots` encounter order (preserving any repeated `(slot_index, slot_form)` summaries), and populates `IdempotencyStoreErrorInstrumentationView` exclusively from closed identifiers and form descriptors.
//!   Dependency: `IdempotencyStoreCause::downcast_member_ref`, `IdempotencyStoreRefusalDetail::refusal_kind`, `IdempotencyStoreRefusalDetail::observed_fact_kind`, `IdempotencyStoreRefusalDetail::deduplication_conflict`, and `RecoveredSingleUseSlotSummary::from_slot_form`.
//!   Outcome: returns the borrowed/copied field, `Option<&E>`, `Vec<RecoveredSingleUseSlotSummary>`, or `IdempotencyStoreErrorInstrumentationView`.
//! - `BRANCH-ERROR-CONSUME-AND-SPLIT-SINGLE-USE-INPUTS`: Condition: `IdempotencyStoreError` consumed by value via `into_unconsumed_single_use_slots`, `into_partitioned_single_use_inputs`, or `split_unconsumed_single_use_inputs`.
//!   Decision: moves `unconsumed_single_use_slots` out by value directly in encounter order, partitions them in encounter order per partition via `RecoveredSingleUseInputs::from_custody_slots`, or splits `self` into `IdempotencyStoreErrorSplit { error_without_inputs, recovered_inputs }` preserving `disposition`, `operation_kind`, `member_identifier`, and `cause` (including any `BoxedMemberError`) unchanged with an empty slot vector.
//!   Dependency: `RecoveredSingleUseInputs::from_custody_slots`.
//!   Outcome: returns `Vec<SingleUseCustodySlot>`, `RecoveredSingleUseInputs`, or `IdempotencyStoreErrorSplit`.
//! - `BRANCH-ERROR-OUTER-EQUALITY`: Condition: two `IdempotencyStoreError` values compared via `PartialEq::eq`.
//!   Decision: compares `disposition`, `operation_kind`, `member_identifier`, and `cause` (`IdempotencyStoreCause::eq` ignoring opaque member sources), and compares `unconsumed_single_use_slots` via constant-time `SingleUseCustodySlot::eq` under `#[cfg(any(test, feature = "test-support"))]` and via `(slot_index, slot_form)` pairs under `#[cfg(not(any(test, feature = "test-support")))]`.
//!   Dependency: `IdempotencyStoreCause::eq`, `SingleUseCustodySlot::slot_index`, `SingleUseCustodySlot::slot_form`, and `SingleUseCustodySlot::eq` (under `test` / `test-support`).
//!   Outcome: returns `bool`.
//! - `BRANCH-ERROR-FORMAT-FORM-DESCRIPTORS-ONLY`: Condition: `IdempotencyStoreError` formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats closed identifier spellings (`operation_kind.name()`, `disposition.name()`, optional `member_identifier.name()`), `cause`, and `RecoveredSingleUseSlotSummary` form-descriptor metadata without reading or exposing raw secret or single-use payload bytes.
//!   Dependency: `IdempotencyStoreOperationKind::name`, `IdempotencyStoreDisposition::name`, `IdempotencyStoreIdentifier::name`, `IdempotencyStoreCause::fmt`, and `RecoveredSingleUseSlotSummary::from_slot_form`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-STD-SOURCE-DELEGATION`: Condition: `IdempotencyStoreError::source(&self)` invoked through `std::error::Error`.
//!   Decision: returns `Some(source.as_ref())` on `IdempotencyStoreCause::MemberSource(source)`, returns `Some(decl_err)` on `IdempotencyStoreCause::RefusalDetail(IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx))` when `ctx.declaration_error()` is `Some(decl_err)`, and returns `None` on all other `RefusalDetail` variants.
//!   Dependency: `ReceiptFormRefusalContext::declaration_error`.
//!   Outcome: returns `Option<DynErrorSourceRef<'_>>`.
//!
//! Branches (canonical closed-set ordering across `IdempotencyStoreErrorDomain`, `IdempotencyStoreDisposition`, `IdempotencyStoreSlotKind`, `IdempotencyStoreCauseKind`, `IdempotencyStoreRefusalKind`, `IdempotencyStorePreCustodyDisposition`, `IdempotencyStorePostCustodyDisposition`, `SingleUseOutputCustodyMode`, `IdempotencyStoreUniversalSlotKind`, `IdempotencyStoreStageOperationKind`, `IdempotencyStoreStageSlotKind`, `OperationScopedReceiptSlot`, and ordered `DeduplicationDescriptorSummary`, `DeduplicationConflictProjection`, `RecoveredSingleUseSlotSummary`, `RecordNotFoundFromKeyParams`, and `AlreadyClaimedOutputFromSlotParams` records):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set and ordered-record values in `error` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every unit-variant closed set strictly in declaration order matching its `ALL` slice (and strictly ascending `wire_code` order on wire-coded identifier sets), and orders `OperationScopedReceiptSlot` and ordered records by variant in declaration order (`Universal`, `StageTable`, `SagaProgressCheckpoint`) then by fields in declared order.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending and parameterized `OperationScopedReceiptSlot` variants and single-field variations strictly ascending in declared order.

mod contexts_lease_and_receipt;
mod contexts_payload_and_lifecycle;
mod contexts_settled_and_refusal_detail;
mod identifiers;
mod interface;
mod interface_contexts;
mod interface_error;
mod interface_identifiers;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_lease_and_receipt;
#[cfg(any(test, feature = "test-support"))]
mod mock_payload_and_lifecycle;
#[cfg(any(test, feature = "test-support"))]
mod mock_recovery;
#[cfg(any(test, feature = "test-support"))]
mod mock_settled_and_refusal_detail;
#[cfg(any(test, feature = "test-support"))]
mod mock_store_error;
mod recovery_and_cause;
mod selectors_and_build_reason;
mod store_error;
mod store_error_params_and_rejected;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_cause_and_recovery;
#[cfg(test)]
mod test_lease_and_fencing_try_new;
#[cfg(test)]
mod test_lease_and_receipt_contexts;
#[cfg(test)]
mod test_lifecycle_and_refusal_detail;
#[cfg(test)]
mod test_payload_and_lifecycle_contexts;
#[cfg(test)]
mod test_selectors_and_ordering;
#[cfg(test)]
mod test_store_error_behavior_and_ordering;
#[cfg(test)]
mod test_store_error_construction;

pub use self::interface::{
    AlreadyClaimedOutputContext, AlreadyClaimedOutputContextConstructorParams,
    AlreadyClaimedOutputContextReturn, AlreadyClaimedOutputFromSlotParams, BoxedMemberError,
    DeduplicationConflictProjection, DeduplicationDescriptorSummary, DynErrorSourceRef,
    DynSendSyncErrorRef, IdempotencyStoreCause, IdempotencyStoreCauseKind,
    IdempotencyStoreCauseKindAdmissionReturn, IdempotencyStoreDisposition,
    IdempotencyStoreDispositionAdmissionReturn, IdempotencyStoreError,
    IdempotencyStoreErrorBuildReason, IdempotencyStoreErrorConstructorParams,
    IdempotencyStoreErrorDomain, IdempotencyStoreErrorDomainAdmissionReturn,
    IdempotencyStoreErrorInstrumentationView, IdempotencyStoreErrorRejectedError,
    IdempotencyStoreErrorRejectedParams, IdempotencyStoreErrorSplit,
    IdempotencyStoreErrorTryNewReturn, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalDetailReturn,
    IdempotencyStoreRefusalKind, IdempotencyStoreRefusalKindAdmissionReturn,
    IdempotencyStoreSlotKind, IdempotencyStoreSlotKindAdmissionReturn,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchContextConstructorParams, KeyPayloadMismatchContextReturn,
    KeyPayloadMismatchFromWitnessParams, LeaseLapsedContext, LeaseLapsedContextConstructorParams,
    LeaseLapsedContextReturn, LeaseLapsedFromWitnessParams, LiveLeaseConflictContext,
    LiveLeaseConflictContextConstructorParams, LiveLeaseConflictContextReturn,
    LiveLeaseConflictFromLeaseParams, OperationScopedReceiptSlot,
    PostCustodyEmittedOutputRefusalParams, PostCustodyMemberErrorParams,
    PreCustodyMemberErrorParams, PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams,
    ReceiptFormRefusalContext, ReceiptFormRefusalContextConstructorParams,
    ReceiptFormRefusalContextReturn, RecordAlreadySettledContext,
    RecordAlreadySettledContextConstructorParams, RecordAlreadySettledContextReturn,
    RecordAlreadySettledFromRecordParams, RecordNotFoundContext,
    RecordNotFoundContextConstructorParams, RecordNotFoundContextReturn,
    RecordNotFoundFromKeyParams, RecordNotSettledContext, RecordNotSettledContextConstructorParams,
    RecordNotSettledContextReturn, RecordNotSettledFromStageLeaseParams, RecoveredClaimVoucherSlot,
    RecoveredDeploymentAllocationSlot, RecoveredIssuanceSecretSlot, RecoveredRawWrapperSlot,
    RecoveredSignedIntentSlot, RecoveredSingleUseInputs, RecoveredSingleUseSlotSummary,
    ReplayedFailureErrorParams, ScopedReceiptFormRefusalParams, SettledRecordConflictSource,
    SingleUseOutputCustodyMode, SupersededFencingTokenContext,
    SupersededFencingTokenContextConstructorParams, SupersededFencingTokenContextReturn,
    SupersededTokenFromWitnessParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AlreadyClaimedOutputContextConstructorParamsOverrides, AlreadyClaimedOutputContextOverrides,
    AlreadyClaimedOutputFromSlotParamsOverrides, DeduplicationConflictProjectionOverrides,
    DeduplicationDescriptorSummaryOverrides, IdempotencyStoreCauseOverrides,
    IdempotencyStoreErrorConstructorParamsOverrides,
    IdempotencyStoreErrorInstrumentationViewOverrides, IdempotencyStoreErrorOverrides,
    IdempotencyStoreErrorRejectedErrorOverrides, IdempotencyStoreErrorRejectedParamsOverrides,
    IdempotencyStoreErrorSplitOverrides, IdempotencyStorePreCustodyRefusalOverrides,
    IdempotencyStoreRefusalDetailOverrides, KeyPayloadMismatchContextConstructorParamsOverrides,
    KeyPayloadMismatchContextOverrides, KeyPayloadMismatchFromWitnessParamsOverrides,
    LeaseLapsedContextConstructorParamsOverrides, LeaseLapsedContextOverrides,
    LeaseLapsedFromWitnessParamsOverrides, LiveLeaseConflictContextConstructorParamsOverrides,
    LiveLeaseConflictContextOverrides, LiveLeaseConflictFromLeaseParamsOverrides,
    OperationScopedReceiptSlotOverrides, PostCustodyEmittedOutputRefusalParamsOverrides,
    PostCustodyMemberErrorParamsOverrides, PreCustodyMemberErrorParamsOverrides,
    PreCustodyReceiptRefusalErrorParamsOverrides, PreCustodyRefusalErrorParamsOverrides,
    ReceiptFormRefusalContextConstructorParamsOverrides, ReceiptFormRefusalContextOverrides,
    RecordAlreadySettledContextConstructorParamsOverrides, RecordAlreadySettledContextOverrides,
    RecordAlreadySettledFromRecordParamsOverrides, RecordNotFoundContextConstructorParamsOverrides,
    RecordNotFoundContextOverrides, RecordNotFoundFromKeyParamsOverrides,
    RecordNotSettledContextConstructorParamsOverrides, RecordNotSettledContextOverrides,
    RecordNotSettledFromStageLeaseParamsOverrides, RecoveredClaimVoucherSlotOverrides,
    RecoveredDeploymentAllocationSlotOverrides, RecoveredIssuanceSecretSlotOverrides,
    RecoveredRawWrapperSlotOverrides, RecoveredSignedIntentSlotOverrides,
    RecoveredSingleUseInputsOverrides, RecoveredSingleUseSlotSummaryOverrides,
    ReplayedFailureErrorParamsOverrides, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, ScopedReceiptFormRefusalParamsOverrides,
    SettledRecordConflictSourceOverrides, SupersededFencingTokenContextConstructorParamsOverrides,
    SupersededFencingTokenContextOverrides, SupersededTokenFromWitnessParamsOverrides,
    build_already_claimed_output_context, build_already_claimed_output_context_constructor_params,
    build_already_claimed_output_from_slot_params, build_deduplication_conflict_projection,
    build_deduplication_descriptor_summary, build_idempotency_store_cause,
    build_idempotency_store_error, build_idempotency_store_error_constructor_params,
    build_idempotency_store_error_instrumentation_view,
    build_idempotency_store_error_rejected_error, build_idempotency_store_error_rejected_params,
    build_idempotency_store_error_split, build_idempotency_store_pre_custody_refusal,
    build_idempotency_store_refusal_detail, build_key_payload_mismatch_context,
    build_key_payload_mismatch_context_constructor_params,
    build_key_payload_mismatch_from_witness_params, build_lease_lapsed_context,
    build_lease_lapsed_context_constructor_params, build_lease_lapsed_from_witness_params,
    build_live_lease_conflict_context, build_live_lease_conflict_context_constructor_params,
    build_live_lease_conflict_from_lease_params, build_operation_scoped_receipt_slot,
    build_post_custody_emitted_output_refusal_params, build_post_custody_member_error_params,
    build_pre_custody_member_error_params, build_pre_custody_receipt_refusal_error_params,
    build_pre_custody_refusal_error_params, build_receipt_form_refusal_context,
    build_receipt_form_refusal_context_constructor_params, build_record_already_settled_context,
    build_record_already_settled_context_constructor_params,
    build_record_already_settled_from_record_params, build_record_not_found_context,
    build_record_not_found_context_constructor_params, build_record_not_found_from_key_params,
    build_record_not_settled_context, build_record_not_settled_context_constructor_params,
    build_record_not_settled_from_stage_lease_params, build_recovered_claim_voucher_slot,
    build_recovered_deployment_allocation_slot, build_recovered_issuance_secret_slot,
    build_recovered_raw_wrapper_slot, build_recovered_signed_intent_slot,
    build_recovered_single_use_inputs, build_recovered_single_use_slot_summary,
    build_replayed_failure_error_params, build_sample_idempotency_member_error,
    build_scoped_receipt_form_refusal_params, build_settled_record_conflict_source,
    build_superseded_fencing_token_context,
    build_superseded_fencing_token_context_constructor_params,
    build_superseded_token_from_witness_params,
};
