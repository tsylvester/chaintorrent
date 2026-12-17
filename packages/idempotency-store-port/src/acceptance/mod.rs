//! Idempotency-store slot form, custody-class, lease-duration, and retention acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This pure family-acceptance folder sits in `idempotency-store-port` above [`crate::declaration`] and below `crate::call` and `crate::port_substitute` with zero process-boundary I/O, zero concrete or adapter dependencies, and zero dependency on `crate::error` or `crate::port`.
//! Keeping pre-construction and pre-decode form acceptance separate from runtime `IdempotencyStoreError` enforces distinct pre-run composition refusals during the DAG fold (`plan-orchestrator/fold`) before non-service-reading collaborators are constructed or any irreversible side effect runs, while allowing `crate::call` and `IIdempotencyStorePort` adapters to invoke the identical acceptance function on receipt before decoding payloads or consuming `SingleUseWrapper` custody (mapping any receipt-time refusal into `ValueRefusal` with `ReceiptFormRefusal` and returning unconsumed single-use inputs by move).
//!
//! Requirements:
//! - `XA-03`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across every closed enum's variants and zero per-function return wrapper):
//! - Four-slot family acceptance signature and input objects:
//!   - `IdempotencyStoreAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; empty struct holding zero collaborator handles because family acceptance computes output forms deterministically from declarations, holder plan parameters, and closed form descriptors alone with zero process-boundary authority).
//!   - `IdempotencyStoreAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub declaration: IdempotencyStoreDeclaration`, `pub plan_params: IdempotencyStorePlanParams` from [`crate::declaration`]), pairing the selected store adapter's capability/bound declaration with the holder's least-authority namespace, `RetentionAndLeasePolicy`, `admitted_tables`, and `admitted_operations`.
//!   - Closed per-operation slot-descriptor schema `IdempotencyStoreOperationSlotForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), exposing `operation_kind(&self) -> IdempotencyStoreOperationKind`, `target_table_kind(&self) -> IdempotencyRecordTableKind`, and `to_input_form(&self) -> IdempotencyStoreInputForm` (positional `Vec<InputFingerprintSlotForm>` and `Vec<SingleUseCustodySlotForm>` vectors are ordered by `0..slot_count` positional slot index where identical slot-form descriptors may repeat across distinct positional slots):
//!     - `AcquireStageLease { scope_kind: IdempotencyScopeKind, fingerprint_slots: Vec<InputFingerprintSlotForm>, custody_slots: Vec<SingleUseCustodySlotForm>, deduplication_form: Option<ServiceDeduplicationForm>, expected_outcome_form: IdempotencyOutcomeRecordForm, expected_issuance_scope: Option<IdentityScope>, expected_artifact_commitment_scheme: Option<CommitmentSchemeId>, expected_replay_keying_mode: Option<ReplayKeyingModeIdentifier>, required_minimum_settlement_tier: Option<SettlementTierIdentifier> }`:
//!       Requires `StageLeasesAndOutcomes` scope admission, `1..=declaration.max_fingerprint_slots()` valid fingerprint slots (admitting `SecretCustodyClass::MemoryOnly` `SecretFormDescriptor` inputs from [`boundary_wrappers::secret_wrapper`] on `SecretWrapperDigest` because in-memory `KMAC256` fingerprinting neither persists nor exposes raw secret bytes), and `0..=declaration.max_single_use_custody_slots()` custody-eligible input slots (refusing `SecretCustodyClass::MemoryOnly` `SecretMaterialKind` variants and out-of-bounds `SingleUseFormDescriptor` lengths from [`boundary_wrappers::single_use_wrapper`] so decrypted credentials, piece-group keys, and runtime witnesses never enter durable store custody).
//!       Also enforces `declaration.max_single_use_custody_slots()` across claim-once `OutputSlotCustodyMode` (`PublicSingleUseClaimOnce`, `EncryptedSingleUseClaimOnce`) output declarations in `expected_outcome_form`, `SignatureSchemeId::has_pq_rotation_and_migration_authority` (`ML-DSA-87` exclusively) on `ServiceDeduplicationForm::KeyRotationCounter`, intra-record `PrincipalIdFormDescriptor` (`EvmBytes20` versus `ProtocolBytes64`) and `Caip2ChainNamespace` (`Eip155` versus `ChainPq`) coherence across `SignedIntentFormDescriptor` and `ClaimVoucherFormDescriptor` slots from [`protocol_products::intent_and_voucher_forms`] and deduplication forms, and declared `IdentityScope` ([`protocol_products::credential_forms`]), `CommitmentSchemeId` ([`protocol_products::merkle_commitment`]), `ReplayKeyingModeIdentifier` ([`protocol_products::key_commitment`]), and `SettlementTierIdentifier::satisfies_minimum` ([`protocol_products::deployment_identity`]) relations.
//!     - `ResumeStageByKey { scope_kind: IdempotencyScopeKind, custodied_input_slots: Vec<SingleUseCustodySlotForm>, expected_outcome_form: IdempotencyOutcomeRecordForm }` (`0..=declaration.max_single_use_custody_slots()` custody-eligible input slots — admitting `0` for background reconciliation of stages without single-use inputs and `1..=` for key-only resume of stages whose moved single-use inputs reside in store custody — plus `expected_outcome_form` single-use output ceiling and chain-principal coherence).
//!     - `RenewStageLease { scope_kind: IdempotencyScopeKind }` (targeting `StageLeasesAndOutcomes` under the holder's admitted lease duration and table/operation permissions).
//!     - `SettleStageOutcome { scope_kind: IdempotencyScopeKind, record_version: SettlementOutcomeRecordVersion, outcome_form: IdempotencyOutcomeRecordForm, observed_fact_kind: Option<ObservedSettlementFactKind> }` (requiring `observed_fact_kind` to be `None` when `outcome_form.arm_form()` is `IdempotencyOutcomeArmForm::OutputProducts` and `Some(fact_kind)` compatible with `allowed_fact_kind` when `IdempotencyOutcomeArmForm::ObservedSettlement`, plus `outcome_form` single-use output ceiling and chain-principal coherence, keeping settled failure replay strictly data-only over [`boundary_wrappers::idempotency_primitives`] without stored errors or error codes).
//!     - `ClaimSingleUseOutputs { scope_kind: IdempotencyScopeKind, claimed_output_slots: Vec<SingleUseCustodySlotForm> }` (`1..=declaration.max_single_use_custody_slots()` custody-eligible claim-once output slots with intra-record chain-principal coherence, refusing empty `0`-slot claim vectors that cannot advance claim-once custody state).
//!     - `CheckpointSagaRun { scope_kind: IdempotencyScopeKind, record_version: SettlementOutcomeRecordVersion, compensable_stage_count: u16 }` (admitting `IdempotencyScopeKind::SagaRun` exclusively in `IdempotencyRecordTableKind::SagaRuns` and bounding `compensable_stage_count` to `0..=declaration.max_saga_compensable_stages()` within `MAX_SAGA_STAGE_PROGRESS_ENTRIES`, admitting `0` for the initial `ExecutingForward` run checkpoint recorded ahead of the first provisional stage commit).
//!     - `ListLapsedRecords { table_kind: IdempotencyRecordTableKind, max_records: u16 }` and `PurgeExpiredRecords { table_kind: IdempotencyRecordTableKind, max_records: u16 }` (parameterized by `table_kind` checked against both holder `admitted_tables` and member `supported_tables`, with `max_records` bounded to `1..=declaration.max_scan_batch_records()` within `MAX_SCAN_BATCH_RECORDS` to refuse `0`-record no-op scans and unbounded B-tree range scans).
//!   - `IdempotencyStoreAcceptancePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub input_form: IdempotencyStoreInputForm`, `pub operation_slots: IdempotencyStoreOperationSlotForms`), aligning `IdempotencyStoreInputForm` from [`crate::declaration`] with the operation's closed slot descriptors.
//!   - Direct return alias `IdempotencyStoreAcceptanceReturn = Result<IdempotencyStoreOutputForm, IdempotencyStoreCompositionRefusal>`, function type alias `AcceptIdempotencyStoreFormsFn = fn(&IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams, IdempotencyStoreAcceptancePayload) -> IdempotencyStoreAcceptanceReturn`, and standalone acceptance function `accept_idempotency_store_forms(deps: &IdempotencyStoreAcceptanceDeps, params: IdempotencyStoreAcceptanceParams, payload: IdempotencyStoreAcceptancePayload) -> IdempotencyStoreAcceptanceReturn`.
//! - Distinct pre-run composition refusal and `test-support` builders, generators, and function mock:
//!   - Uniquely owned secret-free composition refusal `IdempotencyStoreCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero wrapped secret or single-use payloads, kept distinct from runtime `IdempotencyStoreError` so DAG fold composition refusals never alias runtime port errors):
//!     - Member-capability and timing-bound variants: `UnsupportedTableForHolder { member: IdempotencyStoreIdentifier, table_kind: IdempotencyRecordTableKind }`, `UnsupportedOperationForHolder { member: IdempotencyStoreIdentifier, operation_kind: IdempotencyStoreOperationKind }`, `LeaseDurationOutsideMemberBounds { member: IdempotencyStoreIdentifier, bounds: LeaseDurationBounds, requested_millis: u64 }`, and `RetentionDurationOutsideMemberBounds { member: IdempotencyStoreIdentifier, bounds: RetentionBounds, requested_millis: u64 }`.
//!     - Descriptor-alignment, holder least-authority, and table-scope variants: `OperationFormSlotMismatch { input_operation: IdempotencyStoreOperationKind, slot_operation: IdempotencyStoreOperationKind }`, `TargetTableSlotMismatch { input_table: IdempotencyRecordTableKind, slot_table: IdempotencyRecordTableKind }`, `InputFormSlotDescriptorMismatch { input_form: Box<IdempotencyStoreInputForm>, slot_input_form: Box<IdempotencyStoreInputForm> }`, `OperationNotAdmittedForHolder { namespace: IdempotencyNamespace, operation_kind: IdempotencyStoreOperationKind }`, `TableNotAdmittedForHolder { namespace: IdempotencyNamespace, table_kind: IdempotencyRecordTableKind }`, and `ScopeKindNotAdmittedByTable { table_kind: IdempotencyRecordTableKind, scope_kind: IdempotencyScopeKind }`.
//!     - Fingerprint-slot and single-use custody-slot variants: `FingerprintSlotCountOutOfBounds { actual_count: usize, max_count: usize }`, `PublicFingerprintCeilingOutOfBounds { slot_index: usize, actual_bytes: usize, max_bytes: usize }`, `SecretSlotByteLengthOutOfBounds { slot_index: usize, secret_form: SecretFormDescriptor, min_bytes: usize, max_bytes: usize }`, `SingleUseSlotByteLengthOutOfBounds { slot_index: usize, single_use_form: SingleUseFormDescriptor, min_bytes: usize, max_bytes: usize }`, `CustodySlotCountOutOfBounds { min_count: usize, max_count: usize, actual_count: usize }`, and `MemoryOnlySecretCustodyForbidden { slot_index: usize, material_kind: SecretMaterialKind, custody_class: SecretCustodyClass }`.
//!     - Deduplication-authority, commitment-scheme, replay-keying, and issuance-scope variants: `NonAuthoritativeRotationDeduplicationScheme { signer_scheme: SignatureSchemeId, pq_commitment_form: PqKeyCommitmentFormDescriptor }`, `ArtifactCommitmentSchemeMismatch { expected_scheme: CommitmentSchemeId, actual_scheme: Option<CommitmentSchemeId> }`, `DeduplicationReplayKeyingModeMismatch { expected_mode: ReplayKeyingModeIdentifier, actual_mode: Option<ReplayKeyingModeIdentifier> }`, `IssuanceCustodyIdentityScopeMismatch { slot_index: usize, expected_scope: IdentityScope, actual_form: IssuanceSecretFormDescriptor }`, and `RawCustodySingleUseScopeMismatch { slot_index: usize, expected_scope: SingleUseScope, actual_scope: SingleUseScope }`.
//!     - Chain-principal and settlement-tier variants: `CrossChainCustodyPrincipalMismatch { first_slot_index: usize, first_principal_form: PrincipalIdFormDescriptor, offending_slot_index: usize, offending_principal_form: PrincipalIdFormDescriptor }`, `DeduplicationPrincipalFormMismatch { slot_index: usize, custody_principal_form: PrincipalIdFormDescriptor, deduplication_principal_form: PrincipalIdFormDescriptor, caip2_namespace: Option<Caip2ChainNamespace> }`, and `DeploymentSettlementTierInsufficient { deployment_id_form: DeploymentIdFormDescriptor, required_minimum_tier: SettlementTierIdentifier, declared_minimum_tier: Option<SettlementTierIdentifier> }`.
//!     - Observed-fact, saga-stage, and scan-batch variants: `ObservedSettlementFactDisallowed { allowed_fact_kind: Option<ObservedSettlementFactKind>, actual_fact_kind: Option<ObservedSettlementFactKind> }`, `SagaStageCountExceedsMemberCeiling { actual_stages: u16, max_stages: u16 }`, and `ScanBatchCountOutOfBounds { actual_records: u16, max_records: u16 }`.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]`: `IdempotencyStoreAcceptanceDepsOverrides` and `build_idempotency_store_acceptance_deps`, `IdempotencyStoreAcceptanceParamsOverrides` and `build_idempotency_store_acceptance_params`, `IdempotencyStoreAcceptancePayloadOverrides` and `build_idempotency_store_acceptance_payload`, `build_idempotency_store_operation_slot_forms`, multi-sample seeded `proptest` strategies `arb_idempotency_store_operation_slot_forms` and `arb_idempotency_store_acceptance_payload` covering all eight `IdempotencyStoreOperationKind` variants and declared bound edges, and production-typed function mock `mock_accept_idempotency_store_forms` implementing `AcceptIdempotencyStoreFormsFn` with zero extra parameters and zero call-recording state.
//!
//! Branches (`IdempotencyStoreOperationSlotForms::operation_kind`, `IdempotencyStoreOperationSlotForms::target_table_kind`, and `IdempotencyStoreOperationSlotForms::to_input_form`):
//! - `BRANCH-OPERATION-SLOTS-PROJECTIONS`: Condition: any closed `IdempotencyStoreOperationSlotForms` variant is queried via `operation_kind(&self)`, `target_table_kind(&self)`, or `to_input_form(&self)`.
//!   Decision: exhaustive `match` maps each variant to its corresponding `IdempotencyStoreOperationKind`, target `IdempotencyRecordTableKind` (`StageLeasesAndOutcomes` for `AcquireStageLease`..=`ClaimSingleUseOutputs`, `SagaRuns` for `CheckpointSagaRun`, and `table_kind` for `ListLapsedRecords` and `PurgeExpiredRecords`), and projected `IdempotencyStoreInputForm` carrying the variant's shared operation and slot descriptors.
//!   Dependency: none.
//!   Outcome: returns `IdempotencyStoreOperationKind`, `IdempotencyRecordTableKind`, or `IdempotencyStoreInputForm`.
//!
//! Branches (`accept_idempotency_store_forms`):
//! - `BRANCH-HOLDER-TABLE-UNSUPPORTED-BY-MEMBER`: Condition: any `table_kind` in `params.plan_params.admitted_tables()` is absent from `params.declaration.supported_tables()`.
//!   Decision: refuses holder plan parameters claiming table authority unsupported by the selected store member declaration.
//!   Dependency: `IdempotencyStorePlanParams::admitted_tables`, `IdempotencyStoreDeclaration::supported_tables`, and `IdempotencyStoreDeclaration::identifier`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder { member: params.declaration.identifier(), table_kind })`.
//! - `BRANCH-HOLDER-OPERATION-UNSUPPORTED-BY-MEMBER`: Condition: every holder-admitted table is supported by `params.declaration`, and any `operation_kind` in `params.plan_params.admitted_operations()` is absent from `params.declaration.supported_operations()`.
//!   Decision: refuses holder plan parameters claiming store-operation authority unsupported by the selected store member declaration.
//!   Dependency: `IdempotencyStorePlanParams::admitted_operations`, `IdempotencyStoreDeclaration::supported_operations`, and `IdempotencyStoreDeclaration::identifier`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder { member: params.declaration.identifier(), operation_kind })`.
//! - `BRANCH-LEASE-DURATION-OUTSIDE-MEMBER-BOUNDS`: Condition: holder capability sets are supported by `params.declaration`, and `!params.declaration.lease_duration_bounds().admits(params.plan_params.timing_policy().lease_duration_millis())`.
//!   Decision: refuses holder lease duration lying outside the store member's declared `LeaseDurationBounds`.
//!   Dependency: `IdempotencyStoreDeclaration::lease_duration_bounds`, `LeaseDurationBounds::admits`, `IdempotencyStorePlanParams::timing_policy`, and `RetentionAndLeasePolicy::lease_duration_millis`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds { member: params.declaration.identifier(), bounds: params.declaration.lease_duration_bounds(), requested_millis })`.
//! - `BRANCH-RETENTION-DURATION-OUTSIDE-MEMBER-BOUNDS`: Condition: holder capability sets and lease duration are admitted by `params.declaration`, and `!params.declaration.retention_bounds().admits(params.plan_params.timing_policy().retention_duration_millis())`.
//!   Decision: refuses holder retention duration lying outside the store member's declared `RetentionBounds`.
//!   Dependency: `IdempotencyStoreDeclaration::retention_bounds`, `RetentionBounds::admits`, `IdempotencyStorePlanParams::timing_policy`, and `RetentionAndLeasePolicy::retention_duration_millis`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds { member: params.declaration.identifier(), bounds: params.declaration.retention_bounds(), requested_millis })`.
//! - `BRANCH-OPERATION-FORM-SLOT-MISMATCH`: Condition: holder capability sets and timing policy are admitted by `params.declaration`, and `payload.input_form.operation_kind() != payload.operation_slots.operation_kind()`.
//!   Decision: refuses payload pairing an `IdempotencyStoreInputForm` with a disagreeing `IdempotencyStoreOperationSlotForms` variant.
//!   Dependency: `IdempotencyStoreInputForm::operation_kind` and `IdempotencyStoreOperationSlotForms::operation_kind`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch { input_operation, slot_operation })`.
//! - `BRANCH-TARGET-TABLE-SLOT-MISMATCH`: Condition: `payload.input_form.operation_kind() == payload.operation_slots.operation_kind()`, and `payload.input_form.target_table_kind() != payload.operation_slots.target_table_kind()`.
//!   Decision: refuses payload whose `IdempotencyStoreInputForm` target table disagrees with `payload.operation_slots.target_table_kind()`.
//!   Dependency: `IdempotencyStoreInputForm::target_table_kind` and `IdempotencyStoreOperationSlotForms::target_table_kind`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch { input_table, slot_table })`.
//! - `BRANCH-INPUT-FORM-SLOT-DESCRIPTOR-MISMATCH`: Condition: `payload.input_form` and `payload.operation_slots` agree on `operation_kind()` and `target_table_kind()`, and `payload.input_form != payload.operation_slots.to_input_form()`.
//!   Decision: refuses payload whose `IdempotencyStoreInputForm` slot descriptors (`scope_kind`, `fingerprint_slots`, `custody_slots`, `deduplication_form`, `expected_outcome_form`, `custodied_input_slots`, `record_version`, `outcome_form`, `observed_fact_kind`, `claimed_output_slots`, `compensable_stage_count`, or `max_records`) diverge from `payload.operation_slots.to_input_form()`.
//!   Dependency: `IdempotencyStoreOperationSlotForms::to_input_form`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch { input_form: Box::new(payload.input_form), slot_input_form: Box::new(slot_input_form) })`.
//! - `BRANCH-OPERATION-NOT-ADMITTED-FOR-HOLDER`: Condition: `payload.input_form == payload.operation_slots.to_input_form()`, and `operation_kind` is absent from `params.plan_params.admitted_operations()`.
//!   Decision: enforces holder-scoped least authority by refusing a store operation outside the holder's `admitted_operations`.
//!   Dependency: `IdempotencyStorePlanParams::admitted_operations` and `IdempotencyStorePlanParams::namespace`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder { namespace: params.plan_params.namespace().clone(), operation_kind })`.
//! - `BRANCH-TABLE-NOT-ADMITTED-FOR-HOLDER`: Condition: `operation_kind` is admitted for the holder, and `target_table_kind` is absent from `params.plan_params.admitted_tables()`.
//!   Decision: enforces holder-scoped least authority by refusing access to a durable table outside the holder's `admitted_tables`.
//!   Dependency: `IdempotencyStorePlanParams::admitted_tables` and `IdempotencyStorePlanParams::namespace`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder { namespace: params.plan_params.namespace().clone(), table_kind: target_table_kind })`.
//! - `BRANCH-SCOPE-KIND-NOT-ADMITTED-BY-TABLE`: Condition: operation and target table are admitted for the holder, `payload.operation_slots` carries a key `scope_kind: IdempotencyScopeKind`, and `!target_table_kind.admits_scope_kind(scope_kind)`.
//!   Decision: refuses `SagaRun` keys on `StageLeasesAndOutcomes` operations and refuses stage, inner-call, compensation, or finalizer keys on `SagaRuns` `CheckpointSagaRun`.
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable { table_kind: target_table_kind, scope_kind })`.
//! - `BRANCH-FINGERPRINT-SLOT-COUNT-OUT-OF-BOUNDS`: Condition: `AcquireStageLease` passes holder, table, and scope checks, and `fingerprint_slots.is_empty()` or `fingerprint_slots.len() > params.declaration.max_fingerprint_slots().min(MAX_INPUT_FINGERPRINT_SLOTS)`.
//!   Decision: refuses zero-slot input fingerprints or slot vectors exceeding the member's declared fingerprint-slot ceiling.
//!   Dependency: `IdempotencyStoreDeclaration::max_fingerprint_slots`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds { actual_count: fingerprint_slots.len(), max_count })`.
//! - `BRANCH-PUBLIC-FINGERPRINT-CEILING-OUT-OF-BOUNDS`: Condition: `AcquireStageLease` has an in-bounds fingerprint slot count, and an `InputFingerprintSlotForm::PublicProductEncoding { declared_max_encoded_bytes }` at `slot_index` has `declared_max_encoded_bytes == 0` or `declared_max_encoded_bytes > MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`.
//!   Decision: refuses empty or oversized public product fingerprint byte ceiling.
//!   Dependency: `InputFingerprintSlotForm::validate_bounds`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds { slot_index, actual_bytes: declared_max_encoded_bytes, max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH })`.
//! - `BRANCH-SECRET-SLOT-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: `AcquireStageLease` has an in-bounds fingerprint slot count, and an `InputFingerprintSlotForm::SecretWrapperDigest { secret_form }` at `slot_index` has `secret_form.declared_byte_length()` outside `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
//!   Decision: refuses zero-width or oversized `SecretFormDescriptor` fingerprint slot while admitting both `CustodyProtected` and `MemoryOnly` secret classes for non-persisted `KMAC256` fingerprinting.
//!   Dependency: `SecretFormDescriptor::declared_byte_length` and `InputFingerprintSlotForm::validate_bounds`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds { slot_index, secret_form, min_bytes: MIN_SECRET_BYTE_LENGTH, max_bytes: MAX_SECRET_BYTE_LENGTH })`.
//! - `BRANCH-SINGLE-USE-SLOT-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: an `InputFingerprintSlotForm::SingleUseWrapperDigest { single_use_form }` in an in-bounds `AcquireStageLease` fingerprint vector or a non-`MemoryOnly` `SingleUseCustodySlotForm::RawWrapper(single_use_form)` in an in-bounds custody vector on `AcquireStageLease`, `ResumeStageByKey`, or `ClaimSingleUseOutputs` at `0`-based vector `slot_index` has `single_use_form.declared_byte_length()` outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: refuses zero-width or oversized `SingleUseFormDescriptor` byte length across fingerprint and custody slots.
//!   Dependency: `SingleUseFormDescriptor::declared_byte_length`, `InputFingerprintSlotForm::validate_bounds`, and `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds { slot_index, single_use_form, min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-CUSTODY-SLOT-COUNT-OUT-OF-BOUNDS`: Condition: ahead of per-slot custody eligibility checks (and after valid fingerprint slots on `AcquireStageLease`), `custody_slots.len()` on `AcquireStageLease` (`min_count: 0`), `custodied_input_slots.len()` on `ResumeStageByKey` (`min_count: 0`), or claim-once `OutputSlotCustodyMode` (`PublicSingleUseClaimOnce | EncryptedSingleUseClaimOnce`) slot count in `expected_outcome_form` / `outcome_form` (`min_count: 0`, checked after input custody count) exceeds `max_count = params.declaration.max_single_use_custody_slots().min(MAX_SINGLE_USE_CUSTODY_SLOTS)`, or `claimed_output_slots.len()` on `ClaimSingleUseOutputs` (`min_count: 1`) lies outside `1..=max_count`.
//!   Decision: refuses empty claim vectors on `ClaimSingleUseOutputs` and refuses input or claim-once output custody counts exceeding the member's declared single-use custody ceiling.
//!   Dependency: `IdempotencyStoreDeclaration::max_single_use_custody_slots`, `IdempotencyOutcomeRecordForm::arm_form`, and `OutcomeOutputSlotDeclaration::custody_mode`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds { min_count, max_count, actual_count })`.
//! - `BRANCH-MEMORY-ONLY-SECRET-CUSTODY-FORBIDDEN`: Condition: in an in-bounds custody vector on `AcquireStageLease`, `ResumeStageByKey`, or `ClaimSingleUseOutputs`, a `SingleUseCustodySlotForm::RawWrapper(single_use_form)` at `0`-based vector `slot_index` has `single_use_form.custody_class() == Some(SecretCustodyClass::MemoryOnly)` with `single_use_form.material_kind() == Some(material_kind)`.
//!   Decision: refuses durable store custody for memory-only runtime secrets (including `DecryptedCredential`, `PieceGroupKey`, and `ProtocolWitness`) before any secret or single-use payload is decoded or persisted.
//!   Dependency: `SingleUseFormDescriptor::custody_class`, `SingleUseFormDescriptor::material_kind`, and `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden { slot_index, material_kind, custody_class: SecretCustodyClass::MemoryOnly })`.
//! - `BRANCH-NON-AUTHORITATIVE-ROTATION-DEDUPLICATION-SCHEME`: Condition: `AcquireStageLease` carries `deduplication_form == Some(ServiceDeduplicationForm::KeyRotationCounter { signer_scheme, pq_commitment_form, .. })` with `!signer_scheme.has_pq_rotation_and_migration_authority()`.
//!   Decision: refuses any non-`ML-DSA-87` signature scheme (including `Secp256k1`, which carries zero post-quantum rotation or migration authority) on a `KeyRotationCounter` deduplication form.
//!   Dependency: `SignatureSchemeId::has_pq_rotation_and_migration_authority` and `ServiceDeduplicationForm::validate_authority`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme { signer_scheme, pq_commitment_form })`.
//! - `BRANCH-ARTIFACT-COMMITMENT-SCHEME-MISMATCH`: Condition: `AcquireStageLease` declares `expected_artifact_commitment_scheme == Some(expected_scheme)`, and `deduplication_form` is not `Some(ServiceDeduplicationForm::MerkleArtifactRoot { commitment_scheme })` with `commitment_scheme == expected_scheme`.
//!   Decision: refuses non-Merkle deduplication forms or mismatched `CommitmentSchemeId` (`CtMerkle512_4kV1` versus `Blake3Bao1k`) against the stage's required artifact commitment scheme.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch { expected_scheme, actual_scheme })`.
//! - `BRANCH-DEDUPLICATION-REPLAY-KEYING-MODE-MISMATCH`: Condition: `AcquireStageLease` declares `expected_replay_keying_mode == Some(expected_mode)`, and the replay-keying mode projected from `deduplication_form` (`Some(IntentCounter)` on `ChainIntentNonce`, `Some(VoucherIdentifier)` on `ClaimVoucherIdentifier`, `Some(RotationCounter)` on `KeyRotationCounter`, `None` otherwise) differs from `Some(expected_mode)`.
//!   Decision: refuses replay-keying mode disagreement between the stage's explicit-nonce expectation and its service deduplication form.
//!   Dependency: none.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch { expected_mode, actual_mode })`.
//! - `BRANCH-ISSUANCE-CUSTODY-IDENTITY-SCOPE-MISMATCH`: Condition: `AcquireStageLease` declares `expected_issuance_scope == Some(expected_scope)`, and across the combined `0`-based single-use custody-slot sequence (`custody_slots` in `0..custody_slots.len()` followed by claim-once `OutcomeOutputSlotDeclaration::single_use_custody_form` entries of `expected_outcome_form` in `output_slots` order) an `IssuanceSecret(actual_form)` at `slot_index` has `actual_form.identity_scope() != expected_scope`.
//!   Decision: refuses cross-scope (`IdentityScope::Asset` versus `IdentityScope::Entitlement`) `IssuanceSecretFormDescriptor` custody admission.
//!   Dependency: `IssuanceSecretFormDescriptor::identity_scope` and `OutcomeOutputSlotDeclaration::single_use_custody_form`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch { slot_index, expected_scope, actual_form })`.
//! - `BRANCH-RAW-CUSTODY-SINGLE-USE-SCOPE-MISMATCH`: Condition: `AcquireStageLease` declares `expected_issuance_scope == Some(expected_scope)`, and across the combined `0`-based single-use custody-slot sequence (`custody_slots` followed by claim-once `expected_outcome_form` output slots) a `SingleUseCustodySlotForm::RawWrapper(single_use_form)` at `slot_index` carries `single_use_form.payload_kind() == SingleUsePayloadKind::Secret` and `single_use_form.scope() != SingleUseScope::Unscoped` with `single_use_form.scope() != expected_scope.to_single_use_scope()`.
//!   Decision: refuses scoped secret `SingleUseWrapper` custody whose `SingleUseScope` disagrees with `expected_scope.to_single_use_scope()`.
//!   Dependency: `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::scope`, `IdentityScope::to_single_use_scope`, and `OutcomeOutputSlotDeclaration::single_use_custody_form`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch { slot_index, expected_scope: expected_scope.to_single_use_scope(), actual_scope: single_use_form.scope() })`.
//! - `BRANCH-CROSS-CHAIN-CUSTODY-PRINCIPAL-MISMATCH`: Condition: across the combined `0`-based single-use custody-slot sequence (input or claimed custody slots followed by claim-once `OutcomeOutputSlotDeclaration::single_use_custody_form` entries in `output_slots` order) on `AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`, or `ClaimSingleUseOutputs`, a later `SignedIntent(intent_form)` or `ClaimVoucher(voucher_form)` at `offending_slot_index` carries a `PrincipalIdFormDescriptor` differing from the initial chain-bound slot at `first_slot_index` (`first_slot_index < offending_slot_index`).
//!   Decision: refuses mixed Stage-1 `Base` (`EvmBytes20`) and Stage-2 `Chain_PQ` (`ProtocolBytes64`) single-use intents or vouchers inside one atomic stage record.
//!   Dependency: `SignedIntentFormDescriptor::principal_form`, `ClaimVoucherFormDescriptor::principal_form`, and `OutcomeOutputSlotDeclaration::single_use_custody_form`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch { first_slot_index, first_principal_form, offending_slot_index, offending_principal_form })`.
//! - `BRANCH-DEDUPLICATION-PRINCIPAL-FORM-MISMATCH`: Condition: `AcquireStageLease` has coherent intra-record chain-bound custody slots and `deduplication_form` is `Some(ServiceDeduplicationForm::ChainIntentNonce { principal_form })` or `Some(ServiceDeduplicationForm::KeyRotationCounter { principal_form, .. })`, and across the combined `0`-based single-use custody-slot sequence a `SignedIntent(intent_form)` (carrying `Some(intent_form.caip2_namespace())`) or `ClaimVoucher(voucher_form)` (`None`) at `slot_index` has `custody_principal_form != principal_form`.
//!   Decision: refuses principal-width and `CAIP-2` namespace mismatch between custodied intents or vouchers and the stage's chain deduplication form.
//!   Dependency: `SignedIntentFormDescriptor::principal_form`, `SignedIntentFormDescriptor::caip2_namespace`, and `ClaimVoucherFormDescriptor::principal_form`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch { slot_index, custody_principal_form, deduplication_principal_form: principal_form, caip2_namespace })`.
//! - `BRANCH-DEPLOYMENT-SETTLEMENT-TIER-INSUFFICIENT`: Condition: `AcquireStageLease` declares `required_minimum_settlement_tier == Some(required_minimum_tier)`, and `deduplication_form` is not `Some(ServiceDeduplicationForm::RegistryDeploymentAllocation { deployment_id_form, minimum_tier })` satisfying `minimum_tier.satisfies_minimum(required_minimum_tier)` (reporting `DeploymentIdFormDescriptor::CanonicalBytes64` and `declared_minimum_tier: None` when `deduplication_form` is not `RegistryDeploymentAllocation`).
//!   Decision: refuses registry deployment deduplication declaring a settlement finality tier weaker than `required_minimum_tier` (such as `Included` when `Soft` or `Hard` finality is required).
//!   Dependency: `SettlementTierIdentifier::satisfies_minimum`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient { deployment_id_form, required_minimum_tier, declared_minimum_tier })`.
//! - `BRANCH-OBSERVED-SETTLEMENT-FACT-DISALLOWED`: Condition: `SettleStageOutcome` has `outcome_form.arm_form()` equal to `IdempotencyOutcomeArmForm::OutputProducts { .. }` while `observed_fact_kind.is_some()`, or equal to `IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind }` while `observed_fact_kind.is_none()` or (`allowed_fact_kind == Some(allowed)` and `observed_fact_kind != Some(allowed)`).
//!   Decision: refuses data-only outcome arm mismatches and disallowed `ObservedSettlementFactKind` values ahead of outcome serialization.
//!   Dependency: `IdempotencyOutcomeRecordForm::arm_form`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed { allowed_fact_kind, actual_fact_kind: observed_fact_kind })`.
//! - `BRANCH-SAGA-STAGE-COUNT-EXCEEDS-MEMBER-CEILING`: Condition: `CheckpointSagaRun` passes holder, `SagaRuns` table, and `IdempotencyScopeKind::SagaRun` checks, and `usize::from(compensable_stage_count) > usize::from(params.declaration.max_saga_compensable_stages()).min(MAX_SAGA_STAGE_PROGRESS_ENTRIES)`.
//!   Decision: refuses `saga_runs` checkpoint exceeding the store member's declared compensable-stage ceiling.
//!   Dependency: `IdempotencyStoreDeclaration::max_saga_compensable_stages`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling { actual_stages: compensable_stage_count, max_stages })`.
//! - `BRANCH-SCAN-BATCH-COUNT-OUT-OF-BOUNDS`: Condition: `ListLapsedRecords` or `PurgeExpiredRecords` passes holder and table checks, and `max_records == 0` or `max_records > params.declaration.max_scan_batch_records().min(MAX_SCAN_BATCH_RECORDS)`.
//!   Decision: refuses `0`-record no-op scan requests and batch sizes exceeding the store member's declared scan ceiling.
//!   Dependency: `IdempotencyStoreDeclaration::max_scan_batch_records`.
//!   Outcome: returns `Err(IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds { actual_records: max_records, max_records: max_ceiling })`.
//! - `BRANCH-ACCEPT-ACQUIRE-STAGE-LEASE`: Condition: `AcquireStageLease` satisfies all member-capability, timing-bound, holder least-authority, `StageLeasesAndOutcomes` scope, fingerprint-slot, custody-slot, outcome-form, deduplication-authority, and cross-slot protocol descriptor relation checks.
//!   Decision: computes `IdempotencyStoreOutputForm::StageLeaseOrReplay` bound to `params.plan_params.namespace().clone()` and the admitted stage lease and outcome descriptors without reading payload bytes.
//!   Dependency: `IdempotencyStorePlanParams::namespace`, `InputFingerprintSlotForm::validate_bounds`, `SingleUseCustodySlotForm::validate_custody_eligibility`, and `ServiceDeduplicationForm::validate_authority`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::StageLeaseOrReplay { .. })` with `operation_kind() == IdempotencyStoreOperationKind::AcquireStageLease` and `namespace() == params.plan_params.namespace()`.
//! - `BRANCH-ACCEPT-RESUME-STAGE-BY-KEY`: Condition: `ResumeStageByKey` satisfies all member-capability, timing-bound, holder least-authority, `StageLeasesAndOutcomes` scope, custodied-input-slot, single-use output ceiling, and chain-principal coherence checks.
//!   Decision: computes `IdempotencyStoreOutputForm::StageResumedOrReplay` bound to `params.plan_params.namespace().clone()`.
//!   Dependency: `IdempotencyStorePlanParams::namespace` and `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::StageResumedOrReplay { .. })` with `operation_kind() == IdempotencyStoreOperationKind::ResumeStageByKey` and `namespace() == params.plan_params.namespace()`.
//! - `BRANCH-ACCEPT-RENEW-STAGE-LEASE`: Condition: `RenewStageLease` satisfies all member-capability, timing-bound, holder least-authority, and `StageLeasesAndOutcomes` scope checks.
//!   Decision: computes `IdempotencyStoreOutputForm::StageLeaseRenewed` bound to `params.plan_params.namespace().clone()`.
//!   Dependency: `IdempotencyStorePlanParams::namespace`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::StageLeaseRenewed { .. })` with `operation_kind() == IdempotencyStoreOperationKind::RenewStageLease` and `namespace() == params.plan_params.namespace()`.
//! - `BRANCH-ACCEPT-SETTLE-STAGE-OUTCOME`: Condition: `SettleStageOutcome` satisfies all member-capability, timing-bound, holder least-authority, `StageLeasesAndOutcomes` scope, single-use output ceiling, data-only `ObservedSettlementFactKind` arm compatibility, and chain-principal coherence checks.
//!   Decision: computes `IdempotencyStoreOutputForm::StageOutcomeSettled` bound to `params.plan_params.namespace().clone()`.
//!   Dependency: `IdempotencyStorePlanParams::namespace` and `IdempotencyOutcomeRecordForm::arm_form`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::StageOutcomeSettled { .. })` with `operation_kind() == IdempotencyStoreOperationKind::SettleStageOutcome` and `namespace() == params.plan_params.namespace()`.
//! - `BRANCH-ACCEPT-CLAIM-SINGLE-USE-OUTPUTS`: Condition: `ClaimSingleUseOutputs` satisfies all member-capability, timing-bound, holder least-authority, `StageLeasesAndOutcomes` scope, non-empty `1..=max_single_use_custody_slots` custody eligibility, and chain-principal coherence checks.
//!   Decision: computes `IdempotencyStoreOutputForm::SingleUseOutputsClaimed` bound to `params.plan_params.namespace().clone()`.
//!   Dependency: `IdempotencyStorePlanParams::namespace` and `SingleUseCustodySlotForm::validate_custody_eligibility`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::SingleUseOutputsClaimed { .. })` with `operation_kind() == IdempotencyStoreOperationKind::ClaimSingleUseOutputs` and `namespace() == params.plan_params.namespace()`.
//! - `BRANCH-ACCEPT-CHECKPOINT-SAGA-RUN`: Condition: `CheckpointSagaRun` satisfies all member-capability, timing-bound, holder least-authority, `SagaRuns` table, `IdempotencyScopeKind::SagaRun` scope, and `0..=max_saga_compensable_stages` checks.
//!   Decision: computes `IdempotencyStoreOutputForm::SagaRunCheckpointed` bound to `params.plan_params.namespace().clone()`.
//!   Dependency: `IdempotencyStorePlanParams::namespace` and `IdempotencyStoreDeclaration::max_saga_compensable_stages`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::SagaRunCheckpointed { .. })` with `operation_kind() == IdempotencyStoreOperationKind::CheckpointSagaRun` and `namespace() == params.plan_params.namespace()`.
//! - `BRANCH-ACCEPT-LIST-LAPSED-RECORDS`: Condition: `ListLapsedRecords` satisfies all member-capability, timing-bound, holder least-authority, parameterized `table_kind` (`StageLeasesAndOutcomes` or `SagaRuns`), and `1..=max_scan_batch_records` checks.
//!   Decision: computes `IdempotencyStoreOutputForm::LapsedRecordsListed` bound to `params.plan_params.namespace().clone()` and `table_kind`.
//!   Dependency: `IdempotencyStorePlanParams::namespace` and `IdempotencyStoreDeclaration::max_scan_batch_records`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::LapsedRecordsListed { .. })` with `operation_kind() == IdempotencyStoreOperationKind::ListLapsedRecords` and `namespace() == params.plan_params.namespace()`.
//! - `BRANCH-ACCEPT-PURGE-EXPIRED-RECORDS`: Condition: `PurgeExpiredRecords` satisfies all member-capability, timing-bound, holder least-authority, parameterized `table_kind` (`StageLeasesAndOutcomes` or `SagaRuns`), and `1..=max_scan_batch_records` checks.
//!   Decision: computes `IdempotencyStoreOutputForm::ExpiredRecordsPurged` bound to `params.plan_params.namespace().clone()` and `table_kind`.
//!   Dependency: `IdempotencyStorePlanParams::namespace` and `IdempotencyStoreDeclaration::max_scan_batch_records`.
//!   Outcome: returns `Ok(IdempotencyStoreOutputForm::ExpiredRecordsPurged { .. })` with `operation_kind() == IdempotencyStoreOperationKind::PurgeExpiredRecords` and `namespace() == params.plan_params.namespace()`.
//!
//! Branches (`IdempotencyStoreCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any closed `IdempotencyStoreCompositionRefusal` variant formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats diagnostic text from canonical typed identifier spellings (`name()`), validated holder namespace text (`as_str()`), closed form-descriptor summaries, and numeric bounds alone, never reading or emitting raw secret or single-use payload bytes.
//!   Dependency: `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (canonical closed-set ordering on `IdempotencyStoreOperationSlotForms`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `IdempotencyStoreOperationSlotForms` values are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `IdempotencyStoreOperationSlotForms` deterministically by variant declaration order and carried slot-form fields.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering`.

mod interface;
mod interface_refusal;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_helpers;
mod slots_and_refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_display_and_proptest;
#[cfg(test)]
mod test_operations;
#[cfg(test)]
mod test_protocol_relations;
#[cfg(test)]
mod test_slots_and_custody;
mod validation;

use crate::declaration::{IdempotencyStoreOutputForm, MAX_SINGLE_USE_CUSTODY_SLOTS};

use self::validation::{
    collect_combined_custody_slots, count_claim_once_output_slots,
    validate_artifact_commitment_scheme, validate_cross_chain_custody_principals,
    validate_custody_count, validate_custody_slot_eligibility, validate_deduplication_authority,
    validate_deduplication_principals, validate_fingerprint_slots,
    validate_issuance_and_raw_scopes, validate_member_and_holder_capabilities,
    validate_observed_settlement_fact, validate_payload_and_holder_authority,
    validate_replay_keying_mode, validate_saga_stage_ceiling, validate_scan_batch_count,
    validate_settlement_tier, validate_table_scope_kind,
};

pub use self::interface::{
    AcceptIdempotencyStoreFormsFn, IdempotencyStoreAcceptanceDeps,
    IdempotencyStoreAcceptanceParams, IdempotencyStoreAcceptancePayload,
    IdempotencyStoreAcceptanceReturn, IdempotencyStoreCompositionRefusal,
    IdempotencyStoreOperationSlotForms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdempotencyStoreAcceptanceDepsOverrides, IdempotencyStoreAcceptanceParamsOverrides,
    IdempotencyStoreAcceptancePayloadOverrides, IdempotencyStoreOperationSlotFormsOverrides,
    build_idempotency_store_acceptance_deps, build_idempotency_store_acceptance_params,
    build_idempotency_store_acceptance_payload, build_idempotency_store_operation_slot_forms,
    mock_accept_idempotency_store_forms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_idempotency_store_acceptance_payload, arb_idempotency_store_operation_slot_forms,
};

/// Evaluates durable idempotency-store member capabilities, timing bounds, holder least authority, slot bounds, custody eligibility, and cross-slot protocol descriptor relations without reading payload bytes.
pub fn accept_idempotency_store_forms(
    deps: &IdempotencyStoreAcceptanceDeps,
    params: IdempotencyStoreAcceptanceParams,
    payload: IdempotencyStoreAcceptancePayload,
) -> IdempotencyStoreAcceptanceReturn {
    let &IdempotencyStoreAcceptanceDeps = deps;
    validate_member_and_holder_capabilities(&params)?;
    validate_payload_and_holder_authority(&params, &payload)?;

    let target_table_kind = payload.operation_slots.target_table_kind();
    let max_custody_slots = params
        .declaration
        .max_single_use_custody_slots()
        .min(MAX_SINGLE_USE_CUSTODY_SLOTS);
    let namespace = params.plan_params.namespace().clone();

    match payload.operation_slots {
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind,
            fingerprint_slots,
            custody_slots,
            deduplication_form,
            expected_outcome_form,
            expected_issuance_scope,
            expected_artifact_commitment_scheme,
            expected_replay_keying_mode,
            required_minimum_settlement_tier,
        } => {
            validate_table_scope_kind(target_table_kind, scope_kind)?;
            validate_fingerprint_slots(
                &fingerprint_slots,
                params.declaration.max_fingerprint_slots(),
            )?;
            validate_custody_count(0, max_custody_slots, custody_slots.len())?;
            validate_custody_count(
                0,
                max_custody_slots,
                count_claim_once_output_slots(&expected_outcome_form),
            )?;
            validate_custody_slot_eligibility(&custody_slots)?;
            validate_deduplication_authority(deduplication_form)?;
            validate_artifact_commitment_scheme(
                expected_artifact_commitment_scheme,
                deduplication_form,
            )?;
            validate_replay_keying_mode(expected_replay_keying_mode, deduplication_form)?;
            let combined_custody =
                collect_combined_custody_slots(&custody_slots, Some(&expected_outcome_form));
            validate_issuance_and_raw_scopes(expected_issuance_scope, &combined_custody)?;
            validate_cross_chain_custody_principals(&combined_custody)?;
            validate_deduplication_principals(deduplication_form, &combined_custody)?;
            validate_settlement_tier(required_minimum_settlement_tier, deduplication_form)?;
            Ok(IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace,
                scope_kind,
                custody_slots,
                expected_outcome_form,
            })
        }
        IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind,
            custodied_input_slots,
            expected_outcome_form,
        } => {
            validate_table_scope_kind(target_table_kind, scope_kind)?;
            validate_custody_count(0, max_custody_slots, custodied_input_slots.len())?;
            validate_custody_count(
                0,
                max_custody_slots,
                count_claim_once_output_slots(&expected_outcome_form),
            )?;
            validate_custody_slot_eligibility(&custodied_input_slots)?;
            let combined_custody = collect_combined_custody_slots(
                &custodied_input_slots,
                Some(&expected_outcome_form),
            );
            validate_cross_chain_custody_principals(&combined_custody)?;
            Ok(IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace,
                scope_kind,
                custodied_input_slots,
                expected_outcome_form,
            })
        }
        IdempotencyStoreOperationSlotForms::RenewStageLease { scope_kind } => {
            validate_table_scope_kind(target_table_kind, scope_kind)?;
            Ok(IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace,
                scope_kind,
            })
        }
        IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind,
            record_version,
            outcome_form,
            observed_fact_kind,
        } => {
            validate_table_scope_kind(target_table_kind, scope_kind)?;
            validate_custody_count(
                0,
                max_custody_slots,
                count_claim_once_output_slots(&outcome_form),
            )?;
            validate_observed_settlement_fact(&outcome_form, observed_fact_kind)?;
            let combined_custody = collect_combined_custody_slots(&[], Some(&outcome_form));
            validate_cross_chain_custody_principals(&combined_custody)?;
            Ok(IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace,
                scope_kind,
                record_version,
                outcome_form,
            })
        }
        IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
            scope_kind,
            claimed_output_slots,
        } => {
            validate_table_scope_kind(target_table_kind, scope_kind)?;
            validate_custody_count(1, max_custody_slots, claimed_output_slots.len())?;
            validate_custody_slot_eligibility(&claimed_output_slots)?;
            validate_cross_chain_custody_principals(&claimed_output_slots)?;
            Ok(IdempotencyStoreOutputForm::SingleUseOutputsClaimed {
                namespace,
                scope_kind,
                claimed_output_slots,
            })
        }
        IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            scope_kind,
            record_version,
            compensable_stage_count,
        } => {
            validate_table_scope_kind(target_table_kind, scope_kind)?;
            validate_saga_stage_ceiling(
                compensable_stage_count,
                params.declaration.max_saga_compensable_stages(),
            )?;
            Ok(IdempotencyStoreOutputForm::SagaRunCheckpointed {
                namespace,
                scope_kind,
                record_version,
                compensable_stage_count,
            })
        }
        IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind,
            max_records,
        } => {
            validate_scan_batch_count(max_records, params.declaration.max_scan_batch_records())?;
            Ok(IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace,
                table_kind,
                max_records,
            })
        }
        IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
            table_kind,
            max_records,
        } => {
            validate_scan_batch_count(max_records, params.declaration.max_scan_batch_records())?;
            Ok(IdempotencyStoreOutputForm::ExpiredRecordsPurged {
                namespace,
                table_kind,
                max_records,
            })
        }
    }
}

const _: AcceptIdempotencyStoreFormsFn = accept_idempotency_store_forms;
