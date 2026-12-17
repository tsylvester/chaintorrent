//! Secret-free pre-run and pre-decode composition refusal enum [`IdempotencyStoreCompositionRefusal`] for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, ObservedSettlementFactKind};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::credential_forms::{IdentityScope, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, LeaseDurationBounds, RetentionBounds,
};

/// Uniquely owned, secret-free pre-run and pre-decode composition refusal emitted by [`super::accept_idempotency_store_forms`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-ACCEPT-ACQUIRE-STAGE-LEASE, BRANCH-MEMORY-ONLY-SECRET-CUSTODY-FORBIDDEN, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// // Contract: accept_idempotency_store_forms admits MemoryOnly SecretWrapperDigest fingerprinting while refusing MemoryOnly durable custody with secret-free Display text.
/// // Arrange: AcquireStageLease fingerprinting a MemoryOnly PieceGroupKey, paired first with empty custody and second with MemoryOnly PieceGroupKey durable custody.
/// // Act: invoke accept_idempotency_store_forms on both payloads and format the refusal via Display.
/// // Assert: fingerprint-only payload returns Ok(StageLeaseOrReplay) while durable custody returns Err(MemoryOnlySecretCustodyForbidden) mentioning "piece_group_key" and "memory_only".
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
/// };
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use idempotency_store_port::acceptance::{
///     IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
///     IdempotencyStoreAcceptancePayload, IdempotencyStoreCompositionRefusal,
///     IdempotencyStoreOperationSlotForms, accept_idempotency_store_forms,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyOutcomeArmForm,
///     IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
///     IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     IdempotencyStorePlanParamsConstructorParams, InputFingerprintSlotForm,
///     LeaseDurationBounds, LeaseDurationBoundsConstructorParams, MAX_LEASE_DURATION_MILLIS,
///     MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams, RetentionBounds,
///     RetentionBoundsConstructorParams, SingleUseCustodySlotForm,
/// };
/// use std::collections::BTreeSet;
///
/// // Arrange
/// let deps = IdempotencyStoreAcceptanceDeps;
/// let declaration = IdempotencyStoreDeclaration::try_new(
///     IdempotencyStoreDeclarationConstructorParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         supported_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
///         supported_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
///         supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
///         lease_duration_bounds: LeaseDurationBounds::try_new(
///             LeaseDurationBoundsConstructorParams {
///                 min_millis: MIN_LEASE_DURATION_MILLIS,
///                 max_millis: MAX_LEASE_DURATION_MILLIS,
///             },
///         )?,
///         retention_bounds: RetentionBounds::try_new(RetentionBoundsConstructorParams {
///             min_millis: MIN_RETENTION_DURATION_MILLIS,
///             max_millis: MAX_RETENTION_DURATION_MILLIS,
///         })?,
///         max_fingerprint_slots: 8,
///         max_single_use_custody_slots: 8,
///         max_saga_compensable_stages: 16,
///         max_scan_batch_records: 128,
///         enforces_at_rest_secret_encryption: true,
///         can_raise_post_admission_failure: true,
///     },
/// )?;
/// let plan_params = IdempotencyStorePlanParams::try_new(
///     IdempotencyStorePlanParamsConstructorParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "stage.delivery.verify".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
///         admitted_operations: BTreeSet::from([IdempotencyStoreOperationKind::AcquireStageLease]),
///     },
/// )?;
/// let params = IdempotencyStoreAcceptanceParams {
///     declaration,
///     plan_params,
/// };
/// let piece_key_form = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: 32,
/// };
/// let outcome_form = IdempotencyOutcomeRecordForm::try_new(
///     IdempotencyOutcomeRecordFormConstructorParams {
///         minimum_record_version: SettlementOutcomeRecordVersion::V1,
///         arm_form: IdempotencyOutcomeArmForm::ObservedSettlement {
///             allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
///         },
///     },
/// )?;
/// let admitted_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     fingerprint_slots: vec![InputFingerprintSlotForm::SecretWrapperDigest {
///         secret_form: piece_key_form,
///     }],
///     custody_slots: Vec::new(),
///     deduplication_form: None,
///     expected_outcome_form: outcome_form.clone(),
///     expected_issuance_scope: None,
///     expected_artifact_commitment_scheme: None,
///     expected_replay_keying_mode: None,
///     required_minimum_settlement_tier: None,
/// };
/// let refused_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     fingerprint_slots: vec![InputFingerprintSlotForm::SecretWrapperDigest {
///         secret_form: piece_key_form,
///     }],
///     custody_slots: vec![SingleUseCustodySlotForm::RawWrapper(
///         SingleUseFormDescriptor::AssetScoped {
///             secret_form: piece_key_form,
///         },
///     )],
///     deduplication_form: None,
///     expected_outcome_form: outcome_form,
///     expected_issuance_scope: None,
///     expected_artifact_commitment_scheme: None,
///     expected_replay_keying_mode: None,
///     required_minimum_settlement_tier: None,
/// };
///
/// // Act
/// let admitted = accept_idempotency_store_forms(
///     &deps,
///     params.clone(),
///     IdempotencyStoreAcceptancePayload {
///         input_form: admitted_slots.to_input_form(),
///         operation_slots: admitted_slots,
///     },
/// )?;
/// let refusal = accept_idempotency_store_forms(
///     &deps,
///     params,
///     IdempotencyStoreAcceptancePayload {
///         input_form: refused_slots.to_input_form(),
///         operation_slots: refused_slots,
///     },
/// )
/// .expect_err("MemoryOnly secret custody must be refused");
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert_eq!(admitted.operation_kind(), IdempotencyStoreOperationKind::AcquireStageLease);
/// assert_eq!(admitted.namespace().as_str(), "stage.delivery.verify");
/// assert_eq!(
///     refusal,
///     IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden {
///         slot_index: 0,
///         material_kind: SecretMaterialKind::PieceGroupKey,
///         custody_class: SecretCustodyClass::MemoryOnly,
///     }
/// );
/// assert!(rendered.contains("piece_group_key"));
/// assert!(rendered.contains("memory_only"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyStoreCompositionRefusal {
    /// Holder plan parameters claim durable table authority unsupported by the selected store member declaration.
    UnsupportedTableForHolder {
        /// Selected durable idempotency-store member identifier.
        member: IdempotencyStoreIdentifier,
        /// Unsupported durable record table kind claimed by the holder.
        table_kind: IdempotencyRecordTableKind,
    },
    /// Holder plan parameters claim store-operation authority unsupported by the selected store member declaration.
    UnsupportedOperationForHolder {
        /// Selected durable idempotency-store member identifier.
        member: IdempotencyStoreIdentifier,
        /// Unsupported store operation kind claimed by the holder.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Holder lease duration lies outside the store member's declared [`LeaseDurationBounds`].
    LeaseDurationOutsideMemberBounds {
        /// Selected durable idempotency-store member identifier.
        member: IdempotencyStoreIdentifier,
        /// Member's declared inclusive lease-duration window in Unix milliseconds.
        bounds: LeaseDurationBounds,
        /// Requested holder lease duration in Unix milliseconds.
        requested_millis: u64,
    },
    /// Holder retention duration lies outside the store member's declared [`RetentionBounds`].
    RetentionDurationOutsideMemberBounds {
        /// Selected durable idempotency-store member identifier.
        member: IdempotencyStoreIdentifier,
        /// Member's declared inclusive retention-duration window in Unix milliseconds.
        bounds: RetentionBounds,
        /// Requested holder retention duration in Unix milliseconds.
        requested_millis: u64,
    },
    /// `input_form.operation_kind()` disagrees with `operation_slots.operation_kind()`.
    OperationFormSlotMismatch {
        /// Operation kind projected from `payload.input_form`.
        input_operation: IdempotencyStoreOperationKind,
        /// Operation kind projected from `payload.operation_slots`.
        slot_operation: IdempotencyStoreOperationKind,
    },
    /// `input_form.target_table_kind()` disagrees with `operation_slots.target_table_kind()`.
    TargetTableSlotMismatch {
        /// Target table kind projected from `payload.input_form`.
        input_table: IdempotencyRecordTableKind,
        /// Target table kind projected from `payload.operation_slots`.
        slot_table: IdempotencyRecordTableKind,
    },
    /// `payload.input_form` diverges from `payload.operation_slots.to_input_form()` despite matching operation and target table.
    InputFormSlotDescriptorMismatch {
        /// Supplied `payload.input_form`.
        input_form: Box<IdempotencyStoreInputForm>,
        /// Projected `payload.operation_slots.to_input_form()`.
        slot_input_form: Box<IdempotencyStoreInputForm>,
    },
    /// Requested store operation lies outside the holder's least-authority `admitted_operations`.
    OperationNotAdmittedForHolder {
        /// Holder-scoped least-authority namespace.
        namespace: IdempotencyNamespace,
        /// Unadmitted store operation kind.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Requested durable record table lies outside the holder's least-authority `admitted_tables`.
    TableNotAdmittedForHolder {
        /// Holder-scoped least-authority namespace.
        namespace: IdempotencyNamespace,
        /// Unadmitted durable record table kind.
        table_kind: IdempotencyRecordTableKind,
    },
    /// Operation key `scope_kind` is rejected by `table_kind.admits_scope_kind(scope_kind)`.
    ScopeKindNotAdmittedByTable {
        /// Target durable record table kind.
        table_kind: IdempotencyRecordTableKind,
        /// Disallowed idempotency key scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// `AcquireStageLease` fingerprint slot count is empty (`0`) or exceeds the member's declared ceiling.
    FingerprintSlotCountOutOfBounds {
        /// Actual fingerprint slot vector length.
        actual_count: usize,
        /// Maximum permitted fingerprint slot count for the member.
        max_count: usize,
    },
    /// `InputFingerprintSlotForm::PublicProductEncoding` byte ceiling is `0` or exceeds `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`.
    PublicFingerprintCeilingOutOfBounds {
        /// Zero-based positional index in `fingerprint_slots`.
        slot_index: usize,
        /// Rejected `declared_max_encoded_bytes` value.
        actual_bytes: usize,
        /// Global public fingerprint byte ceiling (`MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`).
        max_bytes: usize,
    },
    /// `InputFingerprintSlotForm::SecretWrapperDigest` byte length lies outside `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`.
    SecretSlotByteLengthOutOfBounds {
        /// Zero-based positional index in `fingerprint_slots`.
        slot_index: usize,
        /// Rejected closed secret form descriptor.
        secret_form: SecretFormDescriptor,
        /// Minimum allowed secret byte length (`MIN_SECRET_BYTE_LENGTH`).
        min_bytes: usize,
        /// Maximum allowed secret byte length (`MAX_SECRET_BYTE_LENGTH`).
        max_bytes: usize,
    },
    /// `SingleUseFormDescriptor` declared byte length lies outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
    SingleUseSlotByteLengthOutOfBounds {
        /// Zero-based positional index in the offending fingerprint or custody slot vector.
        slot_index: usize,
        /// Rejected closed single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
        /// Minimum allowed single-use byte length (`MIN_SINGLE_USE_BYTE_LENGTH`).
        min_bytes: usize,
        /// Maximum allowed single-use byte length (`MAX_SINGLE_USE_BYTE_LENGTH`).
        max_bytes: usize,
    },
    /// Single-use input, claim-once output, or claimed output custody slot count lies outside `min_count..=max_count`.
    CustodySlotCountOutOfBounds {
        /// Minimum permitted custody slot count (`0` on input/outcome declarations, `1` on `ClaimSingleUseOutputs`).
        min_count: usize,
        /// Maximum permitted custody slot count for the member.
        max_count: usize,
        /// Actual custody slot count.
        actual_count: usize,
    },
    /// `SecretCustodyClass::MemoryOnly` runtime secret attempted to enter durable single-use store custody.
    MemoryOnlySecretCustodyForbidden {
        /// Zero-based positional index in the offending custody slot vector.
        slot_index: usize,
        /// Forbidden memory-only secret material classification.
        material_kind: SecretMaterialKind,
        /// Rejected custody classification (`SecretCustodyClass::MemoryOnly`).
        custody_class: SecretCustodyClass,
    },
    /// `ServiceDeduplicationForm::KeyRotationCounter` names a signature scheme lacking post-quantum rotation authority.
    NonAuthoritativeRotationDeduplicationScheme {
        /// Rejected non-authoritative signature scheme identifier.
        signer_scheme: SignatureSchemeId,
        /// Declared post-quantum key-commitment form descriptor.
        pq_commitment_form: PqKeyCommitmentFormDescriptor,
    },
    /// `expected_artifact_commitment_scheme` disagrees with `deduplication_form`.
    ArtifactCommitmentSchemeMismatch {
        /// Expected artifact Merkle commitment scheme identifier.
        expected_scheme: CommitmentSchemeId,
        /// Actual Merkle commitment scheme carried on `deduplication_form`, or `None` when non-Merkle.
        actual_scheme: Option<CommitmentSchemeId>,
    },
    /// `expected_replay_keying_mode` disagrees with the replay-keying mode projected from `deduplication_form`.
    DeduplicationReplayKeyingModeMismatch {
        /// Expected explicit replay-keying mode identifier.
        expected_mode: ReplayKeyingModeIdentifier,
        /// Projected replay-keying mode from `deduplication_form`, or `None` when non-counter-backed.
        actual_mode: Option<ReplayKeyingModeIdentifier>,
    },
    /// Custodied `IssuanceSecretFormDescriptor` disagrees with `expected_issuance_scope`.
    IssuanceCustodyIdentityScopeMismatch {
        /// Zero-based index across the combined input and claim-once output custody sequence.
        slot_index: usize,
        /// Expected credential-KEM identity scope (`Asset` or `Entitlement`).
        expected_scope: IdentityScope,
        /// Offending issuance-secret form descriptor.
        actual_form: IssuanceSecretFormDescriptor,
    },
    /// Scoped secret `SingleUseCustodySlotForm::RawWrapper` disagrees with `expected_issuance_scope.to_single_use_scope()`.
    RawCustodySingleUseScopeMismatch {
        /// Zero-based index across the combined input and claim-once output custody sequence.
        slot_index: usize,
        /// Expected `SingleUseScope` projected from `expected_issuance_scope`.
        expected_scope: SingleUseScope,
        /// Offending non-unscoped secret `SingleUseScope`.
        actual_scope: SingleUseScope,
    },
    /// Later chain-bound single-use intent or voucher slot disagrees with the initial chain-bound slot's `PrincipalIdFormDescriptor`.
    CrossChainCustodyPrincipalMismatch {
        /// Zero-based index of the first chain-bound slot in the combined custody sequence.
        first_slot_index: usize,
        /// Principal form descriptor established by `first_slot_index`.
        first_principal_form: PrincipalIdFormDescriptor,
        /// Zero-based index of the conflicting later chain-bound slot (`first_slot_index < offending_slot_index`).
        offending_slot_index: usize,
        /// Conflicting principal form descriptor at `offending_slot_index`.
        offending_principal_form: PrincipalIdFormDescriptor,
    },
    /// Chain-bound custodied intent or voucher principal width disagrees with `deduplication_form`.
    DeduplicationPrincipalFormMismatch {
        /// Zero-based index across the combined custody sequence.
        slot_index: usize,
        /// Principal form descriptor of the custodied intent or voucher slot.
        custody_principal_form: PrincipalIdFormDescriptor,
        /// Principal form descriptor declared by `ChainIntentNonce` or `KeyRotationCounter`.
        deduplication_principal_form: PrincipalIdFormDescriptor,
        /// `CAIP-2` chain namespace when the offending slot is `SignedIntent`, or `None` on `ClaimVoucher`.
        caip2_namespace: Option<Caip2ChainNamespace>,
    },
    /// Registry deployment deduplication is absent or declares a finality tier weaker than `required_minimum_tier`.
    DeploymentSettlementTierInsufficient {
        /// Declared `DeploymentIdFormDescriptor` (`CanonicalBytes64` when non-registry deduplication is supplied).
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Required minimum settlement finality tier.
        required_minimum_tier: SettlementTierIdentifier,
        /// Declared minimum settlement finality tier on `RegistryDeploymentAllocation`, or `None` otherwise.
        declared_minimum_tier: Option<SettlementTierIdentifier>,
    },
    /// `SettleStageOutcome` `observed_fact_kind` disagrees with `outcome_form.arm_form()`.
    ObservedSettlementFactDisallowed {
        /// Allowed `ObservedSettlementFactKind` constraint (`None` on `OutputProducts` or unconstrained `ObservedSettlement`).
        allowed_fact_kind: Option<ObservedSettlementFactKind>,
        /// Supplied `observed_fact_kind` on `SettleStageOutcome`.
        actual_fact_kind: Option<ObservedSettlementFactKind>,
    },
    /// `CheckpointSagaRun` `compensable_stage_count` exceeds the store member's declared compensable-stage ceiling.
    SagaStageCountExceedsMemberCeiling {
        /// Requested compensable stage count.
        actual_stages: u16,
        /// Member's declared compensable stage ceiling within `MAX_SAGA_STAGE_PROGRESS_ENTRIES`.
        max_stages: u16,
    },
    /// `ListLapsedRecords` or `PurgeExpiredRecords` `max_records` is `0` or exceeds the member's scan ceiling.
    ScanBatchCountOutOfBounds {
        /// Requested scan batch count.
        actual_records: u16,
        /// Member's declared scan batch ceiling within `MAX_SCAN_BATCH_RECORDS`.
        max_records: u16,
    },
}
