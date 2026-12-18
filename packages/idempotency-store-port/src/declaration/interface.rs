//! Public interface surface and named two-arm return aliases for [`super`].

pub use super::interface_error::IdempotencyStoreDeclarationError;
pub use super::interface_identifiers::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
    IdempotencyStoreDomain, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    LeaseDurationBounds, LeaseDurationBoundsConstructorParams,
    MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, MAX_INPUT_FINGERPRINT_SLOTS, MAX_LEASE_DURATION_MILLIS,
    MAX_LOCAL_DEDUPLICATION_LABEL_BYTES, MAX_NAMESPACE_BYTE_LENGTH, MAX_RETENTION_DURATION_MILLIS,
    MAX_SAGA_STAGE_PROGRESS_ENTRIES, MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS,
    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, MIN_LEASE_DURATION_MILLIS,
    MIN_LOCAL_DEDUPLICATION_LABEL_BYTES, MIN_NAMESPACE_BYTE_LENGTH, MIN_RETENTION_DURATION_MILLIS,
    RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams, RetentionBounds,
    RetentionBoundsConstructorParams, SagaEscalationState, SagaRunLifecycleState,
    SagaStageProgressState,
};
pub use super::interface_keys_and_leases::{
    ClassifiedFencingCheck, ClassifiedNamespacedKey, ClassifiedSagaLease, ClassifiedStageLease,
    FencingCheckFromRecordKeyParams, InFlightRecordLease, InFlightRecordLeaseConstructorParams,
    InFlightSagaLease, InFlightSagaLeaseConstructorParams, InFlightStageLease,
    InFlightStageLeaseConstructorParams, LapsedRecordLease, LapsedRecordLeaseConstructorParams,
    LapsedSagaLease, LapsedSagaLeaseConstructorParams, LapsedStageLease,
    LapsedStageLeaseConstructorParams, NamespacedExecutionStageKeyParams, NamespacedFencingCheck,
    NamespacedFencingCheckConstructorParams, NamespacedRecordKey,
    NamespacedRecordKeyConstructorParams, NamespacedRecordKeyParts, NamespacedRecordKeyPartsParams,
    NamespacedSagaRunKey, NamespacedSagaRunKeyConstructorParams, NamespacedStageKey,
    NamespacedStageKeyConstructorParams, NonCurrentFencingWitness,
    NonCurrentFencingWitnessConstructorParams, ObserveSagaLeaseParams, ObserveStageLeaseParams,
    ObservedSagaLease, ObservedSagaLeaseConstructorParams, ObservedStageLease,
    ObservedStageLeaseConstructorParams, SagaLeaseGrantParams, StageLeaseGrantParams,
};
pub use super::interface_narrowing_and_plan::{
    ClassifiedOutcomeRecord, DerivedTablePlanParams, FencedSagaEscalationParams,
    InitialSagaRunProgressParams, MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordConstructorParams,
    ReclaimedSagaRunParams, SagaOperatorAlertState, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, ValidSagaLifecycleAndEscalation,
};
pub use super::interface_records_and_error::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyStoreDeclaration, IdempotencyStoreDeclarationConstructorParams,
    IdempotencyStoreInputForm, IdempotencyStoreOutputForm, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, SagaRunProgressRecord,
    SagaRunProgressRecordConstructorParams, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams,
};
pub use super::interface_slots_and_dedup::{
    ClassifiedStagePayload, CustodyEligibleProtocolProduct, CustodyStorageEnvelope,
    EncryptedCustodySlotRecord, EncryptedCustodySlotRecordConstructorParams,
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    ProtocolProductCustodySlotParams, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleSlotInputFingerprintParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodySlotRejectedError, SingleUseCustodyValue, StagePayloadComparison,
    StagePayloadComparisonConstructorParams, StagePayloadFromStageKeyParams,
    StagePayloadMismatchWitness, StagePayloadMismatchWitnessConstructorParams,
    ValidatedDeduplicationIdentityParams, ValidatedDeduplicationProduct,
};

pub(super) type InternalAdmissionReturn<T> = Result<T, IdempotencyStoreDeclarationError>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreDomain`].
pub type IdempotencyStoreDomainAdmissionReturn =
    Result<IdempotencyStoreDomain, IdempotencyStoreDeclarationError>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreIdentifier`].
pub type IdempotencyStoreIdentifierAdmissionReturn =
    Result<IdempotencyStoreIdentifier, IdempotencyStoreDeclarationError>;

/// Two-arm boundary admission outcome for [`IdempotencyRecordTableKind`].
pub type IdempotencyRecordTableKindAdmissionReturn =
    Result<IdempotencyRecordTableKind, IdempotencyStoreDeclarationError>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreOperationKind`].
pub type IdempotencyStoreOperationKindAdmissionReturn =
    Result<IdempotencyStoreOperationKind, IdempotencyStoreDeclarationError>;

/// Two-arm boundary admission outcome for [`SagaStageProgressState`].
pub type SagaStageProgressStateAdmissionReturn =
    Result<SagaStageProgressState, IdempotencyStoreDeclarationError>;

/// Two-arm boundary admission outcome for [`SagaRunLifecycleState`].
pub type SagaRunLifecycleStateAdmissionReturn =
    Result<SagaRunLifecycleState, IdempotencyStoreDeclarationError>;

/// Two-arm boundary admission outcome for [`SagaEscalationState`].
pub type SagaEscalationStateAdmissionReturn =
    Result<SagaEscalationState, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`IdempotencyNamespace::try_new`].
pub type IdempotencyNamespaceReturn =
    Result<IdempotencyNamespace, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`LeaseDurationBounds::try_new`].
pub type LeaseDurationBoundsReturn = Result<LeaseDurationBounds, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`RetentionBounds::try_new`].
pub type RetentionBoundsReturn = Result<RetentionBounds, IdempotencyStoreDeclarationError>;

/// Two-arm constructor and bounds-validation outcome for [`RetentionAndLeasePolicy`].
pub type RetentionAndLeasePolicyReturn =
    Result<RetentionAndLeasePolicy, IdempotencyStoreDeclarationError>;

/// Two-arm checked Unix-millisecond deadline outcome for [`RetentionAndLeasePolicy`].
pub type TimestampDeadlineReturn = Result<u64, IdempotencyStoreDeclarationError>;

/// Two-arm validation outcome for [`InputFingerprintSlotForm::validate_bounds`].
pub type FingerprintSlotFormValidationReturn =
    Result<InputFingerprintSlotForm, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`InputFingerprintSlot::try_new`].
pub type InputFingerprintSlotReturn =
    Result<InputFingerprintSlot, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`InputFingerprintRecord::try_new`].
pub type InputFingerprintRecordReturn =
    Result<InputFingerprintRecord, IdempotencyStoreDeclarationError>;

/// Two-arm custody-eligibility validation outcome for [`SingleUseCustodySlotForm::validate_custody_eligibility`].
pub type CustodySlotFormValidationReturn =
    Result<SingleUseCustodySlotForm, IdempotencyStoreDeclarationError>;

/// Two-arm pre-custody constructor outcome for [`SingleUseCustodySlot::try_new`].
pub type SingleUseCustodySlotReturn =
    Result<SingleUseCustodySlot, SingleUseCustodySlotRejectedError>;

/// Two-arm constructor outcome for [`EncryptedCustodySlotRecord::try_new`].
pub type EncryptedCustodySlotRecordReturn =
    Result<EncryptedCustodySlotRecord, IdempotencyStoreDeclarationError>;

/// Two-arm rotation-authority validation outcome for [`ServiceDeduplicationForm::validate_authority`].
pub type DeduplicationFormValidationReturn =
    Result<ServiceDeduplicationForm, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`ServiceDeduplicationIdentity::try_new`].
pub type ServiceDeduplicationIdentityReturn =
    Result<ServiceDeduplicationIdentity, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`OutcomeOutputSlotDeclaration::try_new`].
pub type OutcomeOutputSlotDeclarationReturn =
    Result<OutcomeOutputSlotDeclaration, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`IdempotencyOutcomeRecordForm::try_new`].
pub type IdempotencyOutcomeRecordFormReturn =
    Result<IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`IdempotencyOutcomeRecord::try_new`].
pub type IdempotencyOutcomeRecordReturn =
    Result<IdempotencyOutcomeRecord, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`SagaStageProgressEntry::try_new`].
pub type SagaStageProgressEntryReturn =
    Result<SagaStageProgressEntry, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`SagaRunProgressRecord::try_new`].
pub type SagaRunProgressRecordReturn =
    Result<SagaRunProgressRecord, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`IdempotencyStorePlanParams::try_new`].
pub type IdempotencyStorePlanParamsReturn =
    Result<IdempotencyStorePlanParams, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`IdempotencyStoreDeclaration::try_new`].
pub type IdempotencyStoreDeclarationReturn =
    Result<IdempotencyStoreDeclaration, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`NamespacedRecordKey::try_new`].
pub type NamespacedRecordKeyReturn = Result<NamespacedRecordKey, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`NamespacedStageKey::try_new`].
pub type NamespacedStageKeyReturn = Result<NamespacedStageKey, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`NamespacedSagaRunKey::try_new`].
pub type NamespacedSagaRunKeyReturn =
    Result<NamespacedSagaRunKey, IdempotencyStoreDeclarationError>;

/// Two-arm constructor and lease-grant outcome for [`InFlightStageLease`].
pub type InFlightStageLeaseReturn = Result<InFlightStageLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor and lease-grant outcome for [`InFlightSagaLease`].
pub type InFlightSagaLeaseReturn = Result<InFlightSagaLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`InFlightRecordLease::try_new`].
pub type InFlightRecordLeaseReturn = Result<InFlightRecordLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`ObservedStageLease::try_new`].
pub type ObservedStageLeaseReturn = Result<ObservedStageLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`ObservedSagaLease::try_new`].
pub type ObservedSagaLeaseReturn = Result<ObservedSagaLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`LapsedStageLease::try_new`].
pub type LapsedStageLeaseReturn = Result<LapsedStageLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`LapsedSagaLease::try_new`].
pub type LapsedSagaLeaseReturn = Result<LapsedSagaLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`LapsedRecordLease::try_new`].
pub type LapsedRecordLeaseReturn = Result<LapsedRecordLease, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`NamespacedFencingCheck::try_new`].
pub type NamespacedFencingCheckReturn =
    Result<NamespacedFencingCheck, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`NonCurrentFencingWitness::try_new`].
pub type NonCurrentFencingWitnessReturn =
    Result<NonCurrentFencingWitness, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`StagePayloadComparison::try_new`].
pub type StagePayloadComparisonReturn =
    Result<StagePayloadComparison, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`StagePayloadMismatchWitness::try_new`].
pub type StagePayloadMismatchWitnessReturn =
    Result<StagePayloadMismatchWitness, IdempotencyStoreDeclarationError>;

/// Two-arm constructor outcome for [`ObservedSettlementOutcomeRecord::try_new`].
pub type ObservedSettlementOutcomeRecordReturn =
    Result<ObservedSettlementOutcomeRecord, IdempotencyStoreDeclarationError>;
