//! Public interface surface and named two-arm return aliases for [`super`].

pub use super::interface_contexts::{
    AlreadyClaimedOutputContext, AlreadyClaimedOutputContextConstructorParams,
    AlreadyClaimedOutputFromSlotParams, DeduplicationConflictProjection,
    DeduplicationDescriptorSummary, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalDetail, KeyPayloadMismatchContext,
    KeyPayloadMismatchContextConstructorParams, KeyPayloadMismatchFromWitnessParams,
    LeaseLapsedContext, LeaseLapsedContextConstructorParams, LeaseLapsedFromWitnessParams,
    LiveLeaseConflictContext, LiveLeaseConflictContextConstructorParams,
    LiveLeaseConflictFromLeaseParams, ReceiptFormRefusalContext,
    ReceiptFormRefusalContextConstructorParams, RecordAlreadySettledContext,
    RecordAlreadySettledContextConstructorParams, RecordAlreadySettledFromRecordParams,
    RecordNotFoundContext, RecordNotFoundContextConstructorParams, RecordNotFoundFromKeyParams,
    RecordNotSettledContext, RecordNotSettledContextConstructorParams,
    RecordNotSettledFromStageLeaseParams, ScopedReceiptFormRefusalParams,
    SettledRecordConflictSource, SupersededFencingTokenContext,
    SupersededFencingTokenContextConstructorParams, SupersededTokenFromWitnessParams,
};
pub use super::interface_error::{
    BoxedMemberError, DynErrorSourceRef, DynSendSyncErrorRef, IdempotencyStoreCause,
    IdempotencyStoreError, IdempotencyStoreErrorConstructorParams,
    IdempotencyStoreErrorInstrumentationView, IdempotencyStoreErrorRejectedError,
    IdempotencyStoreErrorRejectedParams, IdempotencyStoreErrorSplit,
    PostCustodyEmittedOutputRefusalParams, PostCustodyMemberErrorParams,
    PreCustodyMemberErrorParams, PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams,
    RecoveredClaimVoucherSlot, RecoveredDeploymentAllocationSlot, RecoveredIssuanceSecretSlot,
    RecoveredRawWrapperSlot, RecoveredSignedIntentSlot, RecoveredSingleUseInputs,
    RecoveredSingleUseSlotSummary, ReplayedFailureErrorParams,
};
pub use super::interface_identifiers::{
    IdempotencyStoreCauseKind, IdempotencyStoreDisposition, IdempotencyStoreErrorBuildReason,
    IdempotencyStoreErrorDomain, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot, SingleUseOutputCustodyMode,
};

pub(super) type InternalAdmissionReturn<T> = Result<T, IdempotencyStoreErrorBuildReason>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreErrorDomain`].
pub type IdempotencyStoreErrorDomainAdmissionReturn =
    Result<IdempotencyStoreErrorDomain, IdempotencyStoreErrorBuildReason>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreDisposition`].
pub type IdempotencyStoreDispositionAdmissionReturn =
    Result<IdempotencyStoreDisposition, IdempotencyStoreErrorBuildReason>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreSlotKind`].
pub type IdempotencyStoreSlotKindAdmissionReturn =
    Result<IdempotencyStoreSlotKind, IdempotencyStoreErrorBuildReason>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreCauseKind`].
pub type IdempotencyStoreCauseKindAdmissionReturn =
    Result<IdempotencyStoreCauseKind, IdempotencyStoreErrorBuildReason>;

/// Two-arm boundary admission outcome for [`IdempotencyStoreRefusalKind`].
pub type IdempotencyStoreRefusalKindAdmissionReturn =
    Result<IdempotencyStoreRefusalKind, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`ReceiptFormRefusalContext::try_new`].
pub type ReceiptFormRefusalContextReturn =
    Result<ReceiptFormRefusalContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`LiveLeaseConflictContext::try_new`].
pub type LiveLeaseConflictContextReturn =
    Result<LiveLeaseConflictContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`SupersededFencingTokenContext::try_new`].
pub type SupersededFencingTokenContextReturn =
    Result<SupersededFencingTokenContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`LeaseLapsedContext::try_new`].
pub type LeaseLapsedContextReturn = Result<LeaseLapsedContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`KeyPayloadMismatchContext::try_new`].
pub type KeyPayloadMismatchContextReturn =
    Result<KeyPayloadMismatchContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`RecordNotFoundContext::try_new`].
pub type RecordNotFoundContextReturn =
    Result<RecordNotFoundContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`RecordNotSettledContext::try_new`].
pub type RecordNotSettledContextReturn =
    Result<RecordNotSettledContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`RecordAlreadySettledContext::try_new`].
pub type RecordAlreadySettledContextReturn =
    Result<RecordAlreadySettledContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`AlreadyClaimedOutputContext::try_new`].
pub type AlreadyClaimedOutputContextReturn =
    Result<AlreadyClaimedOutputContext, IdempotencyStoreErrorBuildReason>;

/// Two-arm constructor outcome for [`IdempotencyStoreRefusalDetail::try_replayed_failure`].
pub type IdempotencyStoreRefusalDetailReturn =
    Result<IdempotencyStoreRefusalDetail, IdempotencyStoreErrorBuildReason>;

/// Two-arm pre-custody-preserving constructor outcome for [`IdempotencyStoreError::try_new`].
pub type IdempotencyStoreErrorTryNewReturn =
    Result<IdempotencyStoreError, IdempotencyStoreErrorRejectedError>;
