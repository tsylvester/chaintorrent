//! Validated protocol-level refusal context types, form-descriptor-only deduplication projections, and [`IdempotencyStoreRefusalDetail`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, InputFingerprint, OutputSlotCustodyMode,
    SettlementOutcomeKind, StageIdempotencyKey,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    InFlightRecordLease, InFlightStageLease, LapsedRecordLease, NamespacedRecordKey,
    NamespacedStageKey, NonCurrentFencingWitness, ObservedSettlementOutcomeRecord,
    SagaRunProgressRecord, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    StagePayloadMismatchWitness,
};

use super::interface_identifiers::{
    IdempotencyStoreSlotKind, OperationScopedReceiptSlot, SingleUseOutputCustodyMode,
};

/// Infallible constructor parameters for [`ReceiptFormRefusalContext::from_scoped_slot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedReceiptFormRefusalParams {
    /// Operation-scoped receipt slot guaranteed by type to satisfy [`IdempotencyStoreSlotKind::admits_operation`].
    pub target: OperationScopedReceiptSlot,
    /// Optional upstream [`IdempotencyStoreDeclarationError`] preserved intact.
    pub declaration_error: Option<IdempotencyStoreDeclarationError>,
}

/// Fallible constructor parameters for [`ReceiptFormRefusalContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptFormRefusalContextConstructorParams {
    /// Store operation kind rejecting `rejected_slot`.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Store slot checked against [`IdempotencyStoreSlotKind::admits_operation`].
    pub rejected_slot: IdempotencyStoreSlotKind,
    /// Optional upstream [`IdempotencyStoreDeclarationError`] preserved intact.
    pub declaration_error: Option<IdempotencyStoreDeclarationError>,
}

/// Validated pre-invoke or post-invoke receipt/form conformance refusal context.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT, BRANCH-RECEIPT-REFUSAL-SLOT-INAPPLICABLE
/// // Contract: ReceiptFormRefusalContext::from_scoped_slot constructs operation-aligned contexts totally while try_new refuses cross-operation slot attribution.
/// // Arrange: OperationScopedReceiptSlot::SagaProgressCheckpoint and inapplicable (PurgeExpiredRecords, SingleUseCustodyBatch) constructor params.
/// // Act: construct via from_scoped_slot and attempt try_new on the inapplicable pair.
/// // Assert: from_scoped_slot binds (CheckpointSagaRun, SagaProgressCheckpoint) and try_new returns Err(SlotNotApplicableToOperation).
/// use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
/// use idempotency_store_port::error::{
///     IdempotencyStoreErrorBuildReason, IdempotencyStoreSlotKind, OperationScopedReceiptSlot,
///     ReceiptFormRefusalContext, ReceiptFormRefusalContextConstructorParams,
///     ScopedReceiptFormRefusalParams,
/// };
///
/// // Arrange
/// let scoped_params = ScopedReceiptFormRefusalParams {
///     target: OperationScopedReceiptSlot::SagaProgressCheckpoint,
///     declaration_error: None,
/// };
/// let invalid_params = ReceiptFormRefusalContextConstructorParams {
///     operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
///     rejected_slot: IdempotencyStoreSlotKind::SingleUseCustodyBatch,
///     declaration_error: None,
/// };
///
/// // Act
/// let context = ReceiptFormRefusalContext::from_scoped_slot(scoped_params);
/// let rejected = ReceiptFormRefusalContext::try_new(invalid_params);
///
/// // Assert
/// assert_eq!(context.operation_kind(), IdempotencyStoreOperationKind::CheckpointSagaRun);
/// assert_eq!(context.rejected_slot(), IdempotencyStoreSlotKind::SagaProgressCheckpoint);
/// assert_eq!(
///     rejected,
///     Err(IdempotencyStoreErrorBuildReason::SlotNotApplicableToOperation {
///         operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
///         rejected_slot: IdempotencyStoreSlotKind::SingleUseCustodyBatch,
///     })
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptFormRefusalContext {
    pub(super) operation_kind: IdempotencyStoreOperationKind,
    pub(super) rejected_slot: IdempotencyStoreSlotKind,
    pub(super) declaration_error: Option<IdempotencyStoreDeclarationError>,
}

/// Infallible constructor parameters for [`LiveLeaseConflictContext::from_in_flight_lease`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveLeaseConflictFromLeaseParams {
    /// Validated [`InFlightRecordLease`] witness owning the active unexpired lease.
    pub lease: InFlightRecordLease,
}

/// Fallible constructor parameters for [`LiveLeaseConflictContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveLeaseConflictContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the active record.
    pub namespace: IdempotencyNamespace,
    /// Durable table kind checked against `stage_key.scope_kind()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Candidate [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Active monotonic [`FencingToken`] currently holding the lease.
    pub active_fencing_token: FencingToken,
    /// Active lease expiry deadline in Unix milliseconds (`> stage_key.issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
}

/// Validated live-lease conflict refusal context when an unexpired in-flight lease already guards the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveLeaseConflictContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) table_kind: IdempotencyRecordTableKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
}

/// Infallible constructor parameters for [`SupersededFencingTokenContext::from_non_current_witness`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SupersededTokenFromWitnessParams {
    /// Validated [`NonCurrentFencingWitness`] proving `presented_token` is `Superseded` or `AheadOfGrant`.
    pub witness: NonCurrentFencingWitness,
}

/// Fallible constructor parameters for [`SupersededFencingTokenContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupersededFencingTokenContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the fenced record.
    pub namespace: IdempotencyNamespace,
    /// Durable table kind checked against `stage_key.scope_kind()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Candidate [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Non-current [`FencingToken`] presented by the caller.
    pub presented_token: FencingToken,
    /// Store's authoritative active [`FencingToken`] grant.
    pub current_grant: FencingToken,
}

/// Validated fencing-token rejection context recording `Superseded` or `AheadOfGrant` comparison against `current_grant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupersededFencingTokenContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) table_kind: IdempotencyRecordTableKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) presented_token: FencingToken,
    pub(super) current_grant: FencingToken,
    pub(super) comparison: FencingTokenComparison,
}

/// Infallible constructor parameters for [`LeaseLapsedContext::from_lapsed_lease`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseLapsedFromWitnessParams {
    /// Validated [`LapsedRecordLease`] witness proving the lease deadline elapsed at or before observation.
    pub lapsed_lease: LapsedRecordLease,
}

/// Fallible constructor parameters for [`LeaseLapsedContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseLapsedContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the lapsed record.
    pub namespace: IdempotencyNamespace,
    /// Durable table kind checked against `stage_key.scope_kind()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Candidate [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Lapsed [`FencingToken`] held prior to expiry.
    pub lapsed_fencing_token: FencingToken,
    /// Lease expiry deadline in Unix milliseconds (`> stage_key.issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
    /// Observation timestamp in Unix milliseconds (`>= lease_expires_at_unix_millis`).
    pub observed_at_unix_millis: u64,
}

/// Validated lapsed-lease refusal context when an operation requiring an active lease observes an expired deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseLapsedContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) table_kind: IdempotencyRecordTableKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) lapsed_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) observed_at_unix_millis: u64,
}

/// Form-descriptor-only projection of a [`ServiceDeduplicationIdentity`] exposing zero raw principal bytes or host resource labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeduplicationDescriptorSummary {
    /// Closed external-service deduplication form descriptor.
    pub deduplication_form: ServiceDeduplicationForm,
    /// Explicit replay-keying mode when nonce/counter-backed (`ChainIntent`, `ClaimVoucher`, `KeyRotation`).
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// `CAIP-2` chain namespace when chain-scoped (`ChainIntent`, `ClaimVoucher`).
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Acting principal width descriptor (`ChainIntent`, `KeyRotation`).
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Deployment identifier form descriptor (`RegistryDeployment`).
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Minimum settlement finality tier (`RegistryDeployment`).
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    /// Post-quantum key-commitment form descriptor (`KeyRotation`).
    pub pq_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Authorizing rotation signature scheme (`KeyRotation`).
    pub rotation_signer_scheme: Option<SignatureSchemeId>,
    /// Verified-streaming Merkle commitment scheme (`MerkleArtifact`).
    pub commitment_scheme: Option<CommitmentSchemeId>,
}

/// Form-descriptor-only recorded-vs-presented deduplication conflict summary projected from [`KeyPayloadMismatchContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeduplicationConflictProjection {
    /// Descriptor summary of the recorded stage deduplication identity, if present.
    pub recorded: Option<DeduplicationDescriptorSummary>,
    /// Descriptor summary of the presented retry deduplication identity, if present.
    pub presented: Option<DeduplicationDescriptorSummary>,
}

/// Infallible constructor parameters for [`KeyPayloadMismatchContext::from_mismatch_witness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPayloadMismatchFromWitnessParams {
    /// Validated [`StagePayloadMismatchWitness`] proving fingerprint or deduplication divergence.
    pub witness: StagePayloadMismatchWitness,
}

/// Fallible constructor parameters for [`KeyPayloadMismatchContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPayloadMismatchContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the stage record.
    pub namespace: IdempotencyNamespace,
    /// Candidate [`StageIdempotencyKey`] checked against `StageLeasesAndOutcomes`.
    pub stage_key: StageIdempotencyKey,
    /// Recorded stage [`InputFingerprint`].
    pub recorded_fingerprint: InputFingerprint,
    /// Presented retry [`InputFingerprint`].
    pub presented_fingerprint: InputFingerprint,
    /// Recorded optional [`ServiceDeduplicationIdentity`].
    pub recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    /// Presented retry optional [`ServiceDeduplicationIdentity`].
    pub presented_deduplication: Option<ServiceDeduplicationIdentity>,
}

/// Validated key-payload mismatch refusal context when a retry under an existing stage key diverges on fingerprint or deduplication identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPayloadMismatchContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) presented_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) presented_deduplication: Option<ServiceDeduplicationIdentity>,
}

/// Infallible constructor parameters for [`RecordNotFoundContext::from_record_key`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordNotFoundFromKeyParams {
    /// Validated table-partitioned [`NamespacedRecordKey`] that was absent from durable storage.
    pub record_key: NamespacedRecordKey,
}

/// Fallible constructor parameters for [`RecordNotFoundContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordNotFoundContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`].
    pub namespace: IdempotencyNamespace,
    /// Durable table kind checked against `stage_key.scope_kind()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Absent [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
}

/// Validated record-not-found refusal context when a resume, renewal, settlement, or claim targets an absent key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordNotFoundContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) table_kind: IdempotencyRecordTableKind,
    pub(super) stage_key: StageIdempotencyKey,
}

/// Infallible constructor parameters for [`RecordNotSettledContext::from_in_flight_stage`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordNotSettledFromStageLeaseParams {
    /// Validated unsettled [`InFlightStageLease`] witness encountered when a settled outcome was required.
    pub lease: InFlightStageLease,
}

/// Fallible constructor parameters for [`RecordNotSettledContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordNotSettledContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`].
    pub namespace: IdempotencyNamespace,
    /// Candidate [`StageIdempotencyKey`] checked against `StageLeasesAndOutcomes`.
    pub stage_key: StageIdempotencyKey,
    /// Current authoritative [`FencingToken`] grant on the unsettled stage record.
    pub current_grant: FencingToken,
    /// Unsettled lease expiry deadline in Unix milliseconds (`> stage_key.issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
}

/// Validated record-not-settled refusal context when `ClaimSingleUseOutputs` encounters an unsettled stage lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordNotSettledContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) current_grant: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
}

/// Closed table-aligned settled record witness consumed infallibly by [`RecordAlreadySettledContext::from_settled_record`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettledRecordConflictSource {
    /// Settled stage outcome record in [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    StageOutcome(Box<IdempotencyOutcomeRecord>),
    /// Settled run-level saga progress record in [`IdempotencyRecordTableKind::SagaRuns`].
    SagaRun(Box<SagaRunProgressRecord>),
}

/// Infallible constructor parameters for [`RecordAlreadySettledContext::from_settled_record`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordAlreadySettledFromRecordParams {
    /// Settled stage or saga record witness rejecting an unsettled-only operation.
    pub source: SettledRecordConflictSource,
}

/// Fallible constructor parameters for [`RecordAlreadySettledContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordAlreadySettledContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`].
    pub namespace: IdempotencyNamespace,
    /// Durable table kind checked against `stage_key.scope_kind()` and `outcome_kind.is_some()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Settled [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which the record settled.
    pub settled_fencing_token: FencingToken,
    /// Settlement or terminal checkpoint timestamp in Unix milliseconds (`>= stage_key.issued_at_unix_millis()`).
    pub settled_at_unix_millis: u64,
    /// Required `Some(_)` on `StageLeasesAndOutcomes` and `None` on `SagaRuns`.
    pub outcome_kind: Option<SettlementOutcomeKind>,
}

/// Validated record-already-settled refusal context when renewal, settlement, or reclamation targets a settled record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordAlreadySettledContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) table_kind: IdempotencyRecordTableKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) settled_fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
    pub(super) outcome_kind: Option<SettlementOutcomeKind>,
}

/// Infallible constructor parameters for [`AlreadyClaimedOutputContext::from_claimed_slot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlreadyClaimedOutputFromSlotParams {
    /// Validated narrowed [`NamespacedStageKey`] owning the settled stage record.
    pub stage_key: NamespacedStageKey,
    /// Zero-based settled output slot index that was already claimed and erased.
    pub slot_index: u16,
    /// Single-use claim-once custody mode (`PublicClaimOnce` or `EncryptedClaimOnce`).
    pub custody_mode: SingleUseOutputCustodyMode,
}

/// Fallible constructor parameters for [`AlreadyClaimedOutputContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlreadyClaimedOutputContextConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`].
    pub namespace: IdempotencyNamespace,
    /// Candidate [`StageIdempotencyKey`] checked against `StageLeasesAndOutcomes`.
    pub stage_key: StageIdempotencyKey,
    /// Zero-based settled output slot index.
    pub slot_index: u16,
    /// Output slot custody mode (`custody_mode.is_single_use()` must hold).
    pub custody_mode: OutputSlotCustodyMode,
}

/// Validated claim-once refusal context when a single-use settled output slot has already been claimed and erased.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlreadyClaimedOutputContext {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) slot_index: u16,
    pub(super) custody_mode: OutputSlotCustodyMode,
}

/// Closed pre-custody non-receipt, non-replay refusal union consumed totally by [`super::IdempotencyStoreError::from_pre_custody_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyStorePreCustodyRefusal {
    /// Requested store member identifier is not selected in the active wiring.
    UnselectedIdentifier {
        /// Unselected store adapter member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Active unexpired in-flight lease already guards the target record.
    LiveLeaseConflict(Box<LiveLeaseConflictContext>),
    /// Presented fencing token does not match the store's authoritative active grant.
    SupersededFencingToken(Box<SupersededFencingTokenContext>),
    /// In-flight lease deadline elapsed at or before observation without renewal.
    LeaseLapsed(Box<LeaseLapsedContext>),
    /// Retry under an existing stage key diverged on input fingerprint or deduplication identity.
    KeyPayloadMismatch(Box<KeyPayloadMismatchContext>),
    /// Target namespaced record does not exist in durable storage.
    RecordNotFound(Box<RecordNotFoundContext>),
    /// Operation requiring a settled record encountered an unsettled in-flight stage lease.
    RecordNotSettled(Box<RecordNotSettledContext>),
    /// Unsettled-only operation encountered an already-settled stage or saga record.
    RecordAlreadySettled(Box<RecordAlreadySettledContext>),
    /// Single-use claim-once settled output slot was already claimed and erased.
    AlreadyClaimedSingleUseOutput(Box<AlreadyClaimedOutputContext>),
}

/// Closed protocol-level family refusal detail carried by [`super::IdempotencyStoreCause::RefusalDetail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyStoreRefusalDetail {
    /// Pre-invoke or post-invoke receipt/form conformance refusal.
    ReceiptFormRefusal(Box<ReceiptFormRefusalContext>),
    /// Requested store member identifier is not selected in the active wiring.
    UnselectedIdentifier {
        /// Unselected store adapter member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Active unexpired in-flight lease already guards the target record.
    LiveLeaseConflict(Box<LiveLeaseConflictContext>),
    /// Presented fencing token does not match the store's authoritative active grant.
    SupersededFencingToken(Box<SupersededFencingTokenContext>),
    /// In-flight lease deadline elapsed at or before observation without renewal.
    LeaseLapsed(Box<LeaseLapsedContext>),
    /// Retry under an existing stage key diverged on input fingerprint or deduplication identity.
    KeyPayloadMismatch(Box<KeyPayloadMismatchContext>),
    /// Target namespaced record does not exist in durable storage.
    RecordNotFound(Box<RecordNotFoundContext>),
    /// Operation requiring a settled record encountered an unsettled in-flight stage lease.
    RecordNotSettled(Box<RecordNotSettledContext>),
    /// Unsettled-only operation encountered an already-settled stage or saga record.
    RecordAlreadySettled(Box<RecordAlreadySettledContext>),
    /// Single-use claim-once settled output slot was already claimed and erased.
    AlreadyClaimedSingleUseOutput(Box<AlreadyClaimedOutputContext>),
    /// Replay of a data-only observed outside-service settlement record with zero stored errors.
    ReplayedFailure(Box<ObservedSettlementOutcomeRecord>),
}
