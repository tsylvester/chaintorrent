//! Run-level `saga_runs` checkpoint, bounded lapsed-record discovery, bounded retention purge, and closed boundary input/output envelopes for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOutputForm, SagaRunProgressRecord,
    ServiceDeduplicationForm,
};
use crate::error::{DeduplicationDescriptorSummary, RecoveredSingleUseSlotSummary};

use super::interface_stage::{
    AcquireStageLeaseRequest, ClaimSingleUseOutputsRequest, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, SettleStageOutcomeRequest, SingleUseOutputsClaimedResponse,
    StageLeaseOrReplayResponse, StageLeaseRenewedResponse, StageOutcomeSettledResponse,
    StageResumedOrReplayResponse,
};

/// Closed run-level `saga_runs` checkpoint transition making stale caller-supplied progress records during key-only `ReclaimLapsed` reclamation unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SagaCheckpointTransition {
    /// Initial run-level `saga_runs` checkpoint grant issuing `FencingToken::initial()`.
    InitialGrant(Box<SagaRunProgressRecord>),
    /// Authoritative current-token checkpoint update advancing stage progress, compensation, finalization, or escalation state.
    FencedUpdate(Box<SagaRunProgressRecord>),
    /// Key-only lapsed saga lease reclamation advancing `FencingToken` monotonically from persisted store state.
    ReclaimLapsed {
        /// Top-level `SagaRun` [`StageIdempotencyKey`] identifying the lapsed unsettled saga record.
        run_key: StageIdempotencyKey,
    },
}

/// Run-level `saga_runs` durable checkpoint request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSagaRunRequest {
    /// Closed initial-grant, fenced-update, or key-only lapsed-reclamation transition.
    pub transition: SagaCheckpointTransition,
}

/// Boundary response emitted by `CheckpointSagaRun`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaRunCheckpointedResponse {
    /// Emitted [`IdempotencyStoreOutputForm::SagaRunCheckpointed`] descriptor bound to the holder's namespace.
    pub output_form: IdempotencyStoreOutputForm,
    /// Persisted run-level [`SagaRunProgressRecord`] under the authoritative fencing token.
    pub progress_record: SagaRunProgressRecord,
    /// Authoritative [`FencingToken`] governing the persisted saga run record.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded on `ReclaimLapsed`, or `None` on `InitialGrant` and `FencedUpdate`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Active lease expiry deadline in Unix milliseconds while unsettled, or `None` once terminal (`Completed` or `CompensatedAborted`).
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Durable retention expiry deadline in Unix milliseconds once terminal (`Completed` or `CompensatedAborted`), or `None` while unsettled.
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Closed-descriptor filter scoping lapsed-lease discovery queries without text predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LapsedRecordFilter {
    /// Optional exact [`ServiceDeduplicationForm`] constraint.
    pub deduplication_form: Option<ServiceDeduplicationForm>,
    /// Optional explicit [`ReplayKeyingModeIdentifier`] constraint.
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional `CAIP-2` [`Caip2ChainNamespace`] constraint.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional [`PrincipalIdFormDescriptor`] width constraint.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional minimum [`SettlementTierIdentifier`] constraint.
    pub minimum_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional [`PqKeyCommitmentFormDescriptor`] constraint.
    pub pq_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional authoritative rotation [`SignatureSchemeId`] constraint.
    pub rotation_signer_scheme: Option<SignatureSchemeId>,
    /// Optional Merkle [`CommitmentSchemeId`] constraint.
    pub commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional exact content-addressed [`MerkleRoot`] commitment constraint.
    pub artifact_root: Option<MerkleRoot>,
    /// Optional custodied [`SingleUseScope`] constraint.
    pub custody_scope: Option<SingleUseScope>,
    /// Optional custodied [`SecretCustodyClass`] constraint.
    pub custody_class: Option<SecretCustodyClass>,
    /// Optional custodied [`IssuanceSecretFormDescriptor`] constraint.
    pub issuance_secret_form: Option<IssuanceSecretFormDescriptor>,
}

/// Bounded cursor-paginated lapsed-record discovery request confined to the holder's namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListLapsedRecordsRequest {
    /// Target durable record table kind (`StageLeasesAndOutcomes` or `SagaRuns`).
    pub table_kind: IdempotencyRecordTableKind,
    /// Maximum lapsed records returned in this batch (`1..=declaration.max_scan_batch_records()`).
    pub batch_limit: u16,
    /// Optional exclusive lower-bound [`StageIdempotencyKey`] cursor for deterministic pagination.
    pub resume_after_key: Option<StageIdempotencyKey>,
    /// Optional closed-descriptor [`LapsedRecordFilter`].
    pub filter: Option<LapsedRecordFilter>,
}

/// Read-only form-descriptor-only summary of a lapsed unsettled stage lease exposing zero raw secrets, zero raw principal or host labels, and zero move-only custody extraction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedStageLeaseSummary {
    /// Lapsed unsettled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Lapsed [`FencingToken`] awaiting reclamation.
    pub lapsed_fencing_token: FencingToken,
    /// Expired lease deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Recorded composite stage [`InputFingerprint`].
    pub input_fingerprint: InputFingerprint,
    /// Optional form-descriptor-only [`DeduplicationDescriptorSummary`].
    pub deduplication_summary: Option<DeduplicationDescriptorSummary>,
    /// Form-descriptor-only custodied slot summaries ordered by strictly ascending `slot_index` matching persisted in-flight custody slots with zero repeated entries.
    pub custodied_slot_summaries: Vec<RecoveredSingleUseSlotSummary>,
}

/// Read-only summary of a lapsed unsettled `saga_runs` record awaiting `ReclaimLapsed` reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedSagaRunSummary {
    /// Persisted run-level [`SagaRunProgressRecord`].
    pub progress_record: SagaRunProgressRecord,
    /// Lapsed [`FencingToken`] awaiting reclamation.
    pub lapsed_fencing_token: FencingToken,
    /// Expired lease deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
}

/// Closed table-discriminated lapsed-record summary entry emitted by `ListLapsedRecords`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LapsedRecordEntry {
    /// Lapsed unsettled stage lease summary from [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    StageLease(Box<LapsedStageLeaseSummary>),
    /// Lapsed unsettled saga run summary from [`IdempotencyRecordTableKind::SagaRuns`].
    SagaRun(Box<LapsedSagaRunSummary>),
}

/// Boundary response emitted by `ListLapsedRecords`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedRecordsListedResponse {
    /// Emitted [`IdempotencyStoreOutputForm::LapsedRecordsListed`] descriptor bound to the holder's namespace and `table_kind`.
    pub output_form: IdempotencyStoreOutputForm,
    /// Scanned durable [`IdempotencyRecordTableKind`].
    pub table_kind: IdempotencyRecordTableKind,
    /// Store clock Unix timestamp in milliseconds at which lease lapse was evaluated.
    pub observed_at_unix_millis: u64,
    /// Lapsed record entries ordered by strictly ascending [`StageIdempotencyKey`] with zero repeated keys.
    pub entries: Vec<LapsedRecordEntry>,
    /// Final returned [`StageIdempotencyKey`] when additional matching lapsed records remain, or `None` when exhausted.
    pub next_cursor: Option<StageIdempotencyKey>,
}

/// Bounded retention-expired settled-record purge request confined to the holder's namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PurgeExpiredRecordsRequest {
    /// Target durable record table kind (`StageLeasesAndOutcomes` or `SagaRuns`).
    pub table_kind: IdempotencyRecordTableKind,
    /// Maximum retention-expired settled records evicted in this batch (`1..=declaration.max_scan_batch_records()`).
    pub batch_limit: u16,
}

/// Boundary response emitted by `PurgeExpiredRecords`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiredRecordsPurgedResponse {
    /// Emitted [`IdempotencyStoreOutputForm::ExpiredRecordsPurged`] descriptor bound to the holder's namespace and `table_kind`.
    pub output_form: IdempotencyStoreOutputForm,
    /// Purged durable [`IdempotencyRecordTableKind`].
    pub table_kind: IdempotencyRecordTableKind,
    /// Store clock Unix timestamp in milliseconds at which retention expiry was evaluated.
    pub purged_at_unix_millis: u64,
    /// Count of settled stage or terminal saga records evicted in this batch.
    pub purged_record_count: u16,
    /// Count of expired at-rest encrypted single-use custody ciphertexts erased alongside evicted records.
    pub erased_encrypted_slot_count: u32,
    /// Whether additional retention-expired settled records remain in the holder's namespace.
    pub has_more_expired: bool,
}

/// Closed move-only store operation input envelope across all eight idempotency-store operations.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum IdempotencyStoreInput {
    /// Stage lease acquisition or settled replay request.
    AcquireStageLease(Box<AcquireStageLeaseRequest>),
    /// Key-only in-flight stage reclamation or settled replay request.
    ResumeStageByKey(Box<ResumeStageByKeyRequest>),
    /// Active stage lease renewal request.
    RenewStageLease(RenewStageLeaseRequest),
    /// Fenced stage outcome settlement request.
    SettleStageOutcome(Box<SettleStageOutcomeRequest>),
    /// Claim-once single-use settled output delivery request.
    ClaimSingleUseOutputs(Box<ClaimSingleUseOutputsRequest>),
    /// Run-level `saga_runs` checkpoint request.
    CheckpointSagaRun(Box<CheckpointSagaRunRequest>),
    /// Bounded cursor-paginated lapsed-record discovery request.
    ListLapsedRecords(Box<ListLapsedRecordsRequest>),
    /// Bounded retention-expired settled-record purge request.
    PurgeExpiredRecords(PurgeExpiredRecordsRequest),
}

/// Closed move-only store operation output envelope across all eight idempotency-store operations.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum IdempotencyStoreOutput {
    /// Stage lease grant or settled `OutputProducts` replay response.
    StageLeaseOrReplay(Box<StageLeaseOrReplayResponse>),
    /// Reclaimed in-flight stage lease or settled `OutputProducts` replay response.
    StageResumedOrReplay(Box<StageResumedOrReplayResponse>),
    /// Renewed stage lease confirmation response.
    StageLeaseRenewed(Box<StageLeaseRenewedResponse>),
    /// Settled stage outcome confirmation response.
    StageOutcomeSettled(Box<StageOutcomeSettledResponse>),
    /// Claimed single-use output delivery response.
    SingleUseOutputsClaimed(Box<SingleUseOutputsClaimedResponse>),
    /// Checkpointed run-level `saga_runs` progress response.
    SagaRunCheckpointed(Box<SagaRunCheckpointedResponse>),
    /// Listed lapsed stage or saga record batch response.
    LapsedRecordsListed(Box<LapsedRecordsListedResponse>),
    /// Purged retention-expired settled record batch response.
    ExpiredRecordsPurged(ExpiredRecordsPurgedResponse),
}
