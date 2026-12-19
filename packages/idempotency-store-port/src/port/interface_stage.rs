//! Stage-lease, single-use custody, and data-only outcome settlement request and response types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, SettlementOutcomeKind,
    StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;

use crate::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, IdempotencyStoreOutputForm,
    InputFingerprintRecord, OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
    SingleUseCustodySlot, SingleUseCustodySlotForm,
};
use crate::error::RecoveredSingleUseInputs;

/// Confirmation that a move-only single-use custody slot transitioned into durable store custody after scrubbing in-memory bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CustodyCommitConfirmation {
    /// Zero-based canonical input or output custody slot index.
    pub slot_index: u16,
    /// Closed single-use custody slot form descriptor.
    pub slot_form: SingleUseCustodySlotForm,
    /// Non-zero `64`-byte `KMAC256` [`KeyedDigest`] of the custodied payload.
    pub payload_digest: KeyedDigest,
    /// Secret-free [`SingleUseCommitReceipt`] recording `SingleUseCommitMode::DurableStoreCustody`.
    pub commit_receipt: SingleUseCommitReceipt,
    /// Whether the custodied slot was persisted as an authenticated at-rest AEAD ciphertext.
    pub encrypted_at_rest: bool,
}

/// Closed per-slot claim availability status reported on settled `OutputProducts` stage replays.
///
/// # Examples
///
/// ```
/// // Covers: XA-03
/// // Contract: SettledOutputSlotStatus::ALL and SettledOutputSlotClaimEntry maintain a strict total order under Ord matching BTreeSet iteration.
/// // Arrange: reverse-ordered SettledOutputSlotStatus::ALL variants and two SettledOutputSlotClaimEntry values sharing slot 0 with distinct claim statuses.
/// // Act: collect SettledOutputSlotStatus variants into a BTreeSet and compare SettledOutputSlotClaimEntry values under Ord.
/// // Assert: BTreeSet iteration matches SettledOutputSlotStatus::ALL verbatim and SingleUseUnclaimed orders strictly before SingleUseAlreadyClaimed.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
/// use idempotency_store_port::declaration::{
///     OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
///     SingleUseCustodySlotForm,
/// };
/// use idempotency_store_port::port::{SettledOutputSlotClaimEntry, SettledOutputSlotStatus};
/// use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
///
/// // Arrange
/// let reversed = [
///     SettledOutputSlotStatus::SingleUseAlreadyClaimed,
///     SettledOutputSlotStatus::SingleUseUnclaimed,
///     SettledOutputSlotStatus::MultiUseAvailable,
/// ];
/// let declaration = OutcomeOutputSlotDeclaration::try_new(
///     OutcomeOutputSlotDeclarationConstructorParams {
///         slot_index: 0,
///         custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
///         single_use_custody_form: Some(SingleUseCustodySlotForm::IssuanceSecret(
///             IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
///         )),
///     },
/// )?;
/// let unclaimed_entry = SettledOutputSlotClaimEntry {
///     declaration,
///     status: SettledOutputSlotStatus::SingleUseUnclaimed,
/// };
/// let claimed_entry = SettledOutputSlotClaimEntry {
///     declaration,
///     status: SettledOutputSlotStatus::SingleUseAlreadyClaimed,
/// };
///
/// // Act
/// let ordered: Vec<SettledOutputSlotStatus> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), SettledOutputSlotStatus::ALL.as_slice());
/// assert!(unclaimed_entry < claimed_entry);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettledOutputSlotStatus {
    /// Multi-use output encoding available on every settled replay.
    MultiUseAvailable,
    /// Claim-once single-use output remaining in durable custody awaiting `ClaimSingleUseOutputs`.
    SingleUseUnclaimed,
    /// Claim-once single-use output already delivered by move and erased from durable custody.
    SingleUseAlreadyClaimed,
}

impl SettledOutputSlotStatus {
    /// Complete closed member set in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::MultiUseAvailable,
        Self::SingleUseUnclaimed,
        Self::SingleUseAlreadyClaimed,
    ];
}

/// Per-slot claim availability entry aligned with an [`OutcomeOutputSlotDeclaration`] on settled `OutputProducts` replays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettledOutputSlotClaimEntry {
    /// Declared output slot index, custody mode, and optional single-use form descriptor.
    pub declaration: OutcomeOutputSlotDeclaration,
    /// Current multi-use or claim-once availability status for `declaration`.
    pub status: SettledOutputSlotStatus,
}

/// Move-only stage lease acquisition or settled replay request carrying unconsumed single-use custody inputs.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct AcquireStageLeaseRequest {
    /// Stage, inner-call, compensation, or finalizer [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Keyed-digest input fingerprint record covering all stage input slots.
    pub input_fingerprint: InputFingerprintRecord,
    /// Move-only single-use custody inputs transferred into durable store custody on lease grant.
    pub single_use_custody_inputs: Vec<SingleUseCustodySlot>,
    /// Optional external-service deduplication identity recorded before the irreversible effect.
    pub deduplication_identity: Option<ServiceDeduplicationIdentity>,
    /// Expected data-only settlement outcome record form descriptor.
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
}

/// Authoritative monotonic fencing lease grant emitted when `AcquireStageLease` acquires or reclaims an unsettled stage record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageLeaseGrant {
    /// Stage [`StageIdempotencyKey`] bound to the granted lease.
    pub stage_key: StageIdempotencyKey,
    /// Newly issued or monotonically advanced authoritative [`FencingToken`].
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by a zero-custody lapsed-lease reclamation, or `None` on initial grant.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Store clock Unix timestamp in milliseconds at lease grant.
    pub granted_at_unix_millis: u64,
    /// Lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Custody commit confirmations ordered by strictly ascending `slot_index` matching `single_use_custody_inputs` with zero repeated `slot_index` entries.
    pub custody_confirmations: Vec<CustodyCommitConfirmation>,
}

/// Data-only settled `OutputProducts` replay payload paired with per-slot claim availability statuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledStageReplay {
    /// Settled data-only `OutputProducts` [`IdempotencyOutcomeRecord`].
    pub outcome_record: IdempotencyOutcomeRecord,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Per-slot claim statuses ordered by strictly ascending `declaration.slot_index` aligned element-for-element with `outcome_record.output_slot_declarations()` with zero repeated entries.
    pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
}

/// Closed stage lease acquisition outcome distinguishing a fresh or reclaimed lease grant from a settled `OutputProducts` replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageLeaseAcquisitionDecision {
    /// Active fencing lease granted to the caller.
    LeaseGranted(Box<StageLeaseGrant>),
    /// Existing settled `OutputProducts` outcome record replayed without re-executing the effect.
    SettledReplay(Box<SettledStageReplay>),
}

/// Boundary response emitted by `AcquireStageLease`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageLeaseOrReplayResponse {
    /// Emitted [`IdempotencyStoreOutputForm::StageLeaseOrReplay`] descriptor bound to the holder's namespace.
    pub output_form: IdempotencyStoreOutputForm,
    /// Closed lease-grant or settled-replay decision.
    pub decision: StageLeaseAcquisitionDecision,
}

/// Key-only in-flight stage lease reclamation or settled replay request without re-supplying moved single-use inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumeStageByKeyRequest {
    /// Stage [`StageIdempotencyKey`] identifying the persisted record.
    pub stage_key: StageIdempotencyKey,
    /// Optional expected composite [`InputFingerprint`] verified against the persisted record when supplied.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional expected [`IdempotencyOutcomeRecordForm`] verified on replay or reclamation when supplied.
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
}

/// Move-only reclaimed in-flight stage state reconstructing decrypted single-use custody for the advanced `FencingToken` holder.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResumedInFlightStage {
    /// Stage [`StageIdempotencyKey`] reclaimed for reconciliation or retry.
    pub stage_key: StageIdempotencyKey,
    /// Monotonically advanced authoritative [`FencingToken`] issued to the reclaiming caller.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded by this reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Store clock Unix timestamp in milliseconds at reclamation lease grant.
    pub granted_at_unix_millis: u64,
    /// Reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Persisted [`InputFingerprintRecord`] recorded when the stage first entered custody.
    pub recorded_fingerprint: InputFingerprintRecord,
    /// Optional persisted [`ServiceDeduplicationIdentity`] for outside-service reconciliation queries.
    pub recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    /// Decrypted move-only single-use custody slots reconstructed for the active fence holder while keeping durable at-rest custody persisted until settlement.
    pub in_flight_custody_slots: Vec<SingleUseCustodySlot>,
}

/// Closed key-only stage resume outcome distinguishing a reclaimed in-flight lease from a settled `OutputProducts` replay.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum StageResumeDecision {
    /// Lapsed unsettled stage lease reclaimed with an advanced [`FencingToken`] and reconstructed custody slots.
    ReclaimedInFlight(Box<ResumedInFlightStage>),
    /// Existing settled `OutputProducts` outcome record replayed without re-executing the effect.
    SettledReplay(Box<SettledStageReplay>),
}

/// Move-only boundary response emitted by `ResumeStageByKey`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StageResumedOrReplayResponse {
    /// Emitted [`IdempotencyStoreOutputForm::StageResumedOrReplay`] descriptor bound to the holder's namespace.
    pub output_form: IdempotencyStoreOutputForm,
    /// Closed reclaimed-in-flight or settled-replay decision.
    pub decision: StageResumeDecision,
}

/// Fenced active stage lease renewal request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RenewStageLeaseRequest {
    /// Stage [`StageIdempotencyKey`] whose live lease is being renewed.
    pub stage_key: StageIdempotencyKey,
    /// Authoritative current [`FencingToken`] held by the caller.
    pub fencing_token: FencingToken,
}

/// Boundary response emitted by `RenewStageLease`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageLeaseRenewedResponse {
    /// Emitted [`IdempotencyStoreOutputForm::StageLeaseRenewed`] descriptor bound to the holder's namespace.
    pub output_form: IdempotencyStoreOutputForm,
    /// Renewed stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Unchanged authoritative [`FencingToken`] governing the renewed lease.
    pub active_fencing_token: FencingToken,
    /// Store clock Unix timestamp in milliseconds at renewal.
    pub renewed_at_unix_millis: u64,
    /// Extended lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
}

/// Move-only fenced stage outcome settlement request committing a data-only [`IdempotencyOutcomeRecord`] and any claim-once single-use outputs.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SettleStageOutcomeRequest {
    /// Authoritative current [`FencingToken`] presented by the settling lease holder.
    pub fencing_token: FencingToken,
    /// Strictly data-only settled [`IdempotencyOutcomeRecord`] carrying output product encodings or observed outside-service settlement facts.
    pub outcome_record: IdempotencyOutcomeRecord,
    /// Move-only single-use output custody slots persisted for claim-once delivery on `OutputProducts` settlements.
    pub single_use_output_custody: Vec<SingleUseCustodySlot>,
}

/// Move-only boundary response emitted by `SettleStageOutcome`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StageOutcomeSettledResponse {
    /// Emitted [`IdempotencyStoreOutputForm::StageOutcomeSettled`] descriptor bound to the holder's namespace.
    pub output_form: IdempotencyStoreOutputForm,
    /// Settled stage [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which the outcome record settled.
    pub settled_fencing_token: FencingToken,
    /// Data-only [`SettlementOutcomeKind`] (`OutputProducts` or `ObservedServiceSettlement`).
    pub outcome_kind: SettlementOutcomeKind,
    /// Recorded [`ObservedSettlementFactKind`] on `ObservedServiceSettlement`, or `None` on `OutputProducts`.
    pub observed_fact_kind: Option<ObservedSettlementFactKind>,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Custody commit confirmations for any claim-once single-use output slots persisted on `OutputProducts`.
    pub output_custody_confirmations: Vec<CustodyCommitConfirmation>,
    /// Unconsumed single-use inputs released once by move on `ObservedSettlementFactKind::NoEffectObserved` (empty on all other outcomes).
    pub released_unconsumed_inputs: RecoveredSingleUseInputs,
}

/// Claim-once single-use settled output delivery request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimSingleUseOutputsRequest {
    /// Settled stage [`StageIdempotencyKey`] holding unclaimed single-use outputs.
    pub stage_key: StageIdempotencyKey,
    /// Requested single-use [`OutcomeOutputSlotDeclaration`] entries ordered by strictly ascending `slot_index` with zero repeated `slot_index` entries.
    pub requested_slots: Vec<OutcomeOutputSlotDeclaration>,
}

/// Move-only boundary response emitted by `ClaimSingleUseOutputs` delivering claimed single-use outputs once by move.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUseOutputsClaimedResponse {
    /// Emitted [`IdempotencyStoreOutputForm::SingleUseOutputsClaimed`] descriptor bound to the holder's namespace.
    pub output_form: IdempotencyStoreOutputForm,
    /// Settled stage [`StageIdempotencyKey`] from which outputs were claimed and erased.
    pub stage_key: StageIdempotencyKey,
    /// Store clock Unix timestamp in milliseconds at claim delivery.
    pub claimed_at_unix_millis: u64,
    /// Partitioned move-only bundle of claimed single-use outputs delivered at most once.
    pub claimed_outputs: RecoveredSingleUseInputs,
}
