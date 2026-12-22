//! Concrete-independent delivery output types, claim-lineage outputs, saga hook receipt, and read-only settlement observation snapshots for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, SettlementOutcomeEnvelope,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::credential_forms::{IssuanceSecretProduct, ParameterSetProduct};
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    IntervalIndex, PaymentAssetId, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::key_commitment::PqKeyCommitment;
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::{ArchiveRecoveryChannel, DeliveryStageOperationKind};

/// Concrete-independent output emitted on settled interval-zero mint delivery (`CD-01`, `CD-03`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintDeliveryOutput {
    /// Delivered recipient credential envelope `E_0`.
    pub delivered_envelope: EnvelopeProduct,
    /// Verified public mint [`DeliveryStatementProduct`].
    pub delivery_statement: DeliveryStatementProduct,
    /// Verified mint [`DeliveryProofProduct`] matching `params.expected_verifier_form`.
    pub delivery_proof: DeliveryProofProduct,
    /// Settled interval-zero [`IntervalIndex`] (`GenesisZero`).
    pub settled_interval: IntervalIndex,
    /// Settled `CAIP-19` [`PaymentAssetId`] when `is_priced` holds, or `None` on zero-price mint.
    pub settled_payment_asset: Option<PaymentAssetId>,
    /// Observed settlement finality tier satisfying `minimum_settlement_tier`.
    pub observed_tier: SettlementTierIdentifier,
    /// Initial `ML-DSA-87` recipient [`PqKeyCommitment`] anchor (`InitialMlDsa87Anchor`).
    pub recipient_pq_anchor: PqKeyCommitment,
    /// Single-use commit receipts ordered in ascending `DeliveryStageInputSlot` order without repeats (`IssuanceSecret`, `ReissueWitness`, `WrapCoins`, `SignedIntent`).
    pub single_use_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Concrete-independent output emitted on settled secondary post-genesis resale transfer (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResaleTransferOutput {
    /// Delivered buyer credential envelope `E_n`.
    pub delivered_envelope: EnvelopeProduct,
    /// Verified public resale [`DeliveryStatementProduct`].
    pub delivery_statement: DeliveryStatementProduct,
    /// Verified resale [`DeliveryProofProduct`] matching `params.expected_verifier_form`.
    pub delivery_proof: DeliveryProofProduct,
    /// Settled post-genesis [`IntervalIndex`] (`PostGenesisPositive`).
    pub settled_interval: IntervalIndex,
    /// Settled `CAIP-19` [`PaymentAssetId`] released from the payment lock when `is_priced` holds, or `None` on zero-price resale.
    pub settled_payment_asset: Option<PaymentAssetId>,
    /// Observed settlement finality tier satisfying `minimum_settlement_tier`.
    pub observed_tier: SettlementTierIdentifier,
    /// Buyer `ML-DSA-87` [`PqKeyCommitment`] anchor.
    pub recipient_pq_anchor: PqKeyCommitment,
    /// Single-use commit receipts ordered in ascending `DeliveryStageInputSlot` order without repeats (`HolderCredential`, `ReissueWitness`, `WrapCoins`, `SignedIntent`).
    pub single_use_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Concrete-independent output emitted on settled zero-price holder-assisted asset-scope grant (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetScopeGrantOutput {
    /// Delivered recipient grant credential envelope `E_0`.
    pub delivered_envelope: EnvelopeProduct,
    /// Verified public grant [`DeliveryStatementProduct`].
    pub delivery_statement: DeliveryStatementProduct,
    /// Verified grant [`DeliveryProofProduct`] matching `params.expected_verifier_form`.
    pub delivery_proof: DeliveryProofProduct,
    /// Settled interval-zero [`IntervalIndex`] (`GenesisZero`).
    pub settled_interval: IntervalIndex,
    /// Observed settlement finality tier satisfying `minimum_settlement_tier`.
    pub observed_tier: SettlementTierIdentifier,
    /// Recipient `ML-DSA-87` [`PqKeyCommitment`] anchor.
    pub recipient_pq_anchor: PqKeyCommitment,
    /// Single-use commit receipts ordered in ascending `DeliveryStageInputSlot` order without repeats (`HolderCredential`, `ReissueWitness`, `WrapCoins` under `HolderAssistedGrantEmission`, and `SignedIntent` under `DurableStoreCustody` or `OutputEmission`).
    pub single_use_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Concrete-independent output emitted on chain-archive `E_n` credential-envelope pickup (`CD-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEnvelopePickupOutput {
    /// Recovered credential envelope `E_n` fetched without recipient secret custody.
    pub delivered_envelope: EnvelopeProduct,
    /// Settled [`IntervalIndex`] of the recovered credential envelope.
    pub settled_interval: IntervalIndex,
    /// Closed [`ArchiveRecoveryChannel`] (`BaseCalldataLogs` or `ChainPqEnvelopeRoot`) supplying `E_n`.
    pub recovery_channel: ArchiveRecoveryChannel,
    /// Observed settlement finality tier satisfying `minimum_settlement_tier`.
    pub observed_tier: SettlementTierIdentifier,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Concrete-independent output emitted on publisher claim-lineage sidecar addition (`CD-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarAdditionOutput {
    /// Committed claim-lineage sidecar [`MerkleRootProduct`] (`CT-MERKLE-512-4K-V1` on `Chain_PQ`).
    pub claim_sidecar_root: MerkleRootProduct,
    /// Observed settlement finality tier.
    pub observed_tier: SettlementTierIdentifier,
    /// Single-use commit receipts ordered in ascending `DeliveryStageInputSlot` order without repeats (`SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Move-only output delivering the claim-once escrow issuance secret by move at most once (`CD-06`, `CD-08`).
#[derive(Debug)]
pub struct IssuanceSecretHandoverOutput {
    /// Move-only claim-once escrow [`IssuanceSecretProduct`] (`OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`).
    pub handed_over_issuance_secret: IssuanceSecretProduct,
    /// Observed settlement finality tier.
    pub observed_tier: SettlementTierIdentifier,
    /// Single-use commit receipts ordered in ascending `DeliveryStageInputSlot` order without repeats (`IssuanceSecret`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Concrete-independent output emitted on proof-bearing voluntary credential replacement under claim lineage (`CD-03`, `CD-06`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoluntaryReplacementOutput {
    /// Delivered replacement credential envelope `E_n`.
    pub delivered_envelope: EnvelopeProduct,
    /// Verified replacement [`DeliveryStatementProduct`].
    pub delivery_statement: DeliveryStatementProduct,
    /// Verified replacement [`DeliveryProofProduct`] matching `params.expected_verifier_form`.
    pub delivery_proof: DeliveryProofProduct,
    /// Settled post-genesis [`IntervalIndex`] (`PostGenesisPositive`).
    pub settled_interval: IntervalIndex,
    /// Observed settlement finality tier.
    pub observed_tier: SettlementTierIdentifier,
    /// Recipient `ML-DSA-87` [`PqKeyCommitment`] anchor.
    pub recipient_pq_anchor: PqKeyCommitment,
    /// Single-use commit receipts ordered in ascending `DeliveryStageInputSlot` order without repeats (`IssuanceSecret`, `ReissueWitness`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Concrete-independent output emitted on retiring a source parameter set with zero live entitlements (`CD-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterSetRetirementOutput {
    /// Public parameter set retired after confirming zero live entitlements remain.
    pub retired_parameter_set: ParameterSetProduct,
    /// Observed settlement finality tier.
    pub observed_tier: SettlementTierIdentifier,
    /// Single-use commit receipts ordered in ascending `DeliveryStageInputSlot` order without repeats (`SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Vec<SingleUseCommitReceipt>,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] at `params.finality.outcome_record_version()`.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Closed four-arm move-only union over all publisher claim-lineage outputs (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
#[derive(Debug)]
pub enum ClaimLineageOutput {
    /// Sidecar root committed without re-encrypting escrow-era ciphertexts.
    SidecarAddition(SidecarAdditionOutput),
    /// Claim-once escrow issuance secret delivered by move at most once.
    IssuanceSecretHandover(IssuanceSecretHandoverOutput),
    /// Verified replacement credential delivery under the claimant parameter set.
    VoluntaryReplacement(VoluntaryReplacementOutput),
    /// Source parameter set retired with zero remaining live entitlements.
    ParameterSetRetirement(ParameterSetRetirementOutput),
}

/// Concrete-independent receipt emitted by idempotent `Compensable` saga finalization or compensation hooks (`LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageSagaHookReceipt {
    /// Closed [`DeliveryStageOperationKind`] whose provisional effect was finalized or compensated.
    pub operation_kind: DeliveryStageOperationKind,
    /// Observed settlement finality tier, when finalized or compensated on chain.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Nonzero Unix settlement timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub settled_at_unix_millis: NonZeroU64,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] recording the hook outcome.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Closed seven-arm move-only delivery output union boxing each arm payload to keep [`super::DeliveryStagePortReturn`] compact alongside pointer-sized `DeliveryStageError` (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
#[derive(Debug)]
pub enum DeliveryStageOutput {
    /// Settled interval-zero mint delivery output (`CD-01`, `CD-03`, `LC-11`).
    Mint(Box<MintDeliveryOutput>),
    /// Settled secondary post-genesis resale transfer output (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
    ResaleTransfer(Box<ResaleTransferOutput>),
    /// Settled zero-price holder-assisted asset-scope grant output (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
    AssetScopeGrant(Box<AssetScopeGrantOutput>),
    /// Public chain-archive `E_n` credential-envelope pickup output (`CD-04`).
    ArchiveEnvelopePickup(Box<ArchiveEnvelopePickupOutput>),
    /// Publisher claim-lineage output preserving claim-once move-only custody on handover (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
    ClaimLineage(Box<ClaimLineageOutput>),
    /// Idempotent `Compensable` saga finalizer completion receipt (`LC-05`, `LC-11`).
    Finalized(Box<DeliveryStageSagaHookReceipt>),
    /// Idempotent `Compensable` saga compensation completion receipt (`LC-05`, `LC-11`).
    Compensated(Box<DeliveryStageSagaHookReceipt>),
}

/// Read-only snapshot of an externally settled delivery stage observed by [`super::IDeliveryStagePort::inspect_settlement`] (`CD-01` to `CD-06`, `LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageSettledSnapshot {
    /// Closed [`DeliveryStageOperationKind`] whose settlement was observed.
    pub operation_kind: DeliveryStageOperationKind,
    /// Observed settlement finality tier on chain or custody.
    pub observed_tier: SettlementTierIdentifier,
    /// Nonzero Unix observation timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: NonZeroU64,
    /// Settled [`IntervalIndex`], when applicable to the observed operation.
    pub settled_interval: Option<IntervalIndex>,
    /// Secret-safe `64`-byte `KMAC256` [`KeyedDigest`] binding the observed settlement outcome.
    pub outcome_digest: KeyedDigest,
    /// Additive-versioned data-only [`SettlementOutcomeEnvelope`] observed for reconciliation.
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Read-only status reporting that an externally submitted delivery stage remains in flight (`LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStagePendingStatus {
    /// Closed [`DeliveryStageOperationKind`] still pending external finality.
    pub operation_kind: DeliveryStageOperationKind,
    /// Tentatively observed settlement tier prior to required finality, if any.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Nonzero Unix observation timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: NonZeroU64,
}

/// Read-only status reporting that zero external effect exists for the queried delivery stage (`LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageAbsentStatus {
    /// Closed [`DeliveryStageOperationKind`] confirmed absent from external state.
    pub operation_kind: DeliveryStageOperationKind,
    /// Nonzero Unix observation timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: NonZeroU64,
}

/// Read-only data-only outside-service refusal fact observed for lapsed-lease reconciliation (`LC-05`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageObservedRefusal {
    /// Closed [`DeliveryStageOperationKind`] whose external refusal fact was observed.
    pub operation_kind: DeliveryStageOperationKind,
    /// Strictly data-only [`ObservedServiceSettlement`] fact carrying zero stored errors, error codes, or raw secrets.
    pub observation: ObservedServiceSettlement,
}

/// Closed four-arm read-only settlement observation union returned by [`super::IDeliveryStagePort::inspect_settlement`] (`CD-01` to `CD-06`, `LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-04, LC-05, LC-11
/// // Contract: DeliveryStageSettlementSnapshot enumerates Settled, Pending, Absent, and data-only ObservedRefusal without carrying error objects or raw secrets.
/// // Arrange: a DeliveryStageAbsentStatus and a DeliveryStageObservedRefusal carrying ObservedSettlementFactKind::DeadlineElapsedUnfulfilled.
/// // Act: construct Absent and ObservedRefusal DeliveryStageSettlementSnapshot values and compare them via PartialEq.
/// // Assert: distinct snapshot variants compare unequal and carry their exact operation kind and data-only observation fact.
/// use std::num::NonZeroU64;
///
/// use boundary_wrappers::idempotency_primitives::{
///     ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
///     ObservedSettlementFactKind,
/// };
/// use delivery_stage_port::declaration::DeliveryStageOperationKind;
/// use delivery_stage_port::port::{
///     DeliveryStageAbsentStatus, DeliveryStageObservedRefusal, DeliveryStageSettlementSnapshot,
/// };
///
/// // Arrange
/// let observed_at = NonZeroU64::new(1_700_000_005_000).ok_or("nonzero timestamp")?;
/// let observation =
///     ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
///         fact_kind: ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
///         observed_at_unix_millis: observed_at.get(),
///         observed_fact_bytes: b"escrow-lock-expired".to_vec(),
///     })?;
/// let absent = DeliveryStageSettlementSnapshot::Absent(DeliveryStageAbsentStatus {
///     operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
///     observed_at_unix_millis: observed_at,
/// });
/// let refused = DeliveryStageSettlementSnapshot::ObservedRefusal(DeliveryStageObservedRefusal {
///     operation_kind: DeliveryStageOperationKind::ResaleTransfer,
///     observation,
/// });
///
/// // Act
/// let equal = absent == refused;
///
/// // Assert
/// assert!(!equal);
/// assert!(matches!(
///     refused,
///     DeliveryStageSettlementSnapshot::ObservedRefusal(ref entry)
///         if entry.observation.fact_kind() == ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStageSettlementSnapshot {
    /// External delivery effect settled with recorded outcome digest and envelope.
    Settled(Box<DeliveryStageSettledSnapshot>),
    /// External delivery submission remains in flight awaiting required settlement finality.
    Pending(DeliveryStagePendingStatus),
    /// External delivery effect is confirmed absent across chain and custody state.
    Absent(DeliveryStageAbsentStatus),
    /// External service reported a definitive data-only refusal fact (`NoEffectObserved`, `CounterpartyStateOccupied`, `DeadlineElapsedUnfulfilled`, `RevertedOnServiceState`).
    ObservedRefusal(DeliveryStageObservedRefusal),
}
