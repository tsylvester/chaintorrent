//! `< 4 KiB` `CT-JMT-512` `ct_getProof` state and `receipts_root_64B` event-log proof packets, proof bundles, and archive `E_n` envelope recovery views for [`super`].

use envelope_port::declaration::EnvelopeIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{ArchiveEnvelopeSourceKind, ChainIdentifier};
use super::interface_entitlements_and_accounts::{
    EntitlementIntervalStateView, EntitlementTransitionRecordView, PaymentLockStateView,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::{AttemptContext, SettlementReference};

/// Constructor parameters for [`CtJmtStateProofPacket::try_new`] (`LC-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CtJmtStateProofPacketConstructorParams {
    /// `Chain_PQ` consensus snapshot reference (`ChainIdentifier::ChainPq`).
    pub settlement_reference: SettlementReference,
    /// `64`-byte target contract or account principal (`ProtocolBytes64`).
    pub target_principal_64b: PrincipalId,
    /// `64`-byte `CT-JMT-512` state slot key.
    pub slot_key_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Whether this packet proves slot inclusion (`true`) or non-inclusion (`false`).
    pub is_inclusion: bool,
    /// Proved `64`-byte leaf value (`Some` non-zero iff `is_inclusion`, `None` when non-inclusion).
    pub proved_leaf_value_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional `FlyClient` MMR ancestry peak bytes (`0..=MAX_ANCESTRY_MMR_PEAK_BYTES`).
    pub ancestry_mmr_peak_bytes: Vec<u8>,
    /// Non-empty `CT-JMT-512` Merkle proof bytes (`1..=MAX_CT_PROOF_PACKET_BYTES`, combined with MMR `< 4_096` B).
    pub jmt_proof_bytes: Vec<u8>,
}

/// Two-arm boundary constructor return type for [`CtJmtStateProofPacket::try_new`].
pub type CtJmtStateProofPacketTryNewReturn = Result<CtJmtStateProofPacket, ChainLedgerViewError>;

/// `< 4 KiB` `Chain_PQ` `ct_getProof` `CT-JMT-512` state inclusion/non-inclusion proof packet (`LC-06`).
///
/// # Examples
///
/// ```
/// // Covers: LC-06, BRANCH-PROOF-PACKET-AND-BUNDLE-VALID, BRANCH-PROOF-PACKET-REFUSE-NON-PQ-EMPTY-OR-FOUR-KIB-OVERFLOW
/// // Contract: CtJmtStateProofPacket::try_new admits Chain_PQ proof packets strictly below 4 KiB (4,096 B) and refuses >= 4 KiB combined proof bytes.
/// // Arrange: Chain_PQ SettlementReference, 64-byte target PrincipalId, 1,024-byte MMR peaks + 3,071-byte JMT proof (4,095 B), and 1,024-byte MMR peaks + 3,072-byte JMT proof (4,096 B).
/// // Act: call CtJmtStateProofPacket::try_new on both packets.
/// // Assert: 4,095-byte packet succeeds with is_inclusion() == true while 4,096-byte packet fails with ProofPacketExceedsFourKibCeiling.
/// use chain_port::ledger_views::{
///     CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES, ChainIdentifier, ChainLedgerViewError,
///     ChainPqMultiRootHeaderParams, CtJmtStateProofPacket,
///     CtJmtStateProofPacketConstructorParams, SettlementHeaderRoots,
///     SettlementHeaderRootsConstructorParams, SettlementReference,
///     SettlementReferenceConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView, SettlementTierIdentifier,
/// };
///
/// // Arrange
/// let roots = SettlementHeaderRoots::try_new(
///     SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
///         ChainPqMultiRootHeaderParams {
///             block_hash: [0x11_u8; 64],
///             state_root_64b: [0x12_u8; 64],
///             ancestry_mmr_root_64b: [0x13_u8; 64],
///             receipts_root_64b: [0x14_u8; 64],
///             tx_envelope_root_64b: [0x15_u8; 64],
///             witness_root_64b: [0x16_u8; 64],
///             validators_hash_64b: [0x17_u8; 64],
///             next_validators_hash_64b: [0x18_u8; 64],
///         },
///     )),
/// )?;
/// let reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
///     chain_identifier: ChainIdentifier::ChainPq,
///     chain_id_number: 9_001,
///     block_height: 88,
///     settlement_tier: SettlementTierIdentifier::Soft,
///     block_timestamp_unix_seconds: 1_700_000_000,
///     header_roots: roots,
/// })?;
/// let target = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x55_u8; 64],
///     }),
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let valid_params = CtJmtStateProofPacketConstructorParams {
///     settlement_reference: reference,
///     target_principal_64b: target.clone(),
///     slot_key_64b: [0x66_u8; 64],
///     is_inclusion: true,
///     proved_leaf_value_64b: Some([0x77_u8; 64]),
///     ancestry_mmr_peak_bytes: vec![0xAA_u8; 1_024],
///     jmt_proof_bytes: vec![0xBB_u8; 3_071],
/// };
/// let mut oversized_params = valid_params.clone();
/// oversized_params.jmt_proof_bytes = vec![0xBB_u8; 3_072];
///
/// // Act
/// let valid = CtJmtStateProofPacket::try_new(valid_params)?;
/// let refused = CtJmtStateProofPacket::try_new(oversized_params);
///
/// // Assert
/// assert!(valid.is_inclusion());
/// assert_eq!(
///     refused,
///     Err(ChainLedgerViewError::ProofPacketExceedsFourKibCeiling {
///         actual_bytes: 4_096,
///         exclusive_ceiling_bytes: CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
///     })
/// );
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CtJmtStateProofPacket {
    pub(super) settlement_reference: SettlementReference,
    pub(super) target_principal_64b: PrincipalId,
    pub(super) slot_key_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) is_inclusion: bool,
    pub(super) proved_leaf_value_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) ancestry_mmr_peak_bytes: Vec<u8>,
    pub(super) jmt_proof_bytes: Vec<u8>,
}

/// Constructor parameters for [`ChainReceiptEventProofPacket::try_new`] (`LC-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainReceiptEventProofPacketConstructorParams {
    /// `Chain_PQ` consensus snapshot reference (`ChainIdentifier::ChainPq`).
    pub settlement_reference: SettlementReference,
    /// Non-zero `64`-byte `unsigned_txid` (`X33`).
    pub unsigned_txid_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Zero-based transaction index within the block.
    pub tx_index: u32,
    /// Zero-based event log index within the transaction receipt.
    pub log_index: u32,
    /// `64`-byte emitting contract principal (`ProtocolBytes64`).
    pub emitting_contract_64b: PrincipalId,
    /// `1..=MAX_RECEIPT_EVENT_TOPICS` `64`-byte indexed topics (non-zero primary event-signature topic).
    pub topics_64b: Vec<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Bounded non-envelope event log payload (`0..=MAX_RECEIPT_EVENT_DATA_BYTES`).
    pub event_data: Vec<u8>,
    /// `< 4 KiB` Merkle inclusion proof under `receipts_root_64b` (`1..=MAX_CT_PROOF_PACKET_BYTES`).
    pub receipt_merkle_proof_bytes: Vec<u8>,
}

/// Two-arm boundary constructor return type for [`ChainReceiptEventProofPacket::try_new`].
pub type ChainReceiptEventProofPacketTryNewReturn =
    Result<ChainReceiptEventProofPacket, ChainLedgerViewError>;

/// `< 4 KiB` `Chain_PQ` `receipts_root_64B` event-log proof packet (`LC-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainReceiptEventProofPacket {
    pub(super) settlement_reference: SettlementReference,
    pub(super) unsigned_txid_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) tx_index: u32,
    pub(super) log_index: u32,
    pub(super) emitting_contract_64b: PrincipalId,
    pub(super) topics_64b: Vec<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) event_data: Vec<u8>,
    pub(super) receipt_merkle_proof_bytes: Vec<u8>,
}

/// Constructor parameters for [`VerifiedChainProofBundle::try_new`] (`LC-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedChainProofBundleConstructorParams {
    /// Common `Chain_PQ` consensus snapshot reference shared across all bundled packets.
    pub settlement_reference: SettlementReference,
    /// `CT-JMT-512` state proof packets at `settlement_reference`.
    pub state_proofs: Vec<CtJmtStateProofPacket>,
    /// `receipts_root_64B` event-log proof packets at `settlement_reference`.
    pub event_proofs: Vec<ChainReceiptEventProofPacket>,
}

/// Two-arm boundary constructor return type for [`VerifiedChainProofBundle::try_new`].
pub type VerifiedChainProofBundleTryNewReturn =
    Result<VerifiedChainProofBundle, ChainLedgerViewError>;

/// Non-empty bounded `Chain_PQ` state and event proof bundle anchored at one [`SettlementReference`] (`LC-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedChainProofBundle {
    pub(super) settlement_reference: SettlementReference,
    pub(super) state_proofs: Vec<CtJmtStateProofPacket>,
    pub(super) event_proofs: Vec<ChainReceiptEventProofPacket>,
}

/// Boundary constructor parameters for [`ArchiveEnvelopeLookupKey::try_new`] (`LC-05`, `LC-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArchiveEnvelopeLookupKeyConstructorParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Single-asset entitlement contract principal matching `chain_identifier`.
    pub entitlement_contract: PrincipalId,
    /// Entitlement identifier matching `chain_identifier`.
    pub entitlement_id: EntitlementId,
    /// Target interval index whose recorded `E_n` envelope is requested.
    pub interval_index: IntervalIndex,
}

/// Closed validated entitlement target sum consumed by infallible [`ArchiveEnvelopeLookupKey::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidatedArchiveEntitlementTarget {
    /// Extracts `(chain_identifier, entitlement_contract, entitlement_id)` from a validated [`AttemptContext`].
    AttemptContext(AttemptContext),
    /// Extracts `(chain_identifier, entitlement_contract, entitlement_id)` from a validated [`EntitlementIntervalStateView`].
    EntitlementInterval(EntitlementIntervalStateView),
    /// Extracts `(chain_identifier, entitlement_contract, entitlement_id)` from a validated [`PaymentLockStateView`].
    PaymentLock(PaymentLockStateView),
    /// Extracts `(chain_identifier, entitlement_contract, target_entitlement_id)` from a validated [`EntitlementTransitionRecordView`].
    TransitionTarget(EntitlementTransitionRecordView),
}

/// Validated parameters consumed by infallible [`ArchiveEnvelopeLookupKey::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedArchiveEnvelopeLookupKeyParams {
    /// Validated chain-aligned entitlement target.
    pub target: ValidatedArchiveEntitlementTarget,
    /// Target interval index whose recorded `E_n` envelope is requested.
    pub interval_index: IntervalIndex,
}

/// Two-arm boundary constructor return type for [`ArchiveEnvelopeLookupKey::try_new`].
pub type ArchiveEnvelopeLookupKeyTryNewReturn =
    Result<ArchiveEnvelopeLookupKey, ChainLedgerViewError>;

/// Validated `(chain_identifier, entitlement_contract, entitlement_id, interval_index)` archive `E_n` lookup key (`LC-05`, `LC-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ArchiveEnvelopeLookupKey {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) interval_index: IntervalIndex,
}

/// Constructor parameters for [`RecoveredArchiveEnvelope::try_new`] (`LC-05`, `LC-06`, `LC-11`, `BS29`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveredArchiveEnvelopeConstructorParams {
    /// Chain-aligned archive lookup coordinates.
    pub lookup_key: ArchiveEnvelopeLookupKey,
    /// Consensus snapshot reference matching `lookup_key.chain_identifier()`.
    pub settlement_reference: SettlementReference,
    /// Archive recovery source kind matching `lookup_key.chain_identifier()`.
    pub source_kind: ArchiveEnvelopeSourceKind,
    /// Bound asset Merkle root.
    pub bound_asset_root: MerkleRoot,
    /// Parameter-set digest bound into `recovered_envelope`.
    pub parameter_set_digest: ParameterSetDigest,
    /// Recipient-delivery `EnvelopeIdentifier` (`EnvelopeChannelRole::RecipientDelivery`).
    pub envelope_member: EnvelopeIdentifier,
    /// `decode_receipt`-validated recipient-delivery `E_n` [`EnvelopeProduct`].
    pub recovered_envelope: EnvelopeProduct,
    /// Mandatory non-zero `64`-byte recorded `E_n` envelope digest (`LC-11`).
    pub recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Optional `< 4 KiB` `tx_envelope_root_64b` inclusion proof (`None` on `Base`; `1..=4_095` B when `Some` on `ChainPq`).
    pub tx_envelope_inclusion_proof_bytes: Option<Vec<u8>>,
}

/// Two-arm boundary constructor return type for [`RecoveredArchiveEnvelope::try_new`].
pub type RecoveredArchiveEnvelopeTryNewReturn =
    Result<RecoveredArchiveEnvelope, ChainLedgerViewError>;

/// Validated archive-recovered recipient-delivery `E_n` envelope view (`LC-05`, `LC-06`, `LC-11`, `BS29`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecoveredArchiveEnvelope {
    pub(super) lookup_key: ArchiveEnvelopeLookupKey,
    pub(super) settlement_reference: SettlementReference,
    pub(super) source_kind: ArchiveEnvelopeSourceKind,
    pub(super) bound_asset_root: MerkleRoot,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) envelope_member: EnvelopeIdentifier,
    pub(super) recovered_envelope: EnvelopeProduct,
    pub(super) recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) tx_envelope_inclusion_proof_bytes: Option<Vec<u8>>,
}
