//! Custody-challenge product form, view, parameter, return, and wrapper declarations for [`super`].

use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind, MerkleRoot,
};

/// Closed bounded form descriptor for [`MerkleCustodyChallengeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MerkleCustodyChallengeForm {
    /// Challenge request emitted to a custody seeder or host.
    Request {
        /// Commitment scheme of the challenged target object.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Challenge audit packet returning the challenged leaf and single-leaf root-to-leaf Bao path.
    AuditPacket {
        /// Commitment scheme of the challenged target object.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
}

/// Typed view for a `Request`-phase [`MerkleCustodyChallengeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleCustodyChallengeRequestView {
    /// Commitment scheme of `target_root`.
    pub scheme_id: CommitmentSchemeId,
    /// Non-zero `32`-byte unpredictable challenge nonce.
    pub challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    /// Non-zero canonical root of the challenged object.
    pub target_root: MerkleRoot,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Zero-based leaf index challenged within `0..total_leaf_count(total_byte_length)`.
    pub challenged_leaf_index: u64,
    /// Exact expected byte length of `challenged_leaf_index`.
    pub expected_leaf_byte_length: u32,
}

/// Typed view for an `AuditPacket`-phase [`MerkleCustodyChallengeProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleCustodyChallengeAuditPacketView {
    /// Commitment scheme of `target_root`.
    pub scheme_id: CommitmentSchemeId,
    /// Non-zero `32`-byte challenge nonce echoed from the request.
    pub challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    /// Non-zero canonical root of the challenged object.
    pub target_root: MerkleRoot,
    /// Total committed object byte length matching `u64le(merkle_path_bytes[0..8])`.
    pub total_byte_length: u64,
    /// Zero-based leaf index proven by `leaf_bytes` and `merkle_path_bytes`.
    pub challenged_leaf_index: u64,
    /// Challenged leaf payload bytes of exact length `expected_leaf_byte_length`.
    pub leaf_bytes: Vec<u8>,
    /// Single-leaf root-to-leaf Bao path (`8`-byte `u64le` header + `depth * parent_node_byte_length`).
    pub merkle_path_bytes: Vec<u8>,
}

/// Closed typed view projected from or encoded into a [`MerkleCustodyChallengeProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerkleCustodyChallengeView {
    /// Challenge request view.
    Request(MerkleCustodyChallengeRequestView),
    /// Challenge response audit-packet view.
    AuditPacket(MerkleCustodyChallengeAuditPacketView),
}

/// Constructor parameters for [`MerkleCustodyChallengeProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleCustodyChallengeProductConstructorParams {
    /// Emitted closed custody-challenge form descriptor.
    pub form: MerkleCustodyChallengeForm,
    /// Typed custody-challenge view matching `form`.
    pub view: MerkleCustodyChallengeView,
}

/// Receipt-decoding parameters for [`MerkleCustodyChallengeProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeMerkleCustodyChallengeParams<'a> {
    /// Expected closed custody-challenge form descriptor accepted by the consumer.
    pub accepted_form: MerkleCustodyChallengeForm,
    /// Optional `Request` product against which an `AuditPacket` receipt is relationally verified.
    pub expected_request: Option<&'a MerkleCustodyChallengeProduct>,
}

/// Success return carrying the validated [`MerkleCustodyChallengeView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeMerkleCustodyChallengeSuccessReturn {
    /// Decoded typed custody-challenge view matching `accepted_form`.
    pub view: MerkleCustodyChallengeView,
}

/// Owned boundary product wrapper holding a [`MerkleCustodyChallengeForm`] and private canonical wire encoding.
///
/// # Examples
///
/// ```
/// // Covers: SW-04@v3, CR-02@v4, XA-01@v4, BRANCH-CHALLENGE-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-CHALLENGE-PRODUCT-DECODE-SUCCESS@v2
/// // Contract: MerkleCustodyChallengeProduct encodes a 9-level 4 KiB CT-MERKLE-512-4K-V1 5,256-byte audit packet and verifies relation against its Request.
/// // Arrange: 2 MiB (512-leaf) CtMerkle512_4kV1 challenge Request and matching 4096B leaf + 1160B path AuditPacket.
/// // Act: encode Request and AuditPacket and call decode_receipt with expected_request Some(&request).
/// // Assert: merkle_path_bytes.len().checked_add(leaf_bytes.len()) equals Some(5_256) and relational decode_receipt succeeds.
/// use protocol_products::merkle_commitment::{
///     CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeParams,
///     MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentError,
///     MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeForm,
///     MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
///     MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView, MerkleRoot,
///     MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let total_byte_length: u64 = 512 * 4_096;
/// let nonce = [0xAB_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
/// let target_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x44_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let req_form = MerkleCustodyChallengeForm::Request {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let audit_form = MerkleCustodyChallengeForm::AuditPacket {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: MerkleCodecKind::EvmAbi,
/// };
/// let mut path_bytes = vec![0x11_u8; 8 + 9 * 128];
/// path_bytes[..8].copy_from_slice(&total_byte_length.to_le_bytes());
/// let leaf_bytes = vec![0x22_u8; 4_096];
///
/// // Act
/// let request = MerkleCustodyChallengeProduct::try_new(
///     MerkleCustodyChallengeProductConstructorParams {
///         form: req_form,
///         view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             challenge_nonce: nonce,
///             target_root,
///             total_byte_length,
///             challenged_leaf_index: 7,
///             expected_leaf_byte_length: 4_096,
///         }),
///     },
/// )?;
/// let audit_packet = MerkleCustodyChallengeProduct::try_new(
///     MerkleCustodyChallengeProductConstructorParams {
///         form: audit_form,
///         view: MerkleCustodyChallengeView::AuditPacket(MerkleCustodyChallengeAuditPacketView {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             challenge_nonce: nonce,
///             target_root,
///             total_byte_length,
///             challenged_leaf_index: 7,
///             leaf_bytes,
///             merkle_path_bytes: path_bytes,
///         }),
///     },
/// )?;
/// let decoded = audit_packet.decode_receipt(DecodeMerkleCustodyChallengeParams {
///     accepted_form: audit_form,
///     expected_request: Some(&request),
/// })?;
///
/// // Assert
/// if let MerkleCustodyChallengeView::AuditPacket(pkt) = decoded.view {
///     assert_eq!(pkt.merkle_path_bytes.len().checked_add(pkt.leaf_bytes.len()), Some(5_256));
/// } else {
///     return Err(MerkleCommitmentError::ViewDoesNotMatchForm);
/// }
/// # Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleCustodyChallengeProduct {
    pub(super) form: MerkleCustodyChallengeForm,
    pub(super) canonical_bytes: Vec<u8>,
}
