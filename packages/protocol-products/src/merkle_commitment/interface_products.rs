//! Closed bounded form descriptors, typed views, constructor/decode parameter objects, and owned boundary product
//! wrappers for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;

use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind, MerkleRoot,
    PlaintextRootDisclosureMode,
};

/// Closed bounded form descriptor for [`MerkleRootProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MerkleRootForm {
    /// Public Option C1 plaintext root form unconditionally bound to [`CommitmentSchemeId::CtMerkle512_4kV1`].
    PlaintextPublic {
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Keyed-hash verification-secret-bound plaintext root form under `scheme_id`.
    PlaintextKeyed {
        /// Active deployment commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Zero-sentinel absent plaintext root form carrying no [`CommitmentSchemeId`].
    PlaintextAbsent {
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Ciphertext payload root form under `scheme_id`.
    Ciphertext {
        /// Active commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Verification sidecar root form under `scheme_id`.
    Sidecar {
        /// Active commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Settlement claim-set root form unconditionally bound to [`CommitmentSchemeId::CtMerkle512_4kV1`].
    ClaimSet {
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
}

/// Typed view projected from or encoded into a [`MerkleRootProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MerkleRootView {
    /// Universal `CtMerkle512_4kV1` public plaintext root view.
    PlaintextPublic {
        /// Non-zero `CtMerkle512_4kV1` Merkle root.
        root: MerkleRoot,
    },
    /// Keyed-disclosure plaintext root view under `scheme_id`.
    PlaintextKeyed {
        /// Commitment scheme of `root`.
        scheme_id: CommitmentSchemeId,
        /// Validated non-zero Merkle root.
        root: MerkleRoot,
    },
    /// Absent plaintext root view carrying no root value.
    PlaintextAbsent,
    /// Ciphertext payload root view under `scheme_id`.
    Ciphertext {
        /// Commitment scheme of `root`.
        scheme_id: CommitmentSchemeId,
        /// Validated non-zero Merkle root.
        root: MerkleRoot,
    },
    /// Verification sidecar root view under `scheme_id`.
    Sidecar {
        /// Commitment scheme of `root`.
        scheme_id: CommitmentSchemeId,
        /// Validated non-zero Merkle root.
        root: MerkleRoot,
    },
    /// Settlement claim-set root view (`CtMerkle512_4kV1`).
    ClaimSet {
        /// Non-zero `CtMerkle512_4kV1` claim-set Merkle root.
        root: MerkleRoot,
    },
}

/// Constructor parameters for [`MerkleRootProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleRootProductConstructorParams {
    /// Emitted closed form descriptor.
    pub form: MerkleRootForm,
    /// Typed view matching `form`.
    pub view: MerkleRootView,
}

/// Receipt-decoding parameters for [`MerkleRootProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeMerkleRootParams {
    /// Expected closed form descriptor accepted by the consumer.
    pub accepted_form: MerkleRootForm,
}

/// Success return carrying the validated [`MerkleRootView`] decoded from [`MerkleRootProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeMerkleRootSuccessReturn {
    /// Decoded typed view matching `accepted_form`.
    pub view: MerkleRootView,
}

/// Owned boundary product wrapper holding a [`MerkleRootForm`] and private canonical wire encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, EC-02, XA-01, BRANCH-ROOT-PRODUCT-ENCODE-SUCCESS, BRANCH-ROOT-PRODUCT-DECODE-SUCCESS
/// // Contract: MerkleRootProduct::try_new and decode_receipt round-trip a valid MerkleRootView under EvmAbi framing.
/// // Arrange: CtMerkle512_4kV1 MerkleRoot, MerkleRootForm::PlaintextPublic (EvmAbi), and matching MerkleRootView.
/// // Act: encode MerkleRootProduct via try_new and decode it via decode_receipt.
/// // Assert: product.form() equals the emitted form and decoded view equals the original MerkleRootView.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, DecodeMerkleRootParams, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
///     MerkleCommitmentError, MerkleRoot, MerkleRootConstructorParams, MerkleRootForm,
///     MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
/// };
///
/// // Arrange
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x5C_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::EvmAbi,
/// };
/// let view = MerkleRootView::PlaintextPublic { root };
///
/// // Act
/// let product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams { form, view })?;
/// let decoded = product.decode_receipt(DecodeMerkleRootParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(product.form(), form);
/// assert_eq!(decoded.view, view);
/// # Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleRootProduct {
    pub(super) form: MerkleRootForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`MerkleVerificationSecretProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleVerificationSecretForm {
    /// Commitment scheme whose keyed-disclosure verification key is carried.
    pub scheme_id: CommitmentSchemeId,
    /// Canonical wire framing codec.
    pub codec_kind: MerkleCodecKind,
}

/// Typed view holding a memory-only `32`-byte `VerificationSecret` [`SecretWrapper`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MerkleVerificationSecretView {
    /// Commitment scheme governed by `verification_secret`.
    pub scheme_id: CommitmentSchemeId,
    /// Non-zero `32`-byte [`boundary_wrappers::secret_wrapper::SecretFormDescriptor::VerificationSecret`] wrapper.
    pub verification_secret: SecretWrapper,
}

/// Constructor parameters for [`MerkleVerificationSecretProduct::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MerkleVerificationSecretProductConstructorParams {
    /// Emitted closed form descriptor.
    pub form: MerkleVerificationSecretForm,
    /// Typed secret-wrapped view matching `form`.
    pub view: MerkleVerificationSecretView,
}

/// Receipt-decoding parameters for [`MerkleVerificationSecretProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeMerkleVerificationSecretParams {
    /// Expected closed form descriptor accepted by the consumer.
    pub accepted_form: MerkleVerificationSecretForm,
}

/// Success return carrying the validated [`MerkleVerificationSecretView`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeMerkleVerificationSecretSuccessReturn {
    /// Decoded secret-wrapped typed view matching `accepted_form`.
    pub view: MerkleVerificationSecretView,
}

/// Owned boundary product wrapper storing its canonical verification-secret frame inside a private [`SecretWrapper`].
///
/// # Examples
///
/// ```
/// // Covers: SW-04, EC-02, BRANCH-SECRET-PRODUCT-ENCODE-SUCCESS, BRANCH-SECRET-PRODUCT-DECODE-SUCCESS, BRANCH-SECRET-PRODUCT-DEBUG-DISPLAY-AND-TEST-CT-EQ
/// // Contract: MerkleVerificationSecretProduct wraps canonical secret frame bytes in SecretWrapper, renders zero raw secret bytes, and round-trips decode_receipt.
/// // Arrange: 32-byte ASCII secret wrapped in SecretFormDescriptor::VerificationSecret (32B) and FieldFrame secret form.
/// // Act: encode MerkleVerificationSecretProduct, format Debug/Display, and decode_receipt.
/// // Assert: Debug and Display contain zero secret bytes and decoded SecretWrapper exposes the exact 32-byte key.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, DecodeMerkleVerificationSecretParams, MerkleCodecKind,
///     MerkleCommitmentError, MerkleVerificationSecretForm, MerkleVerificationSecretProduct,
///     MerkleVerificationSecretProductConstructorParams, MerkleVerificationSecretView,
///     VERIFICATION_SECRET_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let raw_secret = *b"SECRET_VERIFICATION_KEY_32_BYTES";
/// let secret_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
///     },
///     secret_bytes: raw_secret.to_vec(),
/// })
/// .map_err(MerkleCommitmentError::SecretWrapper)?;
/// let form = MerkleVerificationSecretForm {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
///
/// // Act
/// let product = MerkleVerificationSecretProduct::try_new(
///     MerkleVerificationSecretProductConstructorParams {
///         form,
///         view: MerkleVerificationSecretView {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             verification_secret: secret_wrapper,
///         },
///     },
/// )?;
/// let debug_text = format!("{product:?}");
/// let display_text = format!("{product}");
/// let decoded = product.decode_receipt(DecodeMerkleVerificationSecretParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert!(!debug_text.contains("SECRET_VERIFICATION_KEY"));
/// assert!(!display_text.contains("SECRET_VERIFICATION_KEY"));
/// assert_eq!(decoded.view.scheme_id, CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(decoded.view.verification_secret.expose_secret_bytes(), &raw_secret);
/// # Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone)]
pub struct MerkleVerificationSecretProduct {
    pub(super) form: MerkleVerificationSecretForm,
    pub(super) encoded_secret: SecretWrapper,
}

/// Closed bounded form descriptor for [`MerkleOutboardProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MerkleOutboardForm {
    /// Public Option C1 plaintext outboard form unconditionally bound to [`CommitmentSchemeId::CtMerkle512_4kV1`].
    PlaintextPublic {
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Keyed-disclosure plaintext outboard form under `scheme_id`.
    PlaintextKeyed {
        /// Active deployment commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Ciphertext payload outboard form under `scheme_id`.
    Ciphertext {
        /// Active commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Verification sidecar outboard form under `scheme_id`.
    Sidecar {
        /// Active commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
}

/// Typed view for [`MerkleOutboardProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleOutboardView {
    /// Commitment scheme governing `root` and `outboard_bytes` parent-node width.
    pub scheme_id: CommitmentSchemeId,
    /// Optional plaintext-root disclosure mode (`Some(Public)` or `Some(Keyed)` on plaintext forms; `None` otherwise).
    pub disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Validated non-zero Merkle root commitment.
    pub root: MerkleRoot,
    /// Total committed object byte length matching `u64le(outboard_bytes[0..8])`.
    pub total_byte_length: u64,
    /// Pre-order Bao outboard payload (`8`-byte `u64le` header + `(total_leaf_count - 1) * parent_node_byte_length`).
    pub outboard_bytes: Vec<u8>,
}

/// Constructor parameters for [`MerkleOutboardProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleOutboardProductConstructorParams {
    /// Emitted closed outboard form descriptor.
    pub form: MerkleOutboardForm,
    /// Typed outboard view matching `form`.
    pub view: MerkleOutboardView,
}

/// Receipt-decoding parameters for [`MerkleOutboardProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeMerkleOutboardParams {
    /// Expected closed outboard form descriptor accepted by the consumer.
    pub accepted_form: MerkleOutboardForm,
}

/// Success return carrying the validated [`MerkleOutboardView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeMerkleOutboardSuccessReturn {
    /// Decoded typed outboard view matching `accepted_form`.
    pub view: MerkleOutboardView,
}

/// Owned boundary product wrapper holding a [`MerkleOutboardForm`] and private canonical wire encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleOutboardProduct {
    pub(super) form: MerkleOutboardForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`MerkleVerifiedSliceProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MerkleVerifiedSliceForm {
    /// Public Option C1 plaintext slice form unconditionally bound to [`CommitmentSchemeId::CtMerkle512_4kV1`].
    PlaintextPublic {
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Keyed-disclosure plaintext slice form under `scheme_id`.
    PlaintextKeyed {
        /// Active deployment commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Ciphertext payload slice form under `scheme_id`.
    Ciphertext {
        /// Active commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Verification sidecar slice form under `scheme_id`.
    Sidecar {
        /// Active commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
}

/// Typed view for [`MerkleVerifiedSliceProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleVerifiedSliceView {
    /// Commitment scheme governing leaf geometry and `proof_bytes` parent-node width.
    pub scheme_id: CommitmentSchemeId,
    /// Optional plaintext-root disclosure mode (`Some(Public)` or `Some(Keyed)` on plaintext forms; `None` otherwise).
    pub disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Validated non-zero Merkle root commitment.
    pub root: MerkleRoot,
    /// Total committed object byte length matching `u64le(proof_bytes[0..8])`.
    pub total_byte_length: u64,
    /// Zero-based starting byte offset of `slice_bytes` within the committed object.
    pub slice_start: u64,
    /// Zero-based index of the first spanned leaf.
    pub first_leaf_index: u64,
    /// Exact count of leaves spanned by `[slice_start .. slice_start + slice_bytes.len())` (`1` for `0`-byte root leaf).
    pub spanned_leaf_count: u32,
    /// Exact expected byte length of `last_leaf_index` verified prior to EOF exposure.
    pub final_leaf_byte_length: u32,
    /// Pre-order Bao parent-node proof slice (`8`-byte `u64le` header + spanned ancestor/interior parent nodes).
    pub proof_bytes: Vec<u8>,
    /// Verified payload bytes spanning `[slice_start .. slice_start + slice_bytes.len())`.
    pub slice_bytes: Vec<u8>,
}

/// Constructor parameters for [`MerkleVerifiedSliceProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleVerifiedSliceProductConstructorParams {
    /// Emitted closed verified-slice form descriptor.
    pub form: MerkleVerifiedSliceForm,
    /// Typed verified-slice view matching `form`.
    pub view: MerkleVerifiedSliceView,
}

/// Receipt-decoding parameters for [`MerkleVerifiedSliceProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeMerkleVerifiedSliceParams {
    /// Expected closed verified-slice form descriptor accepted by the consumer.
    pub accepted_form: MerkleVerifiedSliceForm,
}

/// Success return carrying the validated [`MerkleVerifiedSliceView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeMerkleVerifiedSliceSuccessReturn {
    /// Decoded typed verified-slice view matching `accepted_form`.
    pub view: MerkleVerifiedSliceView,
}

/// Owned boundary product wrapper holding a [`MerkleVerifiedSliceForm`] and private canonical wire encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleVerifiedSliceProduct {
    pub(super) form: MerkleVerifiedSliceForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Closed bounded form descriptor for [`MerkleCustodyChallengeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
/// // Covers: SW-04, CR-02, XA-01, BRANCH-CHALLENGE-PRODUCT-ENCODE-SUCCESS, BRANCH-CHALLENGE-PRODUCT-DECODE-SUCCESS
/// // Contract: MerkleCustodyChallengeProduct encodes a 9-level 4 KiB CT-MERKLE-512-4K-V1 5,256-byte audit packet and verifies relation against its Request.
/// // Arrange: 2 MiB (512-leaf) CtMerkle512_4kV1 challenge Request and matching 4096B leaf + 1160B path AuditPacket.
/// // Act: encode Request and AuditPacket and call decode_receipt with expected_request Some(&request).
/// // Assert: merkle_path_bytes.len() + leaf_bytes.len() equals 5,256 and relational decode_receipt succeeds.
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
///     assert_eq!(pkt.merkle_path_bytes.len() + pkt.leaf_bytes.len(), 5_256);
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
