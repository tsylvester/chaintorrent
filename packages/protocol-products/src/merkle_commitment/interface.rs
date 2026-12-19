//! Public constants, closed identifiers, commitment value types, return type aliases, and secret-free error surface
//! for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapperError};
use canonical_codec::field_frame::{
    CanonicalCodecError, EndianBoundaryError, FieldKind, FieldValue,
};

use super::interface_products::{
    DecodeMerkleCustodyChallengeSuccessReturn, DecodeMerkleOutboardSuccessReturn,
    DecodeMerkleRootSuccessReturn, DecodeMerkleVerificationSecretSuccessReturn,
    DecodeMerkleVerifiedSliceSuccessReturn, MerkleCustodyChallengeProduct, MerkleOutboardProduct,
    MerkleRootProduct, MerkleVerificationSecretProduct, MerkleVerifiedSliceProduct,
};

/// Canonical byte width of a [`MerkleRoot`] commitment (`64`).
pub const MERKLE_ROOT_BYTE_LENGTH: usize = 64;

/// Canonical byte width of a keyed-disclosure verification secret (`32`).
pub const VERIFICATION_SECRET_BYTE_LENGTH: usize = 32;

/// Canonical byte width of a streaming custody-challenge nonce (`32`).
pub const CUSTODY_CHALLENGE_NONCE_BYTES: usize = 32;

/// Leaf chunk byte width for `CT-MERKLE-512-4K-V1` (`4_096`).
pub const CT_MERKLE_512_4K_LEAF_BYTES: usize = 4_096;

/// Chaining-value byte width for `CT-MERKLE-512-4K-V1` (`64`).
pub const CT_MERKLE_512_CHAINING_VALUE_BYTES: usize = 64;

/// Parent-node byte width for `CT-MERKLE-512-4K-V1` (`128`, `3.125%` outboard overhead).
pub const CT_MERKLE_512_PARENT_NODE_BYTES: usize = 128;

/// Leaf chunk byte width for `BLAKE3`/`Bao` `1 KiB` (`1_024`).
pub const BLAKE3_BAO_1K_LEAF_BYTES: usize = 1_024;

/// Chaining-value byte width for `BLAKE3`/`Bao` `1 KiB` (`32`).
pub const BLAKE3_BAO_CHAINING_VALUE_BYTES: usize = 32;

/// Parent-node byte width for `BLAKE3`/`Bao` `1 KiB` (`64`, `6.25%` outboard overhead).
pub const BLAKE3_BAO_PARENT_NODE_BYTES: usize = 64;

/// Maximum encoded frame byte ceiling for [`MerkleRootProduct`] (`256`).
pub const MAX_MERKLE_ROOT_ENCODED_BYTES: usize = 256;

/// Maximum encoded frame byte ceiling for [`MerkleVerificationSecretProduct`] (`128`).
pub const MAX_VERIFICATION_SECRET_ENCODED_BYTES: usize = 128;

/// Maximum pre-order Bao outboard byte payload length (`2_096_128`).
pub const MAX_OUTBOARD_PAYLOAD_BYTES: usize = 2_096_128;

/// Maximum encoded frame byte ceiling for [`MerkleOutboardProduct`] (`2_097_152`).
pub const MAX_MERKLE_OUTBOARD_ENCODED_BYTES: usize = 2_097_152;

/// Maximum byte length of each partial boundary-leaf witness vector (`4_095`, `CT_MERKLE_512_4K_LEAF_BYTES - 1`).
pub const MAX_SLICE_BOUNDARY_WITNESS_BYTES: usize = 4_095;

/// Maximum pre-order Bao slice proof byte length (`524_288`).
pub const MAX_SLICE_PROOF_BYTES: usize = 524_288;

/// Maximum verified slice payload byte length (`1_048_576`).
pub const MAX_VERIFIED_SLICE_BYTES: usize = 1_048_576;

/// Maximum encoded frame byte ceiling for [`MerkleVerifiedSliceProduct`] (`2_097_152`).
pub const MAX_MERKLE_SLICE_ENCODED_BYTES: usize = 2_097_152;

/// Maximum encoded frame byte ceiling for a `Request`-phase [`MerkleCustodyChallengeProduct`] (`512`).
pub const MAX_CUSTODY_CHALLENGE_REQUEST_ENCODED_BYTES: usize = 512;

/// Maximum challenged single-leaf payload byte length (`4_096`).
pub const MAX_CHALLENGE_LEAF_BYTES: usize = 4_096;

/// Maximum single-leaf root-to-leaf Bao path byte length (`16_384`).
pub const MAX_CHALLENGE_PATH_BYTES: usize = 16_384;

/// Maximum encoded frame byte ceiling for an `AuditPacket`-phase [`MerkleCustodyChallengeProduct`] (`65_536`).
pub const MAX_CUSTODY_CHALLENGE_AUDIT_PACKET_ENCODED_BYTES: usize = 65_536;

/// Closed identifier for every verified-streaming Merkle commitment scheme supported across protocol boundaries.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v4, XA-01@v4, BRANCH-SCHEME-ID-NAME, BRANCH-SCHEME-ID-WIRE-CODE, BRANCH-SCHEME-ID-GEOMETRY-CONSTANTS
/// // Contract: CommitmentSchemeId maps CtMerkle512_4kV1 and Blake3Bao1k to distinct spellings, wire codes, and Bao widths.
/// // Arrange: both closed CommitmentSchemeId variants.
/// // Act: inspect name, wire_code, leaf_byte_length, chaining_value_byte_length, and parent_node_byte_length.
/// // Assert: CtMerkle512_4kV1 yields ("ct_merkle_512_4k_v1", 1, 4096, 64, 128) and Blake3Bao1k yields ("blake3_bao_1k", 2, 1024, 32, 64).
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let ct512 = CommitmentSchemeId::CtMerkle512_4kV1;
/// let bao1k = CommitmentSchemeId::Blake3Bao1k;
///
/// // Act
/// let ct512_tuple = (
///     ct512.name(),
///     ct512.wire_code(),
///     ct512.leaf_byte_length(),
///     ct512.chaining_value_byte_length(),
///     ct512.parent_node_byte_length(),
/// );
/// let bao1k_tuple = (
///     bao1k.name(),
///     bao1k.wire_code(),
///     bao1k.leaf_byte_length(),
///     bao1k.chaining_value_byte_length(),
///     bao1k.parent_node_byte_length(),
/// );
///
/// // Assert
/// assert_eq!(ct512_tuple, ("ct_merkle_512_4k_v1", 1_u8, 4_096, 64, 128));
/// assert_eq!(bao1k_tuple, ("blake3_bao_1k", 2_u8, 1_024, 32, 64));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommitmentSchemeId {
    /// Post-quantum `512`-bit `4 KiB`-leaf verified-streaming commitment scheme (`"ct_merkle_512_4k_v1"`, wire code `1`).
    CtMerkle512_4kV1,
    /// `256`-bit `BLAKE3`/`Bao` `1 KiB`-leaf verified-streaming commitment scheme (`"blake3_bao_1k"`, wire code `2`).
    Blake3Bao1k,
}

/// Object-length and zero-based leaf-index parameters for single-leaf geometry calculations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LeafGeometryParams {
    /// Total byte length of the committed object (`0` denotes the single empty root leaf).
    pub total_byte_length: u64,
    /// Zero-based index of the leaf within `0..total_leaf_count(total_byte_length)`.
    pub leaf_index: u64,
}

/// Object-length and inclusive `[first_leaf_index..=last_leaf_index]` interval parameters for Bao slice-proof sizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SliceGeometryParams {
    /// Total byte length of the committed object.
    pub total_byte_length: u64,
    /// Zero-based first spanned leaf index (`first_leaf_index <= last_leaf_index`).
    pub first_leaf_index: u64,
    /// Zero-based inclusive final spanned leaf index (`last_leaf_index < total_leaf_count(total_byte_length)`).
    pub last_leaf_index: u64,
}

/// Closed Option C1 plaintext-root disclosure mode identifier.
///
/// # Examples
///
/// ```
/// // Covers: EC-02@v3, XA-01@v4, BRANCH-DISCLOSURE-MODE-NAME-AND-WIRE-CODE, BRANCH-DISCLOSURE-MODE-ADMIT-KNOWN
/// // Contract: PlaintextRootDisclosureMode maps Public, Keyed, and Absent to distinct spellings and wire codes round-trip.
/// // Arrange: PlaintextRootDisclosureMode::ALL.
/// // Act: project name and wire_code and admit back through try_from_name and try_from_wire_code.
/// // Assert: spellings are ("public", "keyed", "absent"), wire codes are (1, 2, 3), and admission round-trips every variant.
/// use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
///
/// // Arrange
/// let all = PlaintextRootDisclosureMode::ALL;
///
/// // Act
/// let projected: Vec<(&'static str, u8)> = all.iter().map(|m| (m.name(), m.wire_code())).collect();
///
/// // Assert
/// assert_eq!(projected, vec![("public", 1_u8), ("keyed", 2_u8), ("absent", 3_u8)]);
/// for mode in all {
///     assert_eq!(PlaintextRootDisclosureMode::try_from_name(mode.name()), Ok(mode));
///     assert_eq!(PlaintextRootDisclosureMode::try_from_wire_code(mode.wire_code()), Ok(mode));
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlaintextRootDisclosureMode {
    /// Public universal `CT-MERKLE-512-4K-V1` plaintext-root identity (`"public"`, wire code `1`).
    Public,
    /// Keyed-hash verification-secret-bound plaintext-root commitment (`"keyed"`, wire code `2`).
    Keyed,
    /// Zero-sentinel absent plaintext-root disclosure (`"absent"`, wire code `3`).
    Absent,
}

/// Closed canonical wire-codec selector choosing self-tagged [`canonical_codec::field_frame`] framing or
/// `32`-byte word [`canonical_codec::evm_abi`] framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MerkleCodecKind {
    /// Deterministic self-tagged byte-frame wire encoding (`"field_frame"`, wire code `1`).
    FieldFrame,
    /// Deterministic `32`-byte word canonical EVM ABI encoding (`"evm_abi"`, wire code `2`).
    EvmAbi,
}

/// Closed target-object role identifier carried by Merkle root, outboard, and verified-slice product forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MerkleObjectRole {
    /// Plaintext content object commitment (`"plaintext"`, wire code `1`).
    Plaintext,
    /// Encrypted ciphertext payload commitment (`"ciphertext"`, wire code `2`).
    Ciphertext,
    /// Verification sidecar object commitment (`"sidecar"`, wire code `3`).
    Sidecar,
    /// Settlement or voucher claim-set tree commitment (`"claim_set"`, wire code `4`).
    ClaimSet,
}

/// Closed additive encoding-version identifier governing private canonical encodings across all five product wrappers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MerkleCommitmentEncodingVersion {
    /// Initial `1`-byte additive wire version (`"v1"`, wire tag `1_u8`).
    V1,
    /// Additive `1`-byte wire version (`"v2"`, wire tag `2_u8`) carrying boundary-leaf witness vectors on verified slices.
    V2,
}

/// Constructor input for [`MerkleRoot::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleRootConstructorParams {
    /// Commitment scheme governing canonical non-zero and padding rules for `bytes`.
    pub scheme_id: CommitmentSchemeId,
    /// Fixed `64`-byte canonical root buffer (`[0..32]` active + `[32..64]` zero-padded under `Blake3Bao1k`).
    pub bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
}

/// Borrowed `FieldValue` admission parameters for [`MerkleRoot::try_from_field_value`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleRootFromFieldValueParams<'a> {
    /// Target commitment scheme under which `field_value` is validated.
    pub scheme_id: CommitmentSchemeId,
    /// Candidate field value expected to be [`FieldValue::Bytes64`].
    pub field_value: &'a FieldValue,
}

/// Validated non-zero `64`-byte Merkle commitment value object.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v4, XA-01@v4, BRANCH-MERKLE-ROOT-VALID, BRANCH-MERKLE-ROOT-FROM-FIELD-VALUE-DELEGATE
/// // Contract: MerkleRoot::try_new admits canonical non-zero CtMerkle512_4kV1 and zero-padded Blake3Bao1k roots and round-trips FieldValue::Bytes64.
/// // Arrange: 64-byte CtMerkle512_4kV1 payload and 32-byte-active zero-padded Blake3Bao1k payload.
/// // Act: construct both MerkleRoot values and round-trip through to_field_value and try_from_field_value.
/// // Assert: scheme_id, as_bytes, to_bytes, and FieldValue::Bytes64 round-trip match identically.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootFromFieldValueParams,
/// };
///
/// // Arrange
/// let ct_bytes = [0x33_u8; MERKLE_ROOT_BYTE_LENGTH];
/// let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
/// bao_bytes[..32].copy_from_slice(&[0x77_u8; 32]);
///
/// // Act
/// let ct_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: ct_bytes,
/// })?;
/// let bao_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     bytes: bao_bytes,
/// })?;
/// let field_val = bao_root.to_field_value();
/// let recovered = MerkleRoot::try_from_field_value(MerkleRootFromFieldValueParams {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     field_value: &field_val,
/// })?;
///
/// // Assert
/// assert_eq!(ct_root.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(ct_root.as_bytes(), &ct_bytes);
/// assert_eq!(bao_root.to_bytes(), bao_bytes);
/// assert_eq!(recovered, bao_root);
/// # Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MerkleRoot {
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
}

/// Constructor input for [`PlaintextRootCommitment::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlaintextRootCommitmentConstructorParams {
    /// Option C1 plaintext disclosure mode (`Public`, `Keyed`, or `Absent`).
    pub disclosure_mode: PlaintextRootDisclosureMode,
    /// Active deployment commitment scheme applied when `disclosure_mode` is `Keyed`.
    pub deployment_scheme_id: CommitmentSchemeId,
    /// Canonical `64`-byte root payload (or `[0_u8; 64]` absence sentinel when `Absent`).
    pub root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
}

/// Decoupled Option C1 plaintext-root value object enforcing universal `CtMerkle512_4kV1` identity on `Public`,
/// deployment-scheme validation on `Keyed`, and `[0_u8; 64]` sentinel on `Absent`.
///
/// # Examples
///
/// ```
/// // Covers: EC-02@v3, CR-02@v4, BRANCH-PLAINTEXT-COMMITMENT-PUBLIC-VALID-OR-REFUSED, BRANCH-PLAINTEXT-COMMITMENT-ABSENT-VALID
/// // Contract: PlaintextRootCommitment enforces CtMerkle512_4kV1 under Public regardless of deployment_scheme_id and zero sentinel under Absent.
/// // Arrange: non-zero 64-byte root paired with Blake3Bao1k deployment_scheme_id under Public, and all-zero bytes under Absent.
/// // Act: construct both PlaintextRootCommitment instances.
/// // Assert: Public carries Some(MerkleRoot) with CtMerkle512_4kV1 and Absent carries None with [0_u8; 64] wire_root_bytes.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError,
///     PlaintextRootCommitment, PlaintextRootCommitmentConstructorParams,
///     PlaintextRootDisclosureMode,
/// };
///
/// // Arrange
/// let public_bytes = [0x91_u8; MERKLE_ROOT_BYTE_LENGTH];
///
/// // Act
/// let public_commitment = PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
///     disclosure_mode: PlaintextRootDisclosureMode::Public,
///     deployment_scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     root_bytes: public_bytes,
/// })?;
/// let absent_commitment = PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
///     disclosure_mode: PlaintextRootDisclosureMode::Absent,
///     deployment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     root_bytes: [0_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
///
/// // Assert
/// assert_eq!(
///     public_commitment.root().map(|r| r.scheme_id()),
///     Some(CommitmentSchemeId::CtMerkle512_4kV1)
/// );
/// assert_eq!(public_commitment.wire_root_bytes(), public_bytes);
/// assert_eq!(absent_commitment.disclosure_mode(), PlaintextRootDisclosureMode::Absent);
/// assert_eq!(absent_commitment.root(), None);
/// assert_eq!(absent_commitment.wire_root_bytes(), [0_u8; MERKLE_ROOT_BYTE_LENGTH]);
/// # Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlaintextRootCommitment {
    pub(super) disclosure_mode: PlaintextRootDisclosureMode,
    pub(super) root: Option<MerkleRoot>,
}

/// Secret-free uniquely owned thread-safe error surface for Merkle commitment identifiers, value types, and products.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerkleCommitmentError {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] error.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`canonical_codec::field_frame::EndianBoundaryError`] on `u64le` length-prefix checks.
    EndianBoundary(EndianBoundaryError),
    /// Underlying [`canonical_codec::field_frame`] or [`canonical_codec::evm_abi`] framing error.
    CanonicalCodec(CanonicalCodecError),
    /// Product wrapper carried a `0`-byte canonical encoding lacking the leading version wire tag.
    EmptyCanonicalEncoding,
    /// Product wrapper or boundary wire tag matched no variant in [`MerkleCommitmentEncodingVersion::ALL`].
    UnsupportedEncodingVersion {
        /// Unrecognized or zero encoding-version wire tag.
        unsupported_wire_tag: u8,
    },
    /// Boundary text matched no closed [`CommitmentSchemeId`] spelling.
    UnknownCommitmentSchemeName {
        /// Unrecognized commitment-scheme boundary text.
        unrecognized_name: String,
    },
    /// Wire code matched no closed [`CommitmentSchemeId`] wire code.
    UnknownCommitmentSchemeWireCode {
        /// Unrecognized commitment-scheme wire code.
        unrecognized_wire_code: u8,
    },
    /// Boundary text matched no closed [`PlaintextRootDisclosureMode`] spelling.
    UnknownDisclosureModeName {
        /// Unrecognized disclosure-mode boundary text.
        unrecognized_name: String,
    },
    /// Wire code matched no closed [`PlaintextRootDisclosureMode`] wire code.
    UnknownDisclosureModeWireCode {
        /// Unrecognized disclosure-mode wire code.
        unrecognized_wire_code: u8,
    },
    /// Boundary text matched no closed [`MerkleCodecKind`] spelling.
    UnknownCodecKindName {
        /// Unrecognized codec-kind boundary text.
        unrecognized_name: String,
    },
    /// Wire code matched no closed [`MerkleCodecKind`] wire code.
    UnknownCodecKindWireCode {
        /// Unrecognized codec-kind wire code.
        unrecognized_wire_code: u8,
    },
    /// Non-`Bytes64` [`FieldValue`] supplied to [`MerkleRoot::try_from_field_value`].
    UnexpectedRootFieldKind {
        /// Observed [`FieldKind`] on the rejected field value.
        actual_kind: FieldKind,
    },
    /// All-zero active root bytes supplied for `scheme_id`.
    AllZeroMerkleRoot {
        /// Commitment scheme whose active root bytes were all zero.
        scheme_id: CommitmentSchemeId,
    },
    /// Non-zero trailing `[32..64]` padding supplied under [`CommitmentSchemeId::Blake3Bao1k`].
    NonCanonicalBlake3RootPadding,
    /// Non-`CtMerkle512_4kV1` scheme supplied for an Option C1 `Public` plaintext commitment or product.
    PublicPlaintextRequiresCtMerkle512 {
        /// Non-`CtMerkle512_4kV1` scheme supplied.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Non-zero `64`-byte root payload paired with [`PlaintextRootDisclosureMode::Absent`].
    AbsentPlaintextCarriesNonZeroRoot,
    /// Wrapper form descriptor disagreed with `accepted_form` on `decode_receipt`.
    FormDescriptorMismatch,
    /// Typed view variant or metadata disagreed with `form` on `try_new`.
    ViewDoesNotMatchForm,
    /// Decoded wire header tag disagreed with `accepted_form` metadata.
    EncodedHeaderTagMismatch,
    /// Canonical re-encoding of decoded frame disagreed with stored wire bytes.
    NonCanonicalReencoding,
    /// Verification secret wrapper carried wrong [`SecretFormDescriptor`] or declared byte width.
    InvalidVerificationSecretDescriptor {
        /// Expected byte length (`32` on input view).
        expected_byte_length: usize,
        /// Actual [`SecretFormDescriptor`] carried by the rejected wrapper.
        actual_descriptor: SecretFormDescriptor,
    },
    /// Degenerate all-zero `32`-byte verification secret was supplied or decoded.
    AllZeroVerificationSecret,
    /// Outboard `u64le` length prefix disagreed with `total_byte_length`.
    OutboardLengthPrefixMismatch {
        /// Declared `total_byte_length`.
        declared_total_bytes: u64,
        /// `u64le` prefix decoded from `outboard_bytes[0..8]`.
        prefix_total_bytes: u64,
    },
    /// Required pre-order outboard byte count exceeded [`MAX_OUTBOARD_PAYLOAD_BYTES`].
    OutboardExceedsMaxPayloadBytes {
        /// Maximum admissible outboard payload length ([`MAX_OUTBOARD_PAYLOAD_BYTES`]).
        max_payload_bytes: usize,
        /// Required byte length for `total_byte_length`.
        required_payload_bytes: u64,
    },
    /// Actual `outboard_bytes.len()` disagreed with `8 + (total_leaf_count - 1) * parent_node_byte_length`.
    OutboardByteLengthMismatch {
        /// Expected pre-order outboard byte length.
        expected_bytes: usize,
        /// Actual `outboard_bytes.len()`.
        actual_bytes: usize,
    },
    /// Verified-slice byte range violated `0`-byte root-leaf or `1..=MAX_VERIFIED_SLICE_BYTES` object bounds.
    SliceRangeOutOfBounds {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Starting byte offset of the slice.
        slice_start: u64,
        /// Byte length of `slice_bytes`.
        slice_byte_length: usize,
    },
    /// Slice `(first_leaf_index, spanned_leaf_count)` disagreed with the spanned leaf interval.
    SliceLeafGeometryMismatch {
        /// Expected first spanned leaf index.
        expected_first_leaf_index: u64,
        /// Actual `first_leaf_index`.
        actual_first_leaf_index: u64,
        /// Expected count of spanned leaves.
        expected_spanned_leaves: u32,
        /// Actual `spanned_leaf_count`.
        actual_spanned_leaves: u32,
    },
    /// Slice `final_leaf_byte_length` disagreed with `expected_leaf_byte_length` on `last_leaf_index`.
    SliceFinalLeafLengthMismatch {
        /// Expected byte length of the final spanned leaf.
        expected_final_leaf_bytes: u32,
        /// Actual `final_leaf_byte_length`.
        actual_final_leaf_bytes: u32,
    },
    /// Slice boundary-leaf witness byte vector lengths disagreed with expected partial boundary-leaf witness lengths.
    SliceBoundaryWitnessLengthMismatch {
        /// Expected byte length of `leading_leaf_prefix_bytes`.
        expected_leading_prefix_bytes: usize,
        /// Actual byte length of `leading_leaf_prefix_bytes`.
        actual_leading_prefix_bytes: usize,
        /// Expected byte length of `trailing_leaf_suffix_bytes`.
        expected_trailing_suffix_bytes: usize,
        /// Actual byte length of `trailing_leaf_suffix_bytes`.
        actual_trailing_suffix_bytes: usize,
    },
    /// Slice `proof_bytes[0..8]` `u64le` prefix disagreed with `total_byte_length`.
    SliceProofLengthPrefixMismatch {
        /// Declared `total_byte_length`.
        declared_total_bytes: u64,
        /// `u64le` prefix decoded from `proof_bytes[0..8]`.
        prefix_total_bytes: u64,
    },
    /// Slice `proof_bytes.len()` disagreed with exact Bao pre-order parent-node byte count.
    SliceProofByteLengthMismatch {
        /// Expected slice proof byte length.
        expected_proof_bytes: usize,
        /// Actual `proof_bytes.len()`.
        actual_proof_bytes: usize,
    },
    /// Degenerate all-zero `32`-byte custody-challenge nonce was supplied or decoded.
    AllZeroChallengeNonce,
    /// `challenged_leaf_index` was greater than or equal to `total_leaf_count`.
    ChallengeLeafIndexOutOfBounds {
        /// Total leaf count for `total_byte_length`.
        total_leaf_count: u64,
        /// Rejected `challenged_leaf_index`.
        challenged_leaf_index: u64,
    },
    /// Challenge expected or actual leaf byte length disagreed with `expected_leaf_byte_length`.
    ChallengeLeafByteLengthMismatch {
        /// Expected leaf byte length at `challenged_leaf_index`.
        expected_leaf_bytes: u32,
        /// Actual `expected_leaf_byte_length` (`Request`) or `leaf_bytes.len()` (`AuditPacket`).
        actual_leaf_bytes: u32,
    },
    /// Audit-packet `merkle_path_bytes[0..8]` `u64le` prefix disagreed with `total_byte_length`.
    ChallengePathLengthPrefixMismatch {
        /// Declared `total_byte_length`.
        declared_total_bytes: u64,
        /// `u64le` prefix decoded from `merkle_path_bytes[0..8]`.
        prefix_total_bytes: u64,
    },
    /// Audit-packet `merkle_path_bytes.len()` disagreed with exact single-leaf left-balanced Bao path length.
    ChallengePathByteLengthMismatch {
        /// Expected single-leaf path byte length.
        expected_path_bytes: usize,
        /// Actual `merkle_path_bytes.len()`.
        actual_path_bytes: usize,
    },
    /// `AuditPacket` disagreed with `expected_request` during relational custody-challenge decoding.
    CustodyChallengeRelationMismatch,
}

/// Two-arm outcome returned by [`CommitmentSchemeId::try_from_name`] and [`CommitmentSchemeId::try_from_wire_code`].
pub type CommitmentSchemeIdAdmitReturn = Result<CommitmentSchemeId, MerkleCommitmentError>;

/// Two-arm outcome returned by [`PlaintextRootDisclosureMode::try_from_name`] and [`PlaintextRootDisclosureMode::try_from_wire_code`].
pub type PlaintextRootDisclosureModeAdmitReturn =
    Result<PlaintextRootDisclosureMode, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleCodecKind::try_from_name`] and [`MerkleCodecKind::try_from_wire_code`].
pub type MerkleCodecKindAdmitReturn = Result<MerkleCodecKind, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleCommitmentEncodingVersion::try_from_wire_tag`] and `TryFrom<u8>`.
pub type MerkleCommitmentEncodingVersionAdmitReturn =
    Result<MerkleCommitmentEncodingVersion, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleRoot::try_new`] and [`MerkleRoot::try_from_field_value`].
pub type MerkleRootTryNewReturn = Result<MerkleRoot, MerkleCommitmentError>;

/// Two-arm outcome returned by [`PlaintextRootCommitment::try_new`].
pub type PlaintextRootCommitmentTryNewReturn =
    Result<PlaintextRootCommitment, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleRootProduct::try_new`].
pub type MerkleRootProductTryNewReturn = Result<MerkleRootProduct, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleRootProduct::decode_receipt`].
pub type DecodeMerkleRootReturn = Result<DecodeMerkleRootSuccessReturn, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleVerificationSecretProduct::try_new`].
pub type MerkleVerificationSecretProductTryNewReturn =
    Result<MerkleVerificationSecretProduct, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleVerificationSecretProduct::keyed_digest`].
pub type MerkleKeyedDigestReturn = Result<KeyedDigest, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleVerificationSecretProduct::decode_receipt`].
pub type DecodeMerkleVerificationSecretReturn =
    Result<DecodeMerkleVerificationSecretSuccessReturn, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleOutboardProduct::try_new`].
pub type MerkleOutboardProductTryNewReturn = Result<MerkleOutboardProduct, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleOutboardProduct::decode_receipt`].
pub type DecodeMerkleOutboardReturn =
    Result<DecodeMerkleOutboardSuccessReturn, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleVerifiedSliceProduct::try_new`].
pub type MerkleVerifiedSliceProductTryNewReturn =
    Result<MerkleVerifiedSliceProduct, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleVerifiedSliceProduct::decode_receipt`].
pub type DecodeMerkleVerifiedSliceReturn =
    Result<DecodeMerkleVerifiedSliceSuccessReturn, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleCustodyChallengeProduct::try_new`].
pub type MerkleCustodyChallengeProductTryNewReturn =
    Result<MerkleCustodyChallengeProduct, MerkleCommitmentError>;

/// Two-arm outcome returned by [`MerkleCustodyChallengeProduct::decode_receipt`].
pub type DecodeMerkleCustodyChallengeReturn =
    Result<DecodeMerkleCustodyChallengeSuccessReturn, MerkleCommitmentError>;

pub use super::interface_ct_root::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, CtMerkle512RootTryNewReturn,
    MerkleRootNarrowing,
};
