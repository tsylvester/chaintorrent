//! Public `CT-MERKLE-512-4K-V1` constants, closed `CtMerkleCompressionMode`, `CtMerkleRoot64`,
//! `CtMerkleGeometry`, and `CtMerkleError` surface for [`super`].

use ct_boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use ct_canonical_frame::field_frame::{EndianBoundaryError, MERKLE_U64LE_BYTES};

/// Fixed `CT-MERKLE-512-4K-V1` leaf payload capacity in bytes (`4_096`, `4 KiB`).
pub const CT_MERKLE_LEAF_BYTES: usize = 4_096;

/// Fixed `CT-MERKLE-512-4K-V1` chaining-value and root commitment width in bytes (`64`, `512` bits).
pub const CT_MERKLE_CHAINING_VALUE_BYTES: usize = 64;

/// Fixed `CT-MERKLE-512-4K-V1` `(CV_L || CV_R)` parent-node width in bytes (`128`, `3.125%` of
/// `4 KiB` leaf width).
pub const CT_MERKLE_PARENT_NODE_BYTES: usize = 128;

/// Fixed `8`-byte `u64le(total_byte_length)` header prefix on outboards, slice proofs, and
/// inclusion paths (reusing [`MERKLE_U64LE_BYTES`] from [`ct_canonical_frame::field_frame`]).
pub const CT_MERKLE_HEADER_BYTES: usize = MERKLE_U64LE_BYTES;

/// Domain-separation prefix byte for leaf hashing (`0x00`).
pub const CT_MERKLE_LEAF_DOMAIN_BYTE: u8 = 0x00;

/// Domain-separation prefix byte for internal and root parent hashing (`0x01`).
pub const CT_MERKLE_PARENT_DOMAIN_BYTE: u8 = 0x01;

/// Non-root flag byte (`0x00`) in `b_root`.
pub const CT_MERKLE_NON_ROOT_FLAG_BYTE: u8 = 0x00;

/// Root flag byte (`0x01`) followed by `u64le(total_byte_length)` in `b_root`.
pub const CT_MERKLE_IS_ROOT_FLAG_BYTE: u8 = 0x01;

/// Empty `cSHAKE256` function-name `N` (`b""`).
pub const CT_MERKLE_CSHAKE_FUNCTION_NAME: &[u8] = b"";

/// Domain customization string `S` (`b"CT-MERKLE-512-4K-V1"`) for unkeyed `cSHAKE256-512` and
/// keyed `KMAC256` node compression.
pub const CT_MERKLE_TREE_CUSTOMIZATION: &[u8] = b"CT-MERKLE-512-4K-V1";

/// Domain customization string `S` (`b"plaintext-root-v1"`) deriving the `64`-byte Option H1
/// `KMAC256` tree key from a `32`-byte verification secret.
pub const CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION: &[u8] = b"plaintext-root-v1";

/// Required byte length of a keyed-mode `VerificationSecret` (`32`).
pub const CT_MERKLE_VERIFICATION_SECRET_BYTES: usize = 32;

/// Derived `512`-bit `KMAC256` tree key width in bytes (`64`).
pub const CT_MERKLE_DERIVED_TREE_KEY_BYTES: usize = 64;

/// Fixed `O(log N)` stack depth ceiling (`64` levels, enclosing all `u64`-addressable `4 KiB`-leaf
/// streams up to `2^52` leaves with zero heap growth).
pub const CT_MERKLE_MAX_STACK_DEPTH: usize = 64;

/// Maximum verified streaming slice payload width per slice proof (`1_048_576`, `1 MiB`).
pub const CT_MERKLE_MAX_VERIFIED_SLICE_BYTES: usize = 1_048_576;

/// Maximum boundary-leaf prefix or suffix witness byte width (`4_095`, `CT_MERKLE_LEAF_BYTES - 1`).
pub const CT_MERKLE_MAX_SLICE_BOUNDARY_WITNESS_BYTES: usize = 4_095;

/// Maximum pre-order Bao slice proof byte length (`524_288`, `512 KiB`).
pub const CT_MERKLE_MAX_SLICE_PROOF_BYTES: usize = 524_288;

/// Maximum single-leaf root-to-leaf inclusion proof path byte length (`16_384`, `16 KiB`).
pub const CT_MERKLE_MAX_INCLUSION_PATH_BYTES: usize = 16_384;

/// Default frame-aligned in-memory outboard byte ceiling (`2_096_128`, reserving `1_024` B inside
/// `2 MiB` `BS33` frames; streaming root commitments impose zero outboard ceiling).
pub const CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES: usize = 2_096_128;

/// Closed `CT-MERKLE-512-4K-V1` tree compression mode selector.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, CR-11, BRANCH-MERKLE-MODE-SPELLING-CODE-AND-ORDER
/// // Contract: CtMerkleCompressionMode maps UnkeyedCshake and KeyedKmac to canonical spellings, nonzero u8 wire codes, and verification-secret requirements.
/// // Arrange: CtMerkleCompressionMode::UnkeyedCshake and CtMerkleCompressionMode::KeyedKmac.
/// // Act: inspect name, wire_code, requires_verification_secret, try_from_name, and try_from_wire_code.
/// // Assert: UnkeyedCshake maps to ("unkeyed_cshake256_512", 1, false) and KeyedKmac maps to ("keyed_kmac256_512", 2, true).
/// use ct_crypto_merkle::merkle::{CtMerkleCompressionMode, CtMerkleError};
///
/// // Arrange
/// let unkeyed = CtMerkleCompressionMode::UnkeyedCshake;
/// let keyed = CtMerkleCompressionMode::KeyedKmac;
///
/// // Act
/// let admitted_unkeyed = CtMerkleCompressionMode::try_from_name(unkeyed.name())?;
/// let admitted_keyed = CtMerkleCompressionMode::try_from_wire_code(keyed.wire_code())?;
///
/// // Assert
/// assert_eq!(unkeyed.wire_code(), 1);
/// assert!(!unkeyed.requires_verification_secret());
/// assert_eq!(keyed.wire_code(), 2);
/// assert!(keyed.requires_verification_secret());
/// assert_eq!(admitted_unkeyed, unkeyed);
/// assert_eq!(admitted_keyed, keyed);
/// Ok::<(), CtMerkleError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleCompressionMode {
    /// Unkeyed `cSHAKE256-512` (`N = b""`, `S = b"CT-MERKLE-512-4K-V1"`, wire code `1_u8`).
    UnkeyedCshake,
    /// Keyed Option H1 `KMAC256` (`K = KMAC256(secret, b"", 512, b"plaintext-root-v1")`,
    /// `S = b"CT-MERKLE-512-4K-V1"`, wire code `2_u8`).
    KeyedKmac,
}

/// Two-arm boundary admission return type for [`CtMerkleCompressionMode`].
pub type CtMerkleCompressionModeAdmissionReturn = Result<CtMerkleCompressionMode, CtMerkleError>;

/// Constructor parameters for [`CtMerkleRoot64::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleRoot64ConstructorParams {
    /// Candidate non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub bytes: [u8; CT_MERKLE_CHAINING_VALUE_BYTES],
}

/// Parameters for [`CtMerkleRoot64::verify_empty_stream_root`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct VerifyEmptyStreamRootParams<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac`.
    pub verification_secret: Option<&'a SecretWrapper>,
}

/// Sealed non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment comparing in constant time via
/// `subtle::ConstantTimeEq`.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, SW-04, BRANCH-ROOT64-NONZERO-AND-CANONICAL-EMPTY-ROOT
/// // Contract: CtMerkleRoot64::canonical_unkeyed_empty_root returns the non-zero 0-byte empty-leaf root and verifies cleanly via is_canonical_unkeyed_empty_root and verify_empty_stream_root.
/// // Arrange: CtMerkleRoot64::canonical_unkeyed_empty_root() and an all-zero [0_u8; 64] candidate.
/// // Act: inspect is_canonical_unkeyed_empty_root, call verify_empty_stream_root, and attempt CtMerkleRoot64::try_new([0_u8; 64]).
/// // Assert: canonical empty root is non-zero and passes verification, while [0_u8; 64] is refused with AllZeroRoot.
/// use ct_crypto_merkle::merkle::{
///     CT_MERKLE_CHAINING_VALUE_BYTES, CtMerkleCompressionMode, CtMerkleError, CtMerkleRoot64,
///     CtMerkleRoot64ConstructorParams, VerifyEmptyStreamRootParams,
/// };
///
/// // Arrange
/// let empty_root = CtMerkleRoot64::canonical_unkeyed_empty_root();
///
/// // Act
/// let zero_attempt = CtMerkleRoot64::try_new(CtMerkleRoot64ConstructorParams {
///     bytes: [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES],
/// });
/// empty_root.verify_empty_stream_root(VerifyEmptyStreamRootParams {
///     compression_mode: CtMerkleCompressionMode::UnkeyedCshake,
///     verification_secret: None,
/// })?;
///
/// // Assert
/// assert!(empty_root.is_canonical_unkeyed_empty_root());
/// assert_eq!(zero_attempt, Err(CtMerkleError::AllZeroRoot));
/// Ok::<(), CtMerkleError>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialOrd, Ord)]
pub struct CtMerkleRoot64 {
    pub(super) bytes: [u8; CT_MERKLE_CHAINING_VALUE_BYTES],
}

/// Two-arm return type for [`CtMerkleRoot64::try_new`].
pub type CtMerkleRoot64Return = Result<CtMerkleRoot64, CtMerkleError>;

/// Two-arm verification outcome for [`CtMerkleRoot64::verify_empty_stream_root`].
pub type CtMerkleEmptyRootCheckReturn = Result<(), CtMerkleError>;

/// Parameters for [`CtMerkleGeometry::bounded_outboard_byte_length`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedOutboardLengthParams {
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Caller-configured maximum in-memory outboard byte ceiling.
    pub max_outboard_bytes: usize,
}

/// Two-arm return type for [`CtMerkleGeometry::bounded_outboard_byte_length`].
pub type BoundedOutboardLengthReturn = Result<usize, CtMerkleError>;

/// Leaf position parameters for [`CtMerkleGeometry::expected_leaf_byte_length`] and
/// [`CtMerkleGeometry::expected_inclusion_path_byte_length`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleLeafPositionParams {
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Zero-based leaf index (`0..total_leaf_count`).
    pub leaf_index: u64,
}

/// Byte-range parameters for [`CtMerkleGeometry::compute_slice_geometry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleSliceRangeParams {
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Zero-based starting byte offset of the slice.
    pub slice_start: u64,
    /// Requested verified slice byte length (`<= CT_MERKLE_MAX_VERIFIED_SLICE_BYTES`; `0` iff
    /// `total_byte_length == 0`).
    pub slice_byte_length: u32,
}

/// Checked leaf-interval, boundary-witness, and pre-order Bao proof geometry for a verified slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleSliceGeometry {
    /// Zero-based index of the first leaf spanned by the slice.
    pub first_leaf_index: u64,
    /// Zero-based index of the last leaf spanned by the slice.
    pub last_leaf_index: u64,
    /// Number of leaves spanned by `[first_leaf_index..=last_leaf_index]` (`>= 1`).
    pub spanned_leaf_count: u32,
    /// Expected byte width of `last_leaf_index` (`0` on `0`-byte object, else `1..=4_096`).
    pub final_leaf_byte_length: u32,
    /// Unclipped leading prefix byte count inside `first_leaf_index` (`0..=4_095`).
    pub leading_leaf_prefix_bytes: usize,
    /// Unclipped trailing suffix byte count inside `last_leaf_index` (`0..=4_095`).
    pub trailing_leaf_suffix_bytes: usize,
    /// Exact pre-order Bao slice proof byte length (`8 + parent_nodes * 128`).
    pub expected_proof_bytes: usize,
}

/// Two-arm return type for [`CtMerkleGeometry::compute_slice_geometry`].
pub type CtMerkleSliceGeometryReturn = Result<CtMerkleSliceGeometry, CtMerkleError>;

/// Pure overflow-checked `CT-MERKLE-512-4K-V1` tree, `3.125%` outboard, slice, and inclusion-path
/// geometry calculator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtMerkleGeometry;

/// Secret-free thread-safe error enumerating `CT-MERKLE-512-4K-V1` streaming, outboard, slice, and
/// inclusion-proof refusals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtMerkleError {
    /// Underlying `8`-byte `u64le` length header refusal from [`ct_canonical_frame::field_frame`].
    EndianBoundary(EndianBoundaryError),
    /// Boundary compression-mode name matched no variant in [`CtMerkleCompressionMode::ALL`].
    UnknownCompressionModeName {
        /// Unrecognized boundary compression-mode text.
        unrecognized_name: String,
    },
    /// Boundary compression-mode `u8` wire code matched no variant in
    /// [`CtMerkleCompressionMode::ALL`].
    UnknownCompressionModeWireCode {
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// `UnkeyedCshake` received an unexpected `Some(SecretWrapper)` verification secret.
    UnexpectedVerificationSecret,
    /// `KeyedKmac` omitted its required `32`-byte `VerificationSecret`.
    MissingVerificationSecret,
    /// `KeyedKmac` received a [`SecretWrapper`] whose [`SecretFormDescriptor`] was not a
    /// `MemoryOnly` `VerificationSecret`.
    InvalidVerificationSecretForm {
        /// Expected `32`-byte `MemoryOnly` `VerificationSecret` descriptor.
        expected: SecretFormDescriptor,
        /// Actual descriptor carried by the supplied [`SecretWrapper`].
        actual: SecretFormDescriptor,
    },
    /// `KeyedKmac` received a `VerificationSecret` whose byte length differed from `32`.
    VerificationSecretLengthMismatch {
        /// Required byte length (`32`).
        expected_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Candidate or computed `64`-byte Merkle root was all zeros (`[0_u8; 64]`).
    AllZeroRoot,
    /// Candidate `64`-byte root disagreed with the canonical `0`-byte empty-leaf root.
    EmptyLeafRootMismatch,
    /// Absorbing `chunk_bytes` would overflow `u64` stream length tracking.
    StreamLengthOverflow {
        /// Bytes absorbed prior to the overflowing chunk.
        absorbed_bytes: u64,
        /// Chunk byte length that overflowed `u64`.
        chunk_bytes: usize,
    },
    /// Streamed bytes exceeded the caller's `declared_total_bytes` bound.
    StreamExceedsDeclaredLength {
        /// Declared total byte length bound.
        declared_total_bytes: u64,
        /// Attempted cumulative byte length.
        attempted_total_bytes: u64,
    },
    /// Finalized or supplied object byte count differed from `declared_total_bytes`.
    DeclaredLengthMismatch {
        /// Declared total byte length.
        declared_total_bytes: u64,
        /// Actual total byte length observed.
        actual_total_bytes: u64,
    },
    /// `O(log N)` bounded stack exceeded [`CT_MERKLE_MAX_STACK_DEPTH`].
    StackDepthOverflow {
        /// Maximum stack slots (`64`).
        max_depth: usize,
    },
    /// Required pre-order outboard byte length exceeded `max_outboard_bytes` or `u64::MAX`.
    OutboardCapacityExceeded {
        /// Configured maximum in-memory outboard byte ceiling.
        max_outboard_bytes: usize,
        /// Required outboard byte length (`u64::MAX` on `u64` arithmetic overflow).
        required_outboard_bytes: u64,
    },
    /// Supplied outboard byte slice length disagreed with `8 + (total_leaf_count - 1) * 128`.
    OutboardByteLengthMismatch {
        /// Declared total object byte length.
        total_byte_length: u64,
        /// Expected pre-order outboard byte length.
        expected_outboard_bytes: usize,
        /// Actual outboard byte slice length.
        actual_outboard_bytes: usize,
    },
    /// Leading `u64le` outboard header disagreed with `expected_total_bytes`.
    OutboardHeaderLengthMismatch {
        /// Expected total object byte length.
        expected_total_bytes: u64,
        /// Decoded `u64le` header length prefix.
        header_total_bytes: u64,
    },
    /// Computed root chaining value disagreed with `expected_root` in constant time.
    OutboardRootMismatch {
        /// Total committed object byte length.
        total_byte_length: u64,
    },
    /// Internal parent node at pre-order `parent_node_index` disagreed with its children.
    OutboardParentChainingMismatch {
        /// Zero-based pre-order parent slot index.
        parent_node_index: u64,
        /// Total parent node count (`total_leaf_count - 1`).
        total_parent_nodes: u64,
    },
    /// Requested or candidate slice byte length exceeded [`CT_MERKLE_MAX_VERIFIED_SLICE_BYTES`]
    /// (`1 MiB`).
    SliceLengthExceedsCeiling {
        /// Maximum verified slice byte ceiling (`1_048_576`).
        max_slice_bytes: u32,
        /// Actual slice byte length supplied.
        actual_slice_bytes: usize,
    },
    /// Checked `slice_start + u64::from(slice_byte_length)` overflowed `u64`.
    SliceRangeOverflow {
        /// Slice start byte offset.
        slice_start: u64,
        /// Slice byte length.
        slice_byte_length: u32,
    },
    /// Non-empty object (`total_byte_length > 0`) requested a `0`-byte slice.
    EmptySliceOnNonEmptyObject {
        /// Non-zero total object byte length.
        total_byte_length: u64,
        /// Requested slice start offset.
        slice_start: u64,
    },
    /// Requested `(slice_start, slice_byte_length)` fell outside `0..=total_byte_length`.
    SliceOutOfBounds {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Requested slice start offset.
        slice_start: u64,
        /// Requested slice byte length.
        slice_byte_length: u32,
    },
    /// Boundary-leaf witness lengths disagreed with checked non-leaf-aligned prefix/suffix widths.
    SliceBoundaryWitnessLengthMismatch {
        /// Expected leading-leaf prefix byte length.
        expected_leading_prefix_bytes: usize,
        /// Actual leading-leaf prefix byte length supplied.
        actual_leading_prefix_bytes: usize,
        /// Expected trailing-leaf suffix byte length.
        expected_trailing_suffix_bytes: usize,
        /// Actual trailing-leaf suffix byte length supplied.
        actual_trailing_suffix_bytes: usize,
    },
    /// Pre-order Bao slice proof byte length disagreed with checked subtree geometry or exceeded
    /// [`CT_MERKLE_MAX_SLICE_PROOF_BYTES`].
    SliceProofByteLengthMismatch {
        /// Expected pre-order slice proof byte length.
        expected_proof_bytes: usize,
        /// Actual slice proof byte length supplied.
        actual_proof_bytes: usize,
    },
    /// Leading `u64le` header of `proof_bytes` disagreed with `expected_total_bytes`.
    SliceProofHeaderMismatch {
        /// Expected total object byte length.
        expected_total_bytes: u64,
        /// Decoded `u64le` header length prefix.
        header_total_bytes: u64,
    },
    /// Streamed candidate slice chunks exceeded `slice_byte_length`.
    SliceChunkExceedsDeclaredLength {
        /// Declared slice byte length.
        expected_slice_bytes: u32,
        /// Attempted cumulative streamed slice bytes.
        attempted_slice_bytes: u64,
    },
    /// `CtMerkleStreamingSliceVerifier::finalize` ran before all `slice_byte_length` bytes arrived.
    SliceIncompleteAtFinalize {
        /// Declared slice byte length.
        expected_slice_bytes: u32,
        /// Actual slice bytes streamed prior to `finalize`.
        actual_slice_bytes: u32,
    },
    /// Constant-time pre-order parent or leaf chaining-value authentication failed on a slice.
    SliceAuthenticationFailed {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Slice start byte offset.
        slice_start: u64,
        /// Slice byte length.
        slice_byte_length: u32,
    },
    /// Inclusion-proof `leaf_index` was `>= total_leaf_count`.
    InclusionLeafOutOfBounds {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Total leaf count (`>= 1`).
        total_leaf_count: u64,
        /// Out-of-bounds leaf index requested.
        leaf_index: u64,
    },
    /// Candidate leaf byte slice length disagreed with `expected_leaf_byte_length`.
    InclusionLeafByteLengthMismatch {
        /// Target leaf index.
        leaf_index: u64,
        /// Expected leaf byte length (`0` on `0`-byte root leaf, else `1..=4_096`).
        expected_leaf_bytes: u32,
        /// Actual leaf byte slice length supplied.
        actual_leaf_bytes: usize,
    },
    /// Single-leaf inclusion path byte length disagreed with `expected_inclusion_path_byte_length`.
    InclusionPathByteLengthMismatch {
        /// Target leaf index.
        leaf_index: u64,
        /// Expected inclusion path byte length (`8 + depth * 128`).
        expected_path_bytes: usize,
        /// Actual inclusion path byte length supplied.
        actual_path_bytes: usize,
    },
    /// Leading `u64le` header of `inclusion_path_bytes` disagreed with `expected_total_bytes`.
    InclusionPathHeaderMismatch {
        /// Expected total object byte length.
        expected_total_bytes: u64,
        /// Decoded `u64le` header length prefix.
        header_total_bytes: u64,
    },
    /// Constant-time root-to-leaf Merkle inclusion proof authentication failed.
    InclusionAuthenticationFailed {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Leaf index whose root-to-leaf verification failed.
        leaf_index: u64,
    },
}
