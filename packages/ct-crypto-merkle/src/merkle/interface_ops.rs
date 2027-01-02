//! `O(log N)` bounded-stack streaming commitment writers, verified-streaming slice reader,
//! single-leaf inclusion proof structs, and four-slot dispatch types for [`super`].

use ct_boundary_wrappers::secret_wrapper::SecretWrapper;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::interface::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_LEAF_BYTES,
    CT_MERKLE_MAX_STACK_DEPTH, CtMerkleCompressionMode, CtMerkleError, CtMerkleRoot64,
    CtMerkleSliceGeometry,
};

#[derive(Clone, Copy)]
pub(super) struct CtMerkleStackNode {
    pub(super) first_leaf: u64,
    pub(super) sub_leaves: u64,
    pub(super) chaining_value: [u8; CT_MERKLE_CHAINING_VALUE_BYTES],
}

impl Zeroize for CtMerkleStackNode {
    fn zeroize(&mut self) {
        self.first_leaf = 0;
        self.sub_leaves = 0;
        self.chaining_value.zeroize();
    }
}

#[derive(Clone, Copy)]
pub(super) struct VerifySubtreeFrame {
    pub(super) first_leaf: u64,
    pub(super) sub_leaves: u64,
    pub(super) is_root: bool,
    pub(super) expected_cv: [u8; CT_MERKLE_CHAINING_VALUE_BYTES],
}

impl Zeroize for VerifySubtreeFrame {
    fn zeroize(&mut self) {
        self.first_leaf = 0;
        self.sub_leaves = 0;
        self.is_root = false;
        self.expected_cv.zeroize();
    }
}

/// Zeroize-on-drop `64`-byte derived Option H1 `KMAC256` tree key.
pub(super) struct DerivedTreeKey(pub(super) [u8; CT_MERKLE_DERIVED_TREE_KEY_BYTES]);

impl Drop for DerivedTreeKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for DerivedTreeKey {}

pub(super) enum TreeHasher {
    Unkeyed,
    Keyed(DerivedTreeKey),
}

pub(super) struct ParentNodeSlices<'a> {
    pub(super) node_bytes: &'a [u8],
    pub(super) left_cv: &'a [u8],
    pub(super) right_cv: &'a [u8],
}

/// Constructor parameters for [`CtMerkleStreamingHasher::try_new`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleStreamingHasherConstructorParams<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Optional exact byte-length bound enforced during `update` and `finalize`.
    pub declared_total_bytes: Option<u64>,
}

/// Borrowed byte chunk payload for incremental streaming writers and verifiers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CtMerkleStreamChunkPayload<'a> {
    /// Arbitrary-length input chunk (`0` or more bytes).
    pub chunk_bytes: &'a [u8],
}

/// Cumulative progress snapshot returned by [`CtMerkleStreamingHasher::update`] and
/// [`CtMerkleStreamingOutboardWriter::update`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleStreamProgress {
    /// Total stream bytes absorbed so far.
    pub absorbed_byte_length: u64,
    /// Number of complete non-root `4 KiB` leaves hashed so far.
    pub completed_leaf_count: u64,
    /// Current `O(log N)` stack occupancy (`0..=CT_MERKLE_MAX_STACK_DEPTH`).
    pub stack_depth: usize,
}

/// Two-arm return type for streaming `update` calls.
pub type CtMerkleStreamProgressReturn = Result<CtMerkleStreamProgress, CtMerkleError>;

/// Finalized `CT-MERKLE-512-4K-V1` root commitment and stream geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleFinalizedCommitment {
    /// Non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub root: CtMerkleRoot64,
    /// Total committed stream byte length (`0..=u64::MAX`).
    pub total_byte_length: u64,
    /// Total leaf count (`1` for `0` B, else `total_byte_length.div_ceil(4_096)`).
    pub total_leaf_count: u64,
}

/// Two-arm return type for [`CtMerkleStreamingHasher::finalize`].
pub type CtMerkleFinalizedCommitmentReturn = Result<CtMerkleFinalizedCommitment, CtMerkleError>;

/// Incremental `O(log N)` bounded-stack `CT-MERKLE-512-4K-V1` root commitment writer/finalizer
/// with zero heap growth and zero `64 MiB` monolithic buffer ceiling.
pub struct CtMerkleStreamingHasher {
    pub(super) hasher: TreeHasher,
    pub(super) declared_total_bytes: Option<u64>,
    pub(super) stack: [CtMerkleStackNode; CT_MERKLE_MAX_STACK_DEPTH],
    pub(super) stack_len: usize,
    pub(super) leaf_buffer: [u8; CT_MERKLE_LEAF_BYTES],
    pub(super) leaf_buffer_len: usize,
    pub(super) completed_leaves: u64,
    pub(super) absorbed_bytes: u64,
}

/// Two-arm return type for [`CtMerkleStreamingHasher::try_new`].
pub type CtMerkleStreamingHasherReturn = Result<CtMerkleStreamingHasher, CtMerkleError>;

/// Constructor parameters for [`CtMerkleStreamingOutboardWriter::try_new`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleStreamingOutboardWriterConstructorParams<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Declared total stream byte length bound into the `8`-byte outboard header and root flag.
    pub declared_total_bytes: u64,
    /// Caller-configured maximum in-memory outboard byte allocation ceiling.
    pub max_outboard_bytes: usize,
}

/// Finalized `CT-MERKLE-512-4K-V1` root commitment and `3.125%` pre-order Bao outboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleBuiltOutboard {
    /// Non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub root: CtMerkleRoot64,
    /// Total committed stream byte length.
    pub total_byte_length: u64,
    /// Total leaf count (`>= 1`).
    pub total_leaf_count: u64,
    /// Pre-order Bao outboard (`8`-byte `u64le` header + `(total_leaf_count - 1) * 128` B).
    pub outboard_bytes: Vec<u8>,
}

/// Two-arm return type for [`CtMerkleStreamingOutboardWriter::finalize`].
pub type CtMerkleBuiltOutboardReturn = Result<CtMerkleBuiltOutboard, CtMerkleError>;

/// Incremental `O(log N)` bounded-stack pre-order Bao outboard writer placing `(CV_L || CV_R)`
/// parent nodes directly into their pre-order outboard slots without buffering `object_bytes`.
pub struct CtMerkleStreamingOutboardWriter {
    pub(super) hasher: TreeHasher,
    pub(super) declared_total_bytes: u64,
    pub(super) total_leaf_count: u64,
    pub(super) stack: [CtMerkleStackNode; CT_MERKLE_MAX_STACK_DEPTH],
    pub(super) stack_len: usize,
    pub(super) leaf_buffer: [u8; CT_MERKLE_LEAF_BYTES],
    pub(super) leaf_buffer_len: usize,
    pub(super) completed_leaves: u64,
    pub(super) absorbed_bytes: u64,
    pub(super) outboard_bytes: Vec<u8>,
}

/// Two-arm return type for [`CtMerkleStreamingOutboardWriter::try_new`].
pub type CtMerkleStreamingOutboardWriterReturn =
    Result<CtMerkleStreamingOutboardWriter, CtMerkleError>;

/// Constructor parameters for [`CtMerkleStreamingSliceVerifier::try_new`].
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleStreamingSliceVerifierConstructorParams<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Expected non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub expected_root: CtMerkleRoot64,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Zero-based starting byte offset of the slice.
    pub slice_start: u64,
    /// Slice payload byte length (`<= 1 MiB`; `0` iff `total_byte_length == 0`).
    pub slice_byte_length: u32,
    /// Pre-order Bao slice proof (`u64le(total_byte_length)` + pre-order `128`-B parent nodes).
    pub proof_bytes: Vec<u8>,
    /// Unclipped leading boundary-leaf prefix witness (`0..=4_095` B).
    pub leading_leaf_prefix_bytes: Vec<u8>,
    /// Unclipped trailing boundary-leaf suffix witness (`0..=4_095` B).
    pub trailing_leaf_suffix_bytes: Vec<u8>,
}

/// Incrementally authenticated slice payload chunk emitted by
/// [`CtMerkleStreamingSliceVerifier::push_slice_chunk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleVerifiedChunk {
    /// Newly authenticated slice bytes released only after leaf chaining-value verification.
    pub verified_bytes: Vec<u8>,
    /// Number of interior `4 KiB` leaves authenticated during this `push_slice_chunk` call.
    pub verified_leaf_count: u32,
}

/// Two-arm return type for [`CtMerkleStreamingSliceVerifier::push_slice_chunk`].
pub type CtMerkleVerifiedChunkReturn = Result<CtMerkleVerifiedChunk, CtMerkleError>;

/// Verified slice geometry summary confirmed upon slice verification completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleVerifiedSliceSummary {
    /// Authenticated `CT-MERKLE-512-4K-V1` root commitment.
    pub root: CtMerkleRoot64,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Verified slice start byte offset.
    pub slice_start: u64,
    /// Verified slice payload byte length.
    pub slice_byte_length: u32,
    /// First spanned leaf index.
    pub first_leaf_index: u64,
    /// Number of spanned leaves authenticated.
    pub spanned_leaf_count: u32,
    /// Byte length of the final spanned leaf.
    pub final_leaf_byte_length: u32,
}

/// Finalized streaming slice verification output returned by
/// [`CtMerkleStreamingSliceVerifier::finalize`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleFinalizedSliceVerification {
    /// Remaining authenticated slice bytes from the final spanned leaf.
    pub trailing_verified_bytes: Vec<u8>,
    /// Confirmed verified slice metadata summary.
    pub summary: CtMerkleVerifiedSliceSummary,
}

/// Two-arm return type for [`CtMerkleStreamingSliceVerifier::finalize`].
pub type CtMerkleFinalizedSliceVerificationReturn =
    Result<CtMerkleFinalizedSliceVerification, CtMerkleError>;

/// Incremental `O(log N)` bounded-stack verified-streaming slice reader/verifier authenticating
/// pre-order Bao parent nodes and `4 KiB` leaves in constant time prior to releasing slice bytes.
pub struct CtMerkleStreamingSliceVerifier {
    pub(super) hasher: TreeHasher,
    pub(super) expected_root: CtMerkleRoot64,
    pub(super) total_byte_length: u64,
    pub(super) slice_start: u64,
    pub(super) slice_byte_length: u32,
    pub(super) geometry: CtMerkleSliceGeometry,
    pub(super) proof_bytes: Vec<u8>,
    pub(super) proof_cursor: usize,
    pub(super) trailing_leaf_suffix_bytes: Vec<u8>,
    pub(super) verify_stack: [VerifySubtreeFrame; CT_MERKLE_MAX_STACK_DEPTH],
    pub(super) verify_stack_len: usize,
    pub(super) current_leaf_index: u64,
    pub(super) leaf_buffer: [u8; CT_MERKLE_LEAF_BYTES],
    pub(super) leaf_buffer_len: usize,
    pub(super) verified_emit_start: usize,
    pub(super) slice_bytes_received: u32,
}

/// Two-arm return type for [`CtMerkleStreamingSliceVerifier::try_new`].
pub type CtMerkleStreamingSliceVerifierReturn =
    Result<CtMerkleStreamingSliceVerifier, CtMerkleError>;

/// Extracted verified-streaming slice package (`<= 1 MiB` slice + pre-order Bao proof + boundary
/// witnesses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleExtractedSlice {
    /// Authenticated `CT-MERKLE-512-4K-V1` root commitment.
    pub root: CtMerkleRoot64,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Slice start byte offset.
    pub slice_start: u64,
    /// Slice byte length.
    pub slice_byte_length: u32,
    /// First spanned leaf index.
    pub first_leaf_index: u64,
    /// Total spanned leaf count (`>= 1`).
    pub spanned_leaf_count: u32,
    /// Byte length of the final spanned leaf.
    pub final_leaf_byte_length: u32,
    /// Pre-order Bao slice proof (`u64le(total_byte_length)` + pre-order `128`-B parent nodes).
    pub proof_bytes: Vec<u8>,
    /// Extracted slice payload bytes (`<= 1 MiB`).
    pub slice_bytes: Vec<u8>,
    /// Unclipped leading boundary-leaf prefix witness (`0..=4_095` B).
    pub leading_leaf_prefix_bytes: Vec<u8>,
    /// Unclipped trailing boundary-leaf suffix witness (`0..=4_095` B).
    pub trailing_leaf_suffix_bytes: Vec<u8>,
}

/// Complete verified slice result emitted by `ExecuteCtMerklePayload::VerifySlice`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleVerifiedSliceResult {
    /// Complete authenticated slice bytes assembled from verified `4 KiB` leaves.
    pub verified_slice_bytes: Vec<u8>,
    /// Confirmed verified slice metadata summary.
    pub summary: CtMerkleVerifiedSliceSummary,
}

/// Single-leaf `CT-MERKLE-512-4K-V1` Merkle inclusion proof (`u64le(total_byte_length)` +
/// root-to-leaf `128`-B parent nodes + single leaf payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleInclusionProof {
    /// Target `CT-MERKLE-512-4K-V1` root commitment.
    pub root: CtMerkleRoot64,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Zero-based leaf index proven.
    pub leaf_index: u64,
    /// Single leaf payload bytes (`0` B on `0`-byte root leaf, else `1..=4_096` B).
    pub leaf_bytes: Vec<u8>,
    /// Root-to-leaf Bao inclusion path (`8`-B `u64le` header + `depth * 128`-B parent nodes).
    pub inclusion_path_bytes: Vec<u8>,
}

/// Confirmed single-leaf Merkle inclusion verification summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleVerifiedInclusionSummary {
    /// Authenticated `CT-MERKLE-512-4K-V1` root commitment.
    pub root: CtMerkleRoot64,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Authenticated leaf index.
    pub leaf_index: u64,
    /// Verified leaf byte length.
    pub verified_leaf_bytes: u32,
    /// Verified inclusion path byte length.
    pub verified_path_bytes: usize,
}

/// Payload for `ExecuteCtMerklePayload::CommitStream`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleCommitStreamPayload<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Optional declared total byte length check.
    pub declared_total_bytes: Option<u64>,
    /// Ordered stream chunks hashed incrementally in `O(log N)` stack memory.
    pub chunks: &'a [&'a [u8]],
}

/// Payload for `ExecuteCtMerklePayload::BuildOutboard`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleBuildOutboardPayload<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Declared total stream byte length.
    pub declared_total_bytes: u64,
    /// Maximum in-memory outboard byte allocation ceiling.
    pub max_outboard_bytes: usize,
    /// Ordered stream chunks streamed directly into pre-order outboard slots.
    pub chunks: &'a [&'a [u8]],
}

/// Payload for `ExecuteCtMerklePayload::VerifyEmptyRoot`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleVerifyEmptyRootPayload<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Candidate `64`-byte root checked against the canonical `0`-byte empty-leaf root.
    pub candidate_root: CtMerkleRoot64,
}

/// Payload for `ExecuteCtMerklePayload::ExtractSlice`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleExtractSlicePayload<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Expected `CT-MERKLE-512-4K-V1` root commitment.
    pub expected_root: CtMerkleRoot64,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Slice start byte offset.
    pub slice_start: u64,
    /// Slice byte length (`<= 1 MiB`).
    pub slice_byte_length: u32,
    /// Maximum admitted outboard byte ceiling.
    pub max_outboard_bytes: usize,
    /// Committed object bytes.
    pub object_bytes: &'a [u8],
    /// Pre-order Bao outboard bytes.
    pub outboard_bytes: &'a [u8],
}

/// Payload for `ExecuteCtMerklePayload::VerifySlice`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleVerifySlicePayload<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Expected `CT-MERKLE-512-4K-V1` root commitment.
    pub expected_root: CtMerkleRoot64,
    /// Expected total committed object byte length.
    pub total_byte_length: u64,
    /// Expected slice start byte offset.
    pub slice_start: u64,
    /// Expected slice byte length (`<= 1 MiB`).
    pub slice_byte_length: u32,
    /// Pre-order Bao slice proof bytes.
    pub proof_bytes: &'a [u8],
    /// Leading boundary-leaf prefix witness bytes (`0..=4_095` B).
    pub leading_leaf_prefix_bytes: &'a [u8],
    /// Trailing boundary-leaf suffix witness bytes (`0..=4_095` B).
    pub trailing_leaf_suffix_bytes: &'a [u8],
    /// Candidate slice payload chunks streamed through [`CtMerkleStreamingSliceVerifier`].
    pub slice_chunks: &'a [&'a [u8]],
}

/// Payload for `ExecuteCtMerklePayload::ExtractInclusion`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleExtractInclusionPayload<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Expected `CT-MERKLE-512-4K-V1` root commitment.
    pub expected_root: CtMerkleRoot64,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Target zero-based leaf index.
    pub leaf_index: u64,
    /// Maximum admitted outboard byte ceiling.
    pub max_outboard_bytes: usize,
    /// Committed object bytes.
    pub object_bytes: &'a [u8],
    /// Pre-order Bao outboard bytes.
    pub outboard_bytes: &'a [u8],
}

/// Payload for `ExecuteCtMerklePayload::VerifyInclusion`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleVerifyInclusionPayload<'a> {
    /// Tree compression mode (`UnkeyedCshake` or `KeyedKmac`).
    pub compression_mode: CtMerkleCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret`.
    pub verification_secret: Option<&'a SecretWrapper>,
    /// Expected `CT-MERKLE-512-4K-V1` root commitment.
    pub expected_root: CtMerkleRoot64,
    /// Expected total committed object byte length.
    pub total_byte_length: u64,
    /// Expected zero-based leaf index.
    pub leaf_index: u64,
    /// Candidate single-leaf payload bytes.
    pub leaf_bytes: &'a [u8],
    /// Candidate root-to-leaf Bao inclusion path (`u64le(total_byte_length)` + `128`-B parents).
    pub inclusion_path_bytes: &'a [u8],
}

/// Fieldless collaborator dependency slot for [`super::execute_ct_merkle`] (pure `L0`
/// deterministic kernel holding zero port handles).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecuteCtMerkleDeps;

/// Fieldless control parameter slot for [`super::execute_ct_merkle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecuteCtMerkleParams;

/// Closed operation payload dispatched by [`super::execute_ct_merkle`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ExecuteCtMerklePayload<'a> {
    /// Stream-commit arbitrary chunks in `O(log N)` stack memory with zero outboard ceiling.
    CommitStream(CtMerkleCommitStreamPayload<'a>),
    /// Stream arbitrary chunks into a `3.125%` pre-order Bao outboard without buffering the object.
    BuildOutboard(CtMerkleBuildOutboardPayload<'a>),
    /// Check a candidate root against the canonical `0`-byte empty-leaf root in constant time.
    VerifyEmptyRoot(CtMerkleVerifyEmptyRootPayload<'a>),
    /// Authenticate and extract a `<= 1 MiB` verified slice, pre-order proof, and boundary
    /// witnesses.
    ExtractSlice(CtMerkleExtractSlicePayload<'a>),
    /// Incrementally stream-verify a `<= 1 MiB` slice via [`CtMerkleStreamingSliceVerifier`].
    VerifySlice(CtMerkleVerifySlicePayload<'a>),
    /// Authenticate and extract a single-leaf root-to-leaf Merkle inclusion proof.
    ExtractInclusion(CtMerkleExtractInclusionPayload<'a>),
    /// Authenticate a single-leaf root-to-leaf Merkle inclusion proof in constant time.
    VerifyInclusion(CtMerkleVerifyInclusionPayload<'a>),
}

/// Closed success output returned by [`super::execute_ct_merkle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecuteCtMerkleSuccessReturn {
    /// Finalized `O(log N)` stream commitment.
    CommittedStream(CtMerkleFinalizedCommitment),
    /// Finalized root commitment and `3.125%` pre-order Bao outboard.
    BuiltOutboard(CtMerkleBuiltOutboard),
    /// Confirmed canonical `0`-byte empty-leaf root match.
    VerifiedEmptyRoot,
    /// Extracted `<= 1 MiB` verified slice, proof, and boundary-leaf witnesses.
    ExtractedSlice(CtMerkleExtractedSlice),
    /// Stream-verified `<= 1 MiB` slice payload and summary.
    VerifiedSlice(CtMerkleVerifiedSliceResult),
    /// Extracted single-leaf root-to-leaf Merkle inclusion proof.
    ExtractedInclusion(CtMerkleInclusionProof),
    /// Confirmed single-leaf Merkle inclusion proof summary.
    VerifiedInclusion(CtMerkleVerifiedInclusionSummary),
}

/// Two-arm return type for [`super::execute_ct_merkle`].
pub type ExecuteCtMerkleReturn = Result<ExecuteCtMerkleSuccessReturn, CtMerkleError>;

/// Four-slot standalone function type for [`super::execute_ct_merkle`].
pub type ExecuteCtMerkleFn = for<'a> fn(
    &ExecuteCtMerkleDeps,
    ExecuteCtMerkleParams,
    ExecuteCtMerklePayload<'a>,
) -> ExecuteCtMerkleReturn;
