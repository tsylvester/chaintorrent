//! `CT-MERKLE-512-4K-V1` `O(log N)` bounded-stack verified-streaming Merkle commitment kernel
//! (`4 KiB` leaves, `3.125%` pre-order Bao outboard, `u64le(i)` leaf indexing, `u64le(total_len)`
//! root length binding, canonical `0`-byte empty-leaf root check, `<= 1 MiB` verified-streaming
//! slice reader/verifier, and single-leaf Merkle inclusion proof engine) over
//! [`ct_boundary_wrappers::secret_wrapper`], [`ct_canonical_frame::field_frame`], and
//! [`crate::primitives`].
//!
//! This `L0` verification-kernel folder compiles cleanly on `wasm32-unknown-unknown
//! --no-default-features` with `#![forbid(unsafe_code)]`, `0 KB` lookup tables, zero floating-point
//! arithmetic, and zero `64 MiB` monolithic buffer ceiling on streaming root commitments:
//! - `CtMerkleStreamingHasher` maintains a fixed `64`-slot `O(log N)` stack (`[CtMerkleStackNode;
//!   64]`) and single `4 KiB` leaf buffer, delaying flush of a full `4 KiB` leaf until at least
//!   one subsequent byte arrives so non-root leaves and internal merges hash with `b_root = 0x00`
//!   while `finalize` binds `b_root = 0x01 || u64le(total_byte_length)` across streams of any `u64`
//!   byte length.
//! - `CtMerkleStreamingOutboardWriter` computes exact `O(log N)` pre-order parent slot indices on
//!   the fly and writes `(CV_L || CV_R)` parent nodes directly into the `3.125%` pre-order Bao
//!   outboard without buffering `object_bytes`.
//! - `CtMerkleStreamingSliceVerifier` authenticates pre-order Bao parent nodes and each `4 KiB`
//!   leaf in constant time against an explicit `64`-slot `O(log N)` verification stack prior to
//!   releasing verified slice payload bytes (`<= 1 MiB`).
//!
//! Requirements:
//! - `CR-02`
//! - `CR-11`
//! - `EC-02`
//! - `SW-04`
//!
//! Branches (`CtMerkleCompressionMode`, `CtMerkleRoot64`, and `CtMerkleGeometry`):
//! - `BRANCH-MERKLE-MODE-SPELLING-CODE-AND-ORDER`:
//!   Condition: `CtMerkleCompressionMode::ALL` is inspected for `name`, `wire_code`,
//!   `requires_verification_secret`, `try_from_name`, or `try_from_wire_code`, or
//!   `CtMerkleCompressionMode` and `CtMerkleRoot64` values are ordered in `BTreeSet`.
//!   Decision: exhaustive `match` maps `UnkeyedCshake` to `("unkeyed_cshake256_512", 1_u8, false)`
//!   and `KeyedKmac` to `("keyed_kmac256_512", 2_u8, true)`, refuses unknown names and `0_u8` /
//!   out-of-range codes, and orders values deterministically via `Ord`.
//!   Dependency: none.
//!   Outcome: returns canonical spellings, wire codes, admission outcomes, and ascending orders.
//! - `BRANCH-ROOT64-NONZERO-AND-CANONICAL-EMPTY-ROOT`:
//!   Condition: `CtMerkleRoot64::try_new` evaluates a `64`-byte root candidate, or
//!   `canonical_unkeyed_empty_root`, `is_canonical_unkeyed_empty_root`, or
//!   `verify_empty_stream_root` (`VerifyEmptyRoot`) checks a `0`-byte empty-leaf root.
//!   Decision: refuses `[0_u8; 64]` with `AllZeroRoot`, derives `CV_leaf(0, 0x01 || u64le(0), b"")`
//!   under `UnkeyedCshake` or `KeyedKmac`, and compares candidate roots in constant time via
//!   `subtle::ConstantTimeEq`.
//!   Dependency: `tiny_keccak::CShake`, `tiny_keccak::Kmac`, and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `CtMerkleRoot64`, `Ok(())`, `Err(AllZeroRoot)`, or
//!   `Err(EmptyLeafRootMismatch)`.
//! - `BRANCH-GEOMETRY-FORMULAS-AND-BOUNDS`:
//!   Condition: `CtMerkleGeometry` evaluates `total_leaf_count`, `exact_outboard_byte_length`,
//!   `bounded_outboard_byte_length`, `expected_leaf_byte_length`,
//!   `expected_inclusion_path_byte_length`, or `compute_slice_geometry`.
//!   Decision: computes overflow-checked `4 KiB` leaf counts, `8 + (leaves - 1) * 128` `3.125%`
//!   `u64` outboard sizes (with zero `64 MiB` ceiling), `<= 16 KiB` single-leaf inclusion path
//!   widths, and `<= 1 MiB` slice / `<= 512 KiB` pre-order proof / `0..=4_095`-B boundary-witness
//!   geometries.
//!   Dependency: none.
//!   Outcome: returns exact geometry values or typed capacity/range refusals.
//!
//! Branches (tree-compression secret admission across writers, extractors, and verifiers):
//! - `BRANCH-COMPRESSION-SECRET-ADMISSION-REFUSED`:
//!   Condition: `UnkeyedCshake` receives `Some(secret)`, `KeyedKmac` receives `None`, or
//!   `KeyedKmac` receives a [`SecretWrapper`](ct_boundary_wrappers::secret_wrapper::SecretWrapper)
//!   whose descriptor is not a `32`-byte `MemoryOnly` `VerificationSecret`.
//!   Decision: rejects mismatched mode/secret pairings ahead of `KMAC256` tree-key derivation.
//!   Dependency: `SecretWrapper::form_descriptor` and `SecretWrapper::expose_secret_bytes`.
//!   Outcome: returns `Err(CtMerkleError::UnexpectedVerificationSecret)`,
//!   `MissingVerificationSecret`, `InvalidVerificationSecretForm`, or
//!   `VerificationSecretLengthMismatch`.
//!
//! Branches (`CtMerkleStreamingHasher` and `CtMerkleStreamingOutboardWriter`):
//! - `BRANCH-STREAMING-HASHER-LENGTH-OR-OVERFLOW-REFUSED`:
//!   Condition: `update` overflows `u64` or exceeds `declared_total_bytes`, `finalize` observes
//!   fewer bytes than `declared_total_bytes`, or `CtMerkleStreamingOutboardWriter::try_new`
//!   exceeds `max_outboard_bytes`.
//!   Decision: refuses length and capacity violations fail-closed while scrubbing internal buffers
//!   on drop.
//!   Dependency: `CtMerkleGeometry::bounded_outboard_byte_length` and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(CtMerkleError::StreamLengthOverflow)`, `StreamExceedsDeclaredLength`,
//!   `DeclaredLengthMismatch`, or `OutboardCapacityExceeded`.
//! - `BRANCH-STREAMING-HASHER-ZERO-SINGLE-AND-MULTI-LEAF-SUCCESS`:
//!   Condition: `CtMerkleStreamingHasher` (`CommitStream`) absorbs `0`-byte, single-leaf
//!   (`<= 4_096` B), multi-leaf, or `> 64 MiB` streams across arbitrary chunk sizes.
//!   Decision: hashes non-root leaves and equal-size power-of-two subtrees on the `64`-slot
//!   `O(log N)` stack and folds remaining stack entries right-to-left at `finalize` with
//!   `b_root = 0x01 || u64le(total_byte_length)`.
//!   Dependency: `CtMerkleRoot64::try_new`, `tiny_keccak::CShake`, `tiny_keccak::Kmac`, and
//!   `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(CtMerkleFinalizedCommitment)` matching `CT-MERKLE-512-4K-V1` vectors.
//! - `BRANCH-STREAMING-OUTBOARD-WRITER-PREORDER-SUCCESS`:
//!   Condition: `CtMerkleStreamingOutboardWriter` (`BuildOutboard`) absorbs stream chunks totaling
//!   `declared_total_bytes` within `max_outboard_bytes`.
//!   Decision: computes each merged parent's pre-order slot in `O(log N)` iterations and writes
//!   `(CV_L || CV_R)` directly into `outboard_bytes` without buffering `object_bytes`.
//!   Dependency: `CtMerkleGeometry::bounded_outboard_byte_length` and `CtMerkleRoot64::try_new`.
//!   Outcome: returns `Ok(CtMerkleBuiltOutboard)` with exact `3.125%` pre-order Bao outboard bytes.
//!
//! Branches (`ExtractSlice`, `CtMerkleStreamingSliceVerifier`, `ExtractInclusion`, and
//! `VerifyInclusion`):
//! - `BRANCH-EXTRACT-SLICE-REFUSED`:
//!   Condition: `ExtractSlice` receives mismatched object/outboard lengths or `u64le` header,
//!   invalid or `> 1 MiB` slice range, or unauthenticated outboard/root chaining values.
//!   Decision: refuses ahead of releasing an extracted slice proof.
//!   Dependency: `MerkleU64LeLength::try_new`, `CtMerkleGeometry::compute_slice_geometry`, and
//!   `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(CtMerkleError)` naming the exact outboard, range, or chaining refusal.
//! - `BRANCH-EXTRACT-AND-STREAM-VERIFY-SLICE-REFUSED`:
//!   Condition: `CtMerkleStreamingSliceVerifier` (`VerifySlice`) receives invalid slice bounds,
//!   mismatched boundary-witness or proof lengths, invalid `u64le` header, excess or incomplete
//!   streamed chunks, or any corrupted parent node, witness, leaf byte, or length/index binding.
//!   Decision: halts immediately on constant-time chaining mismatch without releasing unverified
//!   leaf bytes.
//!   Dependency: `MerkleU64LeLength::try_new`, `CtMerkleGeometry::compute_slice_geometry`, and
//!   `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(CtMerkleError)` with zero unverified slice bytes emitted.
//! - `BRANCH-EXTRACT-AND-STREAM-VERIFY-SLICE-SUCCESS`:
//!   Condition: `ExtractSlice` and `CtMerkleStreamingSliceVerifier` (`VerifySlice`) process a valid
//!   `0`-byte, aligned (`<= 1 MiB`), or non-leaf-aligned slice with boundary witnesses.
//!   Decision: extracts pre-order parent nodes and boundary witnesses and stream-verifies leaves in
//!   `O(log N)` stack memory, releasing verified slice bytes leaf-by-leaf.
//!   Dependency: `CtMerkleGeometry::compute_slice_geometry` and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Ok(CtMerkleExtractedSlice)` or `Ok(CtMerkleFinalizedSliceVerification)`.
//! - `BRANCH-INCLUSION-PROOF-EXTRACT-AND-VERIFY-REFUSED`:
//!   Condition: `ExtractInclusion` or `VerifyInclusion` receives out-of-bounds `leaf_index`, wrong
//!   leaf or path byte width, truncated/mismatched `u64le` header, or tampered path/leaf bytes.
//!   Decision: refuses invalid geometry or constant-time root-to-leaf chaining mismatches.
//!   Dependency: `MerkleU64LeLength::try_new`, `CtMerkleGeometry`, and
//!   `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(CtMerkleError)` naming the exact inclusion refusal.
//! - `BRANCH-INCLUSION-PROOF-EXTRACT-AND-VERIFY-SUCCESS`:
//!   Condition: `ExtractInclusion` and `VerifyInclusion` process a valid `0`-byte root leaf,
//!   partial final leaf, or interior `4 KiB` leaf (including `5_256`-B `9`-level audit payloads).
//!   Decision: extracts and verifies the single root-to-leaf Bao path in constant time.
//!   Dependency: `CtMerkleGeometry::expected_inclusion_path_byte_length` and
//!   `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Ok(CtMerkleInclusionProof)` or `Ok(CtMerkleVerifiedInclusionSummary)`.
//!
//! Branches (secret-free `Debug`, `Display`, and `std::error::Error::source`):
//! - `BRANCH-MERKLE-ERROR-AND-DIAGNOSTICS-SECRET-FREE`:
//!   Condition: `Debug` is formatted on writers, verifiers, or payloads, or `Display` /
//!   `Error::source` is evaluated on `CtMerkleError`.
//!   Decision: emits closed mode names, `CtMerkleRoot64`, `SecretWrapper` descriptors, and byte or
//!   leaf counts with zero raw secret or payload bytes, delegating `Error::source` strictly on
//!   `CtMerkleError::EndianBoundary`.
//!   Dependency: `SecretWrapper::fmt` and `EndianBoundaryError::fmt`.
//!   Outcome: writes secret-free diagnostic text and preserves `EndianBoundaryError` source chains.

mod diagnostics;
mod inclusion_ops;
mod interface;
mod interface_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod slice_verifier;
mod streaming_hasher;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_slice_and_inclusion;
#[cfg(test)]
mod test_streaming;
mod tree_math;

pub use self::interface::{
    BoundedOutboardLengthParams, BoundedOutboardLengthReturn, CT_MERKLE_CHAINING_VALUE_BYTES,
    CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES,
    CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_HEADER_BYTES, CT_MERKLE_IS_ROOT_FLAG_BYTE,
    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_BYTES, CT_MERKLE_LEAF_DOMAIN_BYTE,
    CT_MERKLE_MAX_INCLUSION_PATH_BYTES, CT_MERKLE_MAX_SLICE_BOUNDARY_WITNESS_BYTES,
    CT_MERKLE_MAX_SLICE_PROOF_BYTES, CT_MERKLE_MAX_STACK_DEPTH, CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
    CT_MERKLE_NON_ROOT_FLAG_BYTE, CT_MERKLE_PARENT_DOMAIN_BYTE, CT_MERKLE_PARENT_NODE_BYTES,
    CT_MERKLE_TREE_CUSTOMIZATION, CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleCompressionMode,
    CtMerkleCompressionModeAdmissionReturn, CtMerkleEmptyRootCheckReturn, CtMerkleError,
    CtMerkleGeometry, CtMerkleLeafPositionParams, CtMerkleRoot64, CtMerkleRoot64ConstructorParams,
    CtMerkleRoot64Return, CtMerkleSliceGeometry, CtMerkleSliceGeometryReturn,
    CtMerkleSliceRangeParams, VerifyEmptyStreamRootParams,
};
pub use self::interface_ops::{
    CtMerkleBuildOutboardPayload, CtMerkleBuiltOutboard, CtMerkleBuiltOutboardReturn,
    CtMerkleCommitStreamPayload, CtMerkleExtractInclusionPayload, CtMerkleExtractSlicePayload,
    CtMerkleExtractedSlice, CtMerkleFinalizedCommitment, CtMerkleFinalizedCommitmentReturn,
    CtMerkleFinalizedSliceVerification, CtMerkleFinalizedSliceVerificationReturn,
    CtMerkleInclusionProof, CtMerkleStreamChunkPayload, CtMerkleStreamProgress,
    CtMerkleStreamProgressReturn, CtMerkleStreamingHasher,
    CtMerkleStreamingHasherConstructorParams, CtMerkleStreamingHasherReturn,
    CtMerkleStreamingOutboardWriter, CtMerkleStreamingOutboardWriterConstructorParams,
    CtMerkleStreamingOutboardWriterReturn, CtMerkleStreamingSliceVerifier,
    CtMerkleStreamingSliceVerifierConstructorParams, CtMerkleStreamingSliceVerifierReturn,
    CtMerkleVerifiedChunk, CtMerkleVerifiedChunkReturn, CtMerkleVerifiedInclusionSummary,
    CtMerkleVerifiedSliceResult, CtMerkleVerifiedSliceSummary, CtMerkleVerifyEmptyRootPayload,
    CtMerkleVerifyInclusionPayload, CtMerkleVerifySlicePayload, ExecuteCtMerkleDeps,
    ExecuteCtMerkleFn, ExecuteCtMerkleParams, ExecuteCtMerklePayload, ExecuteCtMerkleReturn,
    ExecuteCtMerkleSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BoundedOutboardLengthParamsOverrides, CtMerkleBuildOutboardPayloadOverrides,
    CtMerkleBuiltOutboardOverrides, CtMerkleCommitStreamPayloadOverrides,
    CtMerkleExtractInclusionPayloadOverrides, CtMerkleExtractSlicePayloadOverrides,
    CtMerkleExtractedSliceOverrides, CtMerkleFinalizedCommitmentOverrides,
    CtMerkleFinalizedSliceVerificationOverrides, CtMerkleInclusionProofOverrides,
    CtMerkleLeafPositionParamsOverrides, CtMerkleRoot64ConstructorParamsOverrides,
    CtMerkleSliceGeometryOverrides, CtMerkleSliceRangeParamsOverrides,
    CtMerkleStreamChunkPayloadOverrides, CtMerkleStreamProgressOverrides,
    CtMerkleStreamingHasherConstructorParamsOverrides,
    CtMerkleStreamingOutboardWriterConstructorParamsOverrides,
    CtMerkleStreamingSliceVerifierConstructorParamsOverrides, CtMerkleVerifiedChunkOverrides,
    CtMerkleVerifiedInclusionSummaryOverrides, CtMerkleVerifiedSliceResultOverrides,
    CtMerkleVerifiedSliceSummaryOverrides, CtMerkleVerifyEmptyRootPayloadOverrides,
    CtMerkleVerifyInclusionPayloadOverrides, CtMerkleVerifySlicePayloadOverrides,
    ExecuteCtMerkleDepsOverrides, ExecuteCtMerkleParamsOverrides,
    VerifyEmptyStreamRootParamsOverrides, build_bounded_outboard_length_params,
    build_ct_merkle_build_outboard_payload, build_ct_merkle_built_outboard,
    build_ct_merkle_commit_stream_payload, build_ct_merkle_extract_inclusion_payload,
    build_ct_merkle_extract_slice_payload, build_ct_merkle_extracted_slice,
    build_ct_merkle_finalized_commitment, build_ct_merkle_finalized_slice_verification,
    build_ct_merkle_inclusion_proof, build_ct_merkle_leaf_position_params, build_ct_merkle_root64,
    build_ct_merkle_root64_constructor_params, build_ct_merkle_slice_geometry,
    build_ct_merkle_slice_range_params, build_ct_merkle_stream_chunk_payload,
    build_ct_merkle_stream_progress, build_ct_merkle_streaming_hasher_constructor_params,
    build_ct_merkle_streaming_outboard_writer_constructor_params,
    build_ct_merkle_streaming_slice_verifier_constructor_params, build_ct_merkle_verified_chunk,
    build_ct_merkle_verified_inclusion_summary, build_ct_merkle_verified_slice_result,
    build_ct_merkle_verified_slice_summary, build_ct_merkle_verify_empty_root_payload,
    build_ct_merkle_verify_inclusion_payload, build_ct_merkle_verify_slice_payload,
    build_execute_ct_merkle_deps, build_execute_ct_merkle_params,
    build_verify_empty_stream_root_params, mock_execute_ct_merkle,
};

use self::inclusion_ops::{execute_extract_inclusion, execute_verify_inclusion};
use self::slice_verifier::{execute_extract_slice, execute_verify_slice};

/// Dispatches one pure-Rust `CT-MERKLE-512-4K-V1` `O(log N)` streaming commitment, pre-order Bao
/// outboard, `0`-byte empty-leaf root check, verified-streaming slice, or single-leaf inclusion
/// proof operation.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, CR-11, EC-02, SW-04, BRANCH-STREAMING-HASHER-ZERO-SINGLE-AND-MULTI-LEAF-SUCCESS, BRANCH-STREAMING-OUTBOARD-WRITER-PREORDER-SUCCESS, BRANCH-EXTRACT-AND-STREAM-VERIFY-SLICE-SUCCESS, BRANCH-INCLUSION-PROOF-EXTRACT-AND-VERIFY-SUCCESS
/// // Contract: execute_ct_merkle commits multi-chunk streams in O(log N) stack memory, builds matching 3.125% pre-order outboards, extracts and incrementally verifies non-leaf-aligned slices, and extracts and verifies single-leaf inclusion proofs.
/// // Arrange: an 8,500-byte 3-leaf payload split across 3,000-byte chunks, non-leaf-aligned slice range [500..4,600), and leaf index 2.
/// // Act: invoke CommitStream, BuildOutboard, ExtractSlice, VerifySlice, ExtractInclusion, and VerifyInclusion.
/// // Assert: streaming commitment root equals outboard root, verified slice recovers exact payload[500..4,600], and leaf 2 inclusion proof verifies cleanly.
/// use ct_crypto_merkle::merkle::{
///     CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES, CtMerkleBuildOutboardPayload,
///     CtMerkleCommitStreamPayload, CtMerkleCompressionMode, CtMerkleError,
///     CtMerkleExtractInclusionPayload, CtMerkleExtractSlicePayload, CtMerkleVerifyInclusionPayload,
///     CtMerkleVerifySlicePayload, ExecuteCtMerkleDeps, ExecuteCtMerkleParams,
///     ExecuteCtMerklePayload, ExecuteCtMerkleSuccessReturn, execute_ct_merkle,
/// };
///
/// // Arrange
/// let deps = ExecuteCtMerkleDeps;
/// let params = ExecuteCtMerkleParams;
/// let payload_bytes: Vec<u8> = (0_usize..8_500)
///     .map(|i| u8::try_from(i.checked_rem(251).unwrap_or(0)).unwrap_or(0))
///     .collect();
/// let chunks: Vec<&[u8]> = payload_bytes.chunks(3_000).collect();
///
/// // Act
/// let committed = execute_ct_merkle(
///     &deps,
///     params,
///     ExecuteCtMerklePayload::CommitStream(CtMerkleCommitStreamPayload {
///         compression_mode: CtMerkleCompressionMode::UnkeyedCshake,
///         verification_secret: None,
///         declared_total_bytes: Some(8_500),
///         chunks: &chunks,
///     }),
/// )?;
/// let built = execute_ct_merkle(
///     &deps,
///     params,
///     ExecuteCtMerklePayload::BuildOutboard(CtMerkleBuildOutboardPayload {
///         compression_mode: CtMerkleCompressionMode::UnkeyedCshake,
///         verification_secret: None,
///         declared_total_bytes: 8_500,
///         max_outboard_bytes: CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES,
///         chunks: &chunks,
///     }),
/// )?;
///
/// // Assert
/// if let (
///     ExecuteCtMerkleSuccessReturn::CommittedStream(stream_summary),
///     ExecuteCtMerkleSuccessReturn::BuiltOutboard(outboard),
/// ) = (committed, built)
/// {
///     assert_eq!(stream_summary.root, outboard.root);
///     let ExecuteCtMerkleSuccessReturn::ExtractedSlice(slice_pkg) = execute_ct_merkle(
///         &deps,
///         params,
///         ExecuteCtMerklePayload::ExtractSlice(CtMerkleExtractSlicePayload {
///             compression_mode: CtMerkleCompressionMode::UnkeyedCshake,
///             verification_secret: None,
///             expected_root: outboard.root,
///             total_byte_length: 8_500,
///             slice_start: 500,
///             slice_byte_length: 4_100,
///             max_outboard_bytes: CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES,
///             object_bytes: &payload_bytes,
///             outboard_bytes: &outboard.outboard_bytes,
///         }),
///     )?
///     else {
///         return Ok(());
///     };
///     let slice_chunks: Vec<&[u8]> = slice_pkg.slice_bytes.chunks(700).collect();
///     let ExecuteCtMerkleSuccessReturn::VerifiedSlice(verified_slice) = execute_ct_merkle(
///         &deps,
///         params,
///         ExecuteCtMerklePayload::VerifySlice(CtMerkleVerifySlicePayload {
///             compression_mode: CtMerkleCompressionMode::UnkeyedCshake,
///             verification_secret: None,
///             expected_root: outboard.root,
///             total_byte_length: 8_500,
///             slice_start: 500,
///             slice_byte_length: 4_100,
///             proof_bytes: &slice_pkg.proof_bytes,
///             leading_leaf_prefix_bytes: &slice_pkg.leading_leaf_prefix_bytes,
///             trailing_leaf_suffix_bytes: &slice_pkg.trailing_leaf_suffix_bytes,
///             slice_chunks: &slice_chunks,
///         }),
///     )?
///     else {
///         return Ok(());
///     };
///     assert_eq!(verified_slice.verified_slice_bytes, payload_bytes[500..4_600]);
///
///     let ExecuteCtMerkleSuccessReturn::ExtractedInclusion(inc) = execute_ct_merkle(
///         &deps,
///         params,
///         ExecuteCtMerklePayload::ExtractInclusion(CtMerkleExtractInclusionPayload {
///             compression_mode: CtMerkleCompressionMode::UnkeyedCshake,
///             verification_secret: None,
///             expected_root: outboard.root,
///             total_byte_length: 8_500,
///             leaf_index: 2,
///             max_outboard_bytes: CT_MERKLE_DEFAULT_MAX_IN_MEMORY_OUTBOARD_BYTES,
///             object_bytes: &payload_bytes,
///             outboard_bytes: &outboard.outboard_bytes,
///         }),
///     )?
///     else {
///         return Ok(());
///     };
///     let verified_inc = execute_ct_merkle(
///         &deps,
///         params,
///         ExecuteCtMerklePayload::VerifyInclusion(CtMerkleVerifyInclusionPayload {
///             compression_mode: CtMerkleCompressionMode::UnkeyedCshake,
///             verification_secret: None,
///             expected_root: outboard.root,
///             total_byte_length: 8_500,
///             leaf_index: 2,
///             leaf_bytes: &inc.leaf_bytes,
///             inclusion_path_bytes: &inc.inclusion_path_bytes,
///         }),
///     )?;
///     assert!(matches!(
///         verified_inc,
///         ExecuteCtMerkleSuccessReturn::VerifiedInclusion(s) if s.verified_leaf_bytes == 308
///     ));
/// }
/// Ok::<(), CtMerkleError>(())
/// ```
pub fn execute_ct_merkle(
    _deps: &ExecuteCtMerkleDeps,
    _params: ExecuteCtMerkleParams,
    payload: ExecuteCtMerklePayload<'_>,
) -> ExecuteCtMerkleReturn {
    match payload {
        ExecuteCtMerklePayload::CommitStream(p) => {
            let mut hasher =
                CtMerkleStreamingHasher::try_new(CtMerkleStreamingHasherConstructorParams {
                    compression_mode: p.compression_mode,
                    verification_secret: p.verification_secret,
                    declared_total_bytes: p.declared_total_bytes,
                })?;
            for chunk in p.chunks {
                hasher.update(CtMerkleStreamChunkPayload { chunk_bytes: chunk })?;
            }
            hasher
                .finalize()
                .map(ExecuteCtMerkleSuccessReturn::CommittedStream)
        }
        ExecuteCtMerklePayload::BuildOutboard(p) => {
            let mut writer = CtMerkleStreamingOutboardWriter::try_new(
                CtMerkleStreamingOutboardWriterConstructorParams {
                    compression_mode: p.compression_mode,
                    verification_secret: p.verification_secret,
                    declared_total_bytes: p.declared_total_bytes,
                    max_outboard_bytes: p.max_outboard_bytes,
                },
            )?;
            for chunk in p.chunks {
                writer.update(CtMerkleStreamChunkPayload { chunk_bytes: chunk })?;
            }
            writer
                .finalize()
                .map(ExecuteCtMerkleSuccessReturn::BuiltOutboard)
        }
        ExecuteCtMerklePayload::VerifyEmptyRoot(p) => p
            .candidate_root
            .verify_empty_stream_root(VerifyEmptyStreamRootParams {
                compression_mode: p.compression_mode,
                verification_secret: p.verification_secret,
            })
            .map(|()| ExecuteCtMerkleSuccessReturn::VerifiedEmptyRoot),
        ExecuteCtMerklePayload::ExtractSlice(p) => execute_extract_slice(p),
        ExecuteCtMerklePayload::VerifySlice(p) => execute_verify_slice(p),
        ExecuteCtMerklePayload::ExtractInclusion(p) => execute_extract_inclusion(p),
        ExecuteCtMerklePayload::VerifyInclusion(p) => execute_verify_inclusion(p),
    }
}
