//! Secret-free thread-safe [`CtMerkleError`] surface for [`super`].

use hashing_port::declaration::{
    HashingCrossSlotRelation, HashingDeclarationError, HashingInputSlot, HashingOperationKind,
};

use crate::declaration::{
    CtMerkleDeclarationError, CtMerkleSpongeMode, CtMerkleTreeCompressionMode,
};

use super::interface_descriptors::{CtMerkleChallengeField, CtMerkleErrorIdentifierSet};

/// Secret-free uniquely owned thread-safe concrete member error for `CT-MERKLE-512-4K-V1` outboard, verified-slice,
/// custody-challenge, Option C1 disclosure, and `Keccak-f[1600]` sponge/XOF refusals.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v3, EC-02@v2, BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE@v2, BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE@v2, BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION, BRANCH-INTO-OPAQUE-MEMBER-ERROR, BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY, BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE@v3, BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE@v3
/// // Contract: CtMerkleError classifies failures deterministically, wraps upstream declaration errors with intact Error::source(), formats secret-free coordinates and canonical operation names, boxes into OpaqueHashingMemberError, and lifts into HashingError under ValueRefusal.
/// // Arrange: a local SliceAuthenticationFailed refusal, a SliceLeafGeometryMismatch refusal, a SliceBoundaryWitnessLengthMismatch refusal, a ResumeByKeyUnsupported refusal, and a wrapped CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode refusal.
/// // Act: inspect category, member_identifier, dispositions, Display, Error::source(), OpaqueHashingMemberError::from, and into_hashing_error(Empty).
/// // Assert: categories, CtMerkle member identity, ValueRefusal dispositions, source() presence/absence, coordinate and operation Display text, opaque downcast_ref, outer HashingError equality, downcast_member_source, and empty unconsumed_single_use_inputs match independent expectations.
/// use std::error::Error;
/// use concrete_hashing_ct_merkle::declaration::CtMerkleDeclarationError;
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleError, CtMerkleFailureCategory, CtMerkleHashingErrorParams,
///     CtMerkleSingleUseRecovery,
/// };
/// use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
/// use hashing_port::error::{
///     HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
///     HashingRecoverableDisposition, OpaqueHashingMemberError,
/// };
///
/// // Arrange
/// let slice_refusal = CtMerkleError::SliceAuthenticationFailed {
///     total_byte_length: 16_384,
///     slice_start: 4_096,
///     slice_byte_length: 4_096,
/// };
/// let geometry_refusal = CtMerkleError::SliceLeafGeometryMismatch {
///     expected_first_leaf_index: 1,
///     actual_first_leaf_index: 2,
///     expected_spanned_leaves: 2,
///     actual_spanned_leaves: 3,
///     expected_final_leaf_bytes: 512,
///     actual_final_leaf_bytes: 1_024,
/// };
/// let witness_refusal = CtMerkleError::SliceBoundaryWitnessLengthMismatch {
///     expected_leading_prefix_bytes: 64,
///     actual_leading_prefix_bytes: 32,
///     expected_trailing_suffix_bytes: 128,
///     actual_trailing_suffix_bytes: 96,
/// };
/// let resume_refusal = CtMerkleError::ResumeByKeyUnsupported {
///     operation: HashingOperationKind::CommitMerkle,
/// };
/// let wrapped_declaration = CtMerkleError::from(
///     CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode,
/// );
/// let expected_hashing_error = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(slice_refusal.clone()),
///         unconsumed_single_use_inputs: Vec::new(),
///     },
/// });
///
/// // Act
/// let rendered = slice_refusal.to_string();
/// let geometry_rendered = geometry_refusal.to_string();
/// let witness_rendered = witness_refusal.to_string();
/// let resume_rendered = resume_refusal.to_string();
/// let opaque = OpaqueHashingMemberError::from(slice_refusal.clone());
/// let hashing_error = slice_refusal.clone().into_hashing_error(CtMerkleHashingErrorParams {
///     recovery: CtMerkleSingleUseRecovery::Empty,
/// });
///
/// // Assert
/// assert_eq!(slice_refusal.category(), CtMerkleFailureCategory::VerifiedSlice);
/// assert_eq!(geometry_refusal.category(), CtMerkleFailureCategory::VerifiedSlice);
/// assert_eq!(witness_refusal.category(), CtMerkleFailureCategory::VerifiedSlice);
/// assert_eq!(
///     resume_refusal.category(),
///     CtMerkleFailureCategory::InputOrDisclosure
/// );
/// assert_eq!(wrapped_declaration.category(), CtMerkleFailureCategory::Declaration);
/// assert_eq!(slice_refusal.member_identifier(), HashingIdentifier::CtMerkle);
/// assert_eq!(
///     slice_refusal.recoverable_disposition(),
///     HashingRecoverableDisposition::ValueRefusal
/// );
/// assert_eq!(slice_refusal.disposition(), HashingDisposition::ValueRefusal);
/// assert!(slice_refusal.source().is_none());
/// assert!(geometry_refusal.source().is_none());
/// assert!(witness_refusal.source().is_none());
/// assert!(resume_refusal.source().is_none());
/// assert!(wrapped_declaration.source().is_some());
/// assert!(rendered.contains("16384"));
/// assert!(rendered.contains("4096"));
/// assert!(geometry_rendered.contains("512") && geometry_rendered.contains("1024"));
/// assert!(witness_rendered.contains("64") && witness_rendered.contains("96"));
/// assert!(resume_rendered.contains("commit_merkle"));
/// assert_eq!(opaque.downcast_ref::<CtMerkleError>(), Some(&slice_refusal));
/// assert_eq!(hashing_error, expected_hashing_error);
/// assert_eq!(
///     hashing_error.downcast_member_source::<CtMerkleError>(),
///     Some(&slice_refusal)
/// );
/// assert!(hashing_error.unconsumed_single_use_inputs().is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtMerkleError {
    /// Underlying [`CtMerkleDeclarationError`] surfaced unchanged from [`crate::declaration`].
    Declaration(CtMerkleDeclarationError),
    /// Underlying family-level [`HashingDeclarationError`] surfaced unchanged from [`hashing_port::declaration`].
    HashingDeclaration(HashingDeclarationError),
    /// Boundary text matched no closed identifier spelling in `identifier_set`.
    UnrecognizedIdentifierName {
        /// Closed `concrete-hashing-ct-merkle` error identifier set whose boundary admission failed.
        identifier_set: CtMerkleErrorIdentifierSet,
        /// Rejected boundary text.
        unrecognized_name: String,
    },
    /// Received stage input or plan operation kind disagreed with the expected [`HashingOperationKind`].
    OperationKindMismatch {
        /// Expected [`HashingOperationKind`] for the invoked operation.
        expected: HashingOperationKind,
        /// Actual mismatched [`HashingOperationKind`] observed.
        actual: HashingOperationKind,
    },
    /// Unsupported `ResumeByKey` invocation rejected by pure in-process deterministic `CT-MERKLE-512-4K-V1`.
    ResumeByKeyUnsupported {
        /// [`HashingOperationKind`] for which `ResumeByKey` was invoked.
        operation: HashingOperationKind,
    },
    /// Input slots violated an enforced [`HashingCrossSlotRelation`] invariant.
    CrossSlotRelationViolation {
        /// Closed cross-slot relation rule that failed validation.
        relation: HashingCrossSlotRelation,
    },
    /// Decoded slot payload byte length exceeded its declared capacity ceiling on `slot`.
    PayloadExceedsCapacityCeiling {
        /// Named [`HashingInputSlot`] whose payload exceeded `max_bytes`.
        slot: HashingInputSlot,
        /// Declared maximum admissible byte ceiling for `slot`.
        max_bytes: usize,
        /// Actual decoded byte length observed.
        actual_bytes: usize,
    },
    /// Option C1 `Keyed` plaintext tree compression required a `32`-byte verification secret, and none was supplied.
    MissingKeyedVerificationSecret,
    /// Verification secret was supplied for a tree compression mode that forbids keyed secrets.
    UnexpectedVerificationSecret {
        /// Active unkeyed or absent-sentinel [`CtMerkleTreeCompressionMode`] rejecting the verification secret.
        compression_mode: CtMerkleTreeCompressionMode,
    },
    /// Supplied verification secret byte length differed from `expected_bytes` (`32`).
    VerificationSecretLengthMismatch {
        /// Expected `32`-byte Option H1 verification-secret byte width.
        expected_bytes: usize,
        /// Actual verification-secret byte length observed.
        actual_bytes: usize,
    },
    /// Option C1 `Absent` plaintext-root disclosure mode was invoked on an outboard, slice-proof, or custody-challenge
    /// tree-proof operation that requires an active Merkle tree.
    AbsentDisclosureForbidsTreeProof,
    /// Computed or received `64`-byte Merkle root equaled the forbidden all-zero sentinel `[0_u8; 64]` outside
    /// `PlaintextRootDisclosureMode::Absent`.
    AllZeroMerkleRoot,
    /// Committed object byte length disagreed with the total byte length declared in outboard or challenge metadata.
    ObjectLengthMismatch {
        /// Total object byte length declared by the commitment metadata.
        declared_total_bytes: u64,
        /// Actual object byte length supplied.
        actual_object_bytes: u64,
    },
    /// Pre-order Bao outboard payload exceeded `CT_MERKLE_MAX_OUTBOARD_BYTES`.
    OutboardExceedsCapacity {
        /// Maximum admissible outboard payload byte ceiling.
        max_outboard_bytes: usize,
        /// Actual outboard payload byte length observed.
        actual_outboard_bytes: usize,
    },
    /// Pre-order Bao outboard byte length disagreed with the exact `128 * parent_nodes(total_byte_length)` width.
    OutboardByteLengthMismatch {
        /// Total committed object byte length governing outboard tree geometry.
        total_byte_length: u64,
        /// Exact expected pre-order Bao outboard byte length (`128` bytes per internal parent node).
        expected_outboard_bytes: usize,
        /// Actual outboard byte length observed.
        actual_outboard_bytes: usize,
    },
    /// Internal `128`-byte parent node inside a pre-order Bao outboard disagreed with recomputed child chaining values.
    OutboardParentChainingMismatch {
        /// Zero-based pre-order parent node index where child chaining verification failed.
        parent_node_index: u64,
        /// Total internal parent node count for the committed object.
        total_parent_nodes: u64,
    },
    /// Root recomputed from object bytes and outboard disagreed with the expected Merkle root commitment.
    OutboardRootMismatch {
        /// Total committed object byte length evaluated during root verification.
        total_byte_length: u64,
    },
    /// `slice_start + u64::from(slice_byte_length)` overflowed `u64`.
    SliceRangeOverflow {
        /// Starting byte offset of the requested slice.
        slice_start: u64,
        /// Requested slice byte length that overflowed `u64` when added to `slice_start`.
        slice_byte_length: u32,
    },
    /// Requested or candidate verified slice byte length exceeded the stage's `max_slice_bytes` bound.
    SliceLengthExceedsBound {
        /// Maximum admissible slice byte length configured for the operation.
        max_slice_bytes: u32,
        /// Actual slice byte length observed.
        actual_slice_bytes: usize,
    },
    /// Zero-length slice was requested or presented on a non-empty committed object (`total_byte_length > 0`).
    EmptySliceOnNonEmptyObject {
        /// Non-zero committed object byte length.
        total_byte_length: u64,
        /// Starting byte offset supplied with `slice_byte_length == 0`.
        slice_start: u64,
    },
    /// Requested or candidate slice `[slice_start .. slice_start + slice_byte_length]` exceeded `total_byte_length`
    /// (or violated `0`-byte root-leaf `slice_start == 0, slice_byte_length == 0` geometry).
    SliceOutOfObjectBounds {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Starting byte offset of the out-of-bounds slice.
        slice_start: u64,
        /// Byte length of the out-of-bounds slice.
        slice_byte_length: u32,
    },
    /// Candidate `MerkleVerifiedSliceView` leaf-interval metadata disagreed with the canonical `4 KiB`-leaf interval
    /// derived from `(total_byte_length, slice_start, slice_byte_length)`.
    SliceLeafGeometryMismatch {
        /// Expected zero-based first spanned `4 KiB` leaf index.
        expected_first_leaf_index: u64,
        /// Actual zero-based first spanned `4 KiB` leaf index presented by the slice view.
        actual_first_leaf_index: u64,
        /// Expected count of `4 KiB` leaves spanned by the slice.
        expected_spanned_leaves: u32,
        /// Actual count of `4 KiB` leaves declared by the slice view.
        actual_spanned_leaves: u32,
        /// Expected byte width of the final spanned leaf (`0..=4_096`).
        expected_final_leaf_bytes: u32,
        /// Actual byte width of the final spanned leaf declared by the slice view.
        actual_final_leaf_bytes: u32,
    },
    /// Candidate `MerkleVerifiedSliceView` unaligned leading-prefix or trailing-suffix boundary-witness byte lengths
    /// disagreed with the canonical leaf-boundary witness widths for `(total_byte_length, slice_start, slice_byte_length)`.
    SliceBoundaryWitnessLengthMismatch {
        /// Expected byte length of the leading boundary-prefix witness (`0..4_096`).
        expected_leading_prefix_bytes: usize,
        /// Actual byte length of the leading boundary-prefix witness presented.
        actual_leading_prefix_bytes: usize,
        /// Expected byte length of the trailing boundary-suffix witness (`0..4_096`).
        expected_trailing_suffix_bytes: usize,
        /// Actual byte length of the trailing boundary-suffix witness presented.
        actual_trailing_suffix_bytes: usize,
    },
    /// Candidate verified-slice payload byte count disagreed with declared `expected_slice_bytes`.
    CandidateSliceLengthMismatch {
        /// Declared slice byte length in the slice header or range descriptor.
        expected_slice_bytes: u32,
        /// Actual candidate slice payload byte count observed.
        actual_slice_bytes: usize,
    },
    /// Candidate verified-slice `total_byte_length` disagreed with expected commitment `total_byte_length`.
    SliceMetadataMismatch {
        /// Expected committed total object byte length.
        expected_total_bytes: u64,
        /// Candidate slice total object byte length observed.
        candidate_total_bytes: u64,
    },
    /// Pre-order Bao slice-proof byte length disagreed with the exact subtree proof byte count for
    /// `(total_byte_length, slice_start, slice_byte_length)`.
    SliceProofByteLengthMismatch {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Zero-based starting byte offset of the slice.
        slice_start: u64,
        /// Byte length of the slice.
        slice_byte_length: u32,
        /// Exact expected pre-order Bao slice-proof byte length.
        expected_proof_bytes: usize,
        /// Actual slice-proof byte length observed.
        actual_proof_bytes: usize,
    },
    /// Recomputed `CT-MERKLE-512-4K-V1` root over candidate slice leaves and sibling chaining values disagreed with
    /// the expected Merkle root commitment.
    SliceAuthenticationFailed {
        /// Total committed object byte length bound into `b_root`.
        total_byte_length: u64,
        /// Zero-based starting byte offset of the rejected slice.
        slice_start: u64,
        /// Byte length of the rejected slice.
        slice_byte_length: u32,
    },
    /// Custody-challenge request or audit packet carried the degenerate all-zero `32`-byte challenge nonce.
    AllZeroChallengeNonce,
    /// Custody-challenge packet header or coordinate field disagreed between request, audit packet, or target object.
    ChallengePacketMismatch {
        /// Closed identifier naming which custody-challenge field mismatched.
        mismatched_field: CtMerkleChallengeField,
    },
    /// `challenged_leaf_index` was greater than or equal to `total_leaf_count` for `total_byte_length`.
    ChallengeLeafOutOfBounds {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Total `4 KiB` leaf count (`1` for `0`-byte root-leaf objects).
        total_leaf_count: u64,
        /// Out-of-bounds zero-based `challenged_leaf_index`.
        challenged_leaf_index: u64,
    },
    /// Verified leaf payload byte length at `challenged_leaf_index` disagreed with the exact expected leaf width.
    ChallengeLeafLengthMismatch {
        /// Zero-based challenged leaf index.
        challenged_leaf_index: u64,
        /// Exact expected byte width (`0..=4_096`) at `challenged_leaf_index`.
        expected_leaf_bytes: u32,
        /// Actual leaf byte length observed.
        actual_leaf_bytes: usize,
    },
    /// Single-leaf root-to-leaf sibling path byte length disagreed with `64 * tree_depth(total_byte_length)`.
    ChallengePathByteLengthMismatch {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Zero-based challenged leaf index.
        challenged_leaf_index: u64,
        /// Exact expected sibling-path byte length (`64` bytes per ancestor level).
        expected_path_bytes: usize,
        /// Actual sibling-path byte length observed.
        actual_path_bytes: usize,
    },
    /// Single-leaf audit-packet root recomputation disagreed with the challenged target Merkle root.
    ChallengeAuthenticationFailed {
        /// Total committed object byte length bound into `b_root`.
        total_byte_length: u64,
        /// Zero-based challenged leaf index whose proof failed authentication.
        challenged_leaf_index: u64,
    },
    /// Domain-separation tag byte length violated the active [`CtMerkleSpongeMode`] invariant (`0` bytes required for
    /// `UncustomizedShake256`; `1..=max_domain_tag_bytes` required for `DomainSeparatedCshake256`).
    InvalidSpongeCustomization {
        /// Active [`CtMerkleSpongeMode`] whose customization constraint was violated.
        sponge_mode: CtMerkleSpongeMode,
        /// Actual domain-separation tag byte length supplied.
        domain_tag_bytes: usize,
        /// Maximum admissible domain-separation tag byte ceiling (`256`).
        max_domain_tag_bytes: usize,
    },
    /// Requested extendable-output (`XOF`) byte length fell outside `[min_bytes, max_bytes]`.
    XofOutputLengthOutOfRange {
        /// Minimum admissible XOF output byte length (`1`).
        min_bytes: usize,
        /// Maximum admissible XOF output byte ceiling (`262_144`).
        max_bytes: usize,
        /// Rejected XOF output byte length requested.
        actual_bytes: usize,
    },
}
