//! Closed failure-classification and challenge-field descriptors, move-only single-use input recovery carrier, and
//! secret-free thread-safe [`CtMerkleError`] surface for [`super`].

use hashing_port::declaration::{
    HashingCrossSlotRelation, HashingDeclarationError, HashingDigestSourceInput, HashingInput,
    HashingInputSlot, HashingOperationKind, HashingSingleUseInputProduct,
};

use crate::declaration::{
    CtMerkleDeclarationError, CtMerkleSpongeMode, CtMerkleTreeCompressionMode,
};

/// Closed refusal-target identifier naming which `concrete-hashing-ct-merkle` error descriptor set failed boundary
/// text admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleErrorIdentifierSet {
    /// [`CtMerkleFailureCategory`] boundary spelling admission (`"failure_category"`).
    FailureCategory,
    /// [`CtMerkleChallengeField`] boundary spelling admission (`"challenge_field"`).
    ChallengeField,
}

/// Closed failure-category classification partitioning [`CtMerkleError`] variants across declaration, input/disclosure,
/// outboard, verified-slice, custody-challenge, and sponge/XOF refusal domains.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, EC-02, BRANCH-CLOSED-SET-SPELLING-AND-ORDER, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: CtMerkleFailureCategory and CtMerkleErrorIdentifierSet expose distinct canonical spellings in strictly ascending Ord order, admit every canonical spelling, and fail closed on unrecognized names.
/// // Arrange: CtMerkleErrorIdentifierSet::ALL, CtMerkleFailureCategory::ALL, and unrecognized boundary text "network_timeout".
/// // Act: project canonical spellings, round-trip every category via try_from_name, and attempt try_from_name("network_timeout").
/// // Assert: spellings match canonical snake-case literals, ALL slices ascend strictly under Ord, round-trips equal ALL, and "network_timeout" returns UnrecognizedIdentifierName(FailureCategory).
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleError, CtMerkleErrorIdentifierSet, CtMerkleFailureCategory,
/// };
///
/// // Arrange
/// let sets = CtMerkleErrorIdentifierSet::ALL;
/// let categories = CtMerkleFailureCategory::ALL;
///
/// // Act
/// let set_spellings = sets.map(CtMerkleErrorIdentifierSet::name);
/// let category_spellings = categories.map(CtMerkleFailureCategory::name);
/// let round_tripped = category_spellings
///     .into_iter()
///     .map(CtMerkleFailureCategory::try_from_name)
///     .collect::<Result<Vec<CtMerkleFailureCategory>, CtMerkleError>>()?;
/// let refusal = CtMerkleFailureCategory::try_from_name("network_timeout");
///
/// // Assert
/// assert_eq!(set_spellings, ["failure_category", "challenge_field"]);
/// assert!(sets[0] < sets[1]);
/// assert_eq!(
///     category_spellings,
///     [
///         "declaration",
///         "input_or_disclosure",
///         "outboard",
///         "verified_slice",
///         "custody_challenge",
///         "sponge_or_xof",
///     ]
/// );
/// assert!(categories.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(round_tripped, categories);
/// assert_eq!(
///     refusal,
///     Err(CtMerkleError::UnrecognizedIdentifierName {
///         identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
///         unrecognized_name: String::from("network_timeout"),
///     })
/// );
/// # Ok::<(), CtMerkleError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleFailureCategory {
    /// Upstream declaration, product-frame, or boundary-identifier admission refusal (`"declaration"`).
    Declaration,
    /// Stage operation-kind, cross-slot, slot-capacity, verification-secret, or Option C1 disclosure refusal
    /// (`"input_or_disclosure"`).
    InputOrDisclosure,
    /// Root commitment or `3.125%` `128`-byte-parent pre-order Bao outboard refusal (`"outboard"`).
    Outboard,
    /// Streaming `4 KiB`-leaf verified-slice extraction or proof-verification refusal (`"verified_slice"`).
    VerifiedSlice,
    /// Random custody-challenge answer or `5,256 B` single-leaf audit-packet verification refusal
    /// (`"custody_challenge"`).
    CustodyChallenge,
    /// Sponge domain-customization or `SHAKE256` / `cSHAKE256` extendable-output (`XOF`) refusal (`"sponge_or_xof"`).
    SpongeOrXof,
}

/// Two-arm return alias for [`CtMerkleFailureCategory::try_from_name`] and `TryFrom<&str>`.
pub type CtMerkleFailureCategoryAdmitReturn = Result<CtMerkleFailureCategory, CtMerkleError>;

/// Closed custody-challenge packet header or coordinate field identifier reported by
/// [`CtMerkleError::ChallengePacketMismatch`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02, EC-02, BRANCH-CLOSED-SET-SPELLING-AND-ORDER, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: CtMerkleChallengeField maps all six audit-packet coordinates to canonical spellings in ascending Ord order, admits known names via TryFrom<&str>, and refuses unknown names.
/// // Arrange: CtMerkleChallengeField::ALL and unrecognized field spelling "sibling_digest".
/// // Act: project canonical spellings, admit each via TryFrom<&str>, and attempt TryFrom::try_from("sibling_digest").
/// // Assert: spellings and ascending Ord match ALL, and "sibling_digest" returns UnrecognizedIdentifierName(ChallengeField).
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleChallengeField, CtMerkleError, CtMerkleErrorIdentifierSet,
/// };
///
/// // Arrange
/// let fields = CtMerkleChallengeField::ALL;
///
/// // Act
/// let spellings = fields.map(CtMerkleChallengeField::name);
/// let admitted = spellings
///     .into_iter()
///     .map(CtMerkleChallengeField::try_from)
///     .collect::<Result<Vec<CtMerkleChallengeField>, CtMerkleError>>()?;
/// let refusal = CtMerkleChallengeField::try_from("sibling_digest");
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "packet_kind",
///         "commitment_scheme",
///         "challenge_nonce",
///         "target_root",
///         "total_byte_length",
///         "challenged_leaf_index",
///     ]
/// );
/// assert!(fields.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(admitted, fields);
/// assert_eq!(
///     refusal,
///     Err(CtMerkleError::UnrecognizedIdentifierName {
///         identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
///         unrecognized_name: String::from("sibling_digest"),
///     })
/// );
/// # Ok::<(), CtMerkleError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleChallengeField {
    /// Custody-challenge packet phase/kind (`Request` vs `AuditPacket`, `"packet_kind"`).
    PacketKind,
    /// Active Merkle commitment scheme identifier (`"commitment_scheme"`).
    CommitmentScheme,
    /// `32`-byte custody-challenge nonce (`"challenge_nonce"`).
    ChallengeNonce,
    /// Target `64`-byte Merkle root commitment (`"target_root"`).
    TargetRoot,
    /// Committed total object byte length (`"total_byte_length"`).
    TotalByteLength,
    /// Zero-based challenged `4 KiB` leaf index (`"challenged_leaf_index"`).
    ChallengedLeafIndex,
}

/// Two-arm return alias for [`CtMerkleChallengeField::try_from_name`] and `TryFrom<&str>`.
pub type CtMerkleChallengeFieldAdmitReturn = Result<CtMerkleChallengeField, CtMerkleError>;

/// Move-only pre-effect single-use input recovery carrier supplying unconsumed
/// [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] custody to [`CtMerkleError::into_hashing_error`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02, EC-02, BRANCH-INTO-HASHING-ERROR-PRESERVES-SINGLE-USE-INPUT
/// // Contract: CtMerkleError::into_hashing_error moves unconsumed SingleUseWrapper custody out of CtMerkleSingleUseRecovery::SingleUseProduct into HashingError without copying or committing its payload.
/// // Arrange: 4-byte Unscoped EntropyDraw SingleUseWrapper inside HashingSingleUseInputProduct and an InvalidSpongeCustomization refusal.
/// // Act: lift the refusal into HashingError with CtMerkleSingleUseRecovery::SingleUseProduct, downcast the opaque member source, and extract the unconsumed SingleUseWrapper by move.
/// // Assert: outer HashingError equals expected PreEffectMember ValueRefusal for HashingIdentifier::CtMerkle, downcast_member_source recovers the exact CtMerkleError, and the recovered SingleUseWrapper commits cleanly once.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use concrete_hashing_ct_merkle::declaration::CtMerkleSpongeMode;
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleError, CtMerkleHashingErrorParams, CtMerkleSingleUseRecovery,
/// };
/// use hashing_port::declaration::{
///     HashingIdentifier, HashingSingleUseInputForm, HashingSingleUseInputProduct,
///     HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
/// };
/// use hashing_port::error::{
///     HashingDisposition, HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
///     HashingRecoverableDisposition,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 4,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0x11, 0x22, 0x33, 0x44],
///         },
///     )?),
/// })?;
/// let expected_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0x11, 0x22, 0x33, 0x44],
///         },
///     )?),
/// })?;
/// let product = HashingSingleUseInputProduct::try_new(
///     HashingSingleUseInputProductConstructorParams {
///         form: HashingSingleUseInputForm { single_use_form },
///         view: HashingSingleUseInputView {
///             single_use_input: wrapper,
///         },
///     },
/// )
/// .map_err(|err| err.reason)?;
/// let expected_member_error = CtMerkleError::InvalidSpongeCustomization {
///     sponge_mode: CtMerkleSpongeMode::UncustomizedShake256,
///     domain_tag_bytes: 8,
///     max_domain_tag_bytes: 256,
/// };
/// let expected_hashing_error = HashingError::new(HashingErrorConstructorParams {
///     origin: HashingErrorOrigin::PreEffectMember {
///         disposition: HashingRecoverableDisposition::ValueRefusal,
///         member_identifier: HashingIdentifier::CtMerkle,
///         source: Box::new(expected_member_error.clone()),
///         unconsumed_single_use_inputs: vec![expected_wrapper],
///     },
/// });
///
/// // Act
/// let hashing_error = expected_member_error.clone().into_hashing_error(
///     CtMerkleHashingErrorParams {
///         recovery: CtMerkleSingleUseRecovery::SingleUseProduct(product),
///     },
/// );
///
/// // Assert
/// assert_eq!(hashing_error, expected_hashing_error);
/// assert_eq!(hashing_error.disposition(), HashingDisposition::ValueRefusal);
/// assert_eq!(hashing_error.member_identifier(), Some(HashingIdentifier::CtMerkle));
/// assert_eq!(
///     hashing_error.downcast_member_source::<CtMerkleError>(),
///     Some(&expected_member_error)
/// );
/// let mut recovered = hashing_error.into_unconsumed_single_use_inputs();
/// assert_eq!(recovered.len(), 1);
/// if let Some(unconsumed) = recovered.pop() {
///     let receipt = unconsumed
///         .commit(SingleUseCommitParams {
///             mode: SingleUseCommitMode::OutputEmission,
///         })
///         .map_err(|err| err.reason)?;
///     assert_eq!(receipt.form_descriptor, single_use_form);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CtMerkleSingleUseRecovery {
    /// No move-only single-use input envelope or product was held when the refusal occurred.
    Empty,
    /// Full move-aware [`HashingInput`] stage envelope whose unconsumed single-use input (if any) is preserved by move.
    StageInput(HashingInput),
    /// Move-aware [`HashingDigestSourceInput`] primary digest/XOF source slot whose unconsumed single-use input (if
    /// any) is preserved by move.
    DigestSource(HashingDigestSourceInput),
    /// Move-only [`HashingSingleUseInputProduct`] whose unconsumed single-use wrapper is preserved by move.
    SingleUseProduct(HashingSingleUseInputProduct),
}

/// Move-only conversion parameters required by [`CtMerkleError::into_hashing_error`] so `IHashingPort` entrypoints
/// explicitly account for single-use input recovery instead of implicitly discarding custody via `?`.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CtMerkleHashingErrorParams {
    /// Pre-effect move-only single-use input recovery custody carried into [`hashing_port::error::HashingError`].
    pub recovery: CtMerkleSingleUseRecovery,
}

/// Secret-free uniquely owned thread-safe concrete member error for `CT-MERKLE-512-4K-V1` outboard, verified-slice,
/// custody-challenge, Option C1 disclosure, and `Keccak-f[1600]` sponge/XOF refusals.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, EC-02, BRANCH-CATEGORY-DECLARATION-AND-INPUT-DISCLOSURE, BRANCH-CATEGORY-MERKLE-OUTBOARD-SLICE-CHALLENGE-AND-SPONGE, BRANCH-MEMBER-IDENTITY-AND-VALUE-REFUSAL-DISPOSITION, BRANCH-INTO-OPAQUE-MEMBER-ERROR, BRANCH-INTO-HASHING-ERROR-EMPTY-OR-NON-SINGLE-USE-RECOVERY, BRANCH-ERROR-SOURCE-DELEGATION-AND-LOCAL-NONE, BRANCH-ERROR-DIAGNOSTICS-AND-EQUALITY-SECRET-FREE
/// // Contract: CtMerkleError classifies failures deterministically, wraps upstream declaration errors with intact Error::source(), formats secret-free coordinates, boxes into OpaqueHashingMemberError, and lifts into HashingError under ValueRefusal.
/// // Arrange: a local SliceAuthenticationFailed refusal and a wrapped CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode refusal.
/// // Act: inspect category, member_identifier, dispositions, Display, Error::source(), OpaqueHashingMemberError::from, and into_hashing_error(Empty).
/// // Assert: categories, CtMerkle member identity, ValueRefusal dispositions, source() presence/absence, coordinate Display text, outer HashingError equality, and downcast_member_source match independent expectations.
/// use std::error::Error;
/// use concrete_hashing_ct_merkle::declaration::CtMerkleDeclarationError;
/// use concrete_hashing_ct_merkle::error::{
///     CtMerkleError, CtMerkleFailureCategory, CtMerkleHashingErrorParams,
///     CtMerkleSingleUseRecovery,
/// };
/// use hashing_port::declaration::HashingIdentifier;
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
/// let opaque = OpaqueHashingMemberError::from(slice_refusal.clone());
/// let hashing_error = slice_refusal.clone().into_hashing_error(CtMerkleHashingErrorParams {
///     recovery: CtMerkleSingleUseRecovery::Empty,
/// });
///
/// // Assert
/// assert_eq!(slice_refusal.category(), CtMerkleFailureCategory::VerifiedSlice);
/// assert_eq!(wrapped_declaration.category(), CtMerkleFailureCategory::Declaration);
/// assert_eq!(slice_refusal.member_identifier(), HashingIdentifier::CtMerkle);
/// assert_eq!(
///     slice_refusal.recoverable_disposition(),
///     HashingRecoverableDisposition::ValueRefusal
/// );
/// assert_eq!(slice_refusal.disposition(), HashingDisposition::ValueRefusal);
/// assert!(slice_refusal.source().is_none());
/// assert!(wrapped_declaration.source().is_some());
/// assert!(rendered.contains("16384"));
/// assert!(rendered.contains("4096"));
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
