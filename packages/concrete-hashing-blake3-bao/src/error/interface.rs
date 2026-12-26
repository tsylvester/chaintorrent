//! Closed failure classification enums, [`Blake3BaoErrorKind`], constructor parameter structs,
//! move-only [`Blake3BaoError`], and consuming [`Blake3BaoErrorParts`] surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitError, SingleUseWrapper, SingleUseWrapperError,
};
use hashing_port::declaration::{
    HashingBoundedField, HashingDeclarationError, HashingOperationKind, HashingSecurityTier,
    HashingSingleUseEncodeError,
};
use hashing_port::error::HashingRecoverableDisposition;

/// Closed Option C1 universal `CtMerkle512_4kV1` exclusion reason refused by
/// [`crate::declaration::BLAKE3_BAO_IDENTIFIER`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-SET-SPELLING-AND-WIRE-CODE
/// // Contract: Blake3BaoExclusionReason exposes strictly ascending ALL, canonical snake-case names, and nonzero wire codes 1..=3.
/// // Arrange: Blake3BaoExclusionReason::ALL.
/// // Act: project (name, wire_code) across ALL and collect into a BTreeSet.
/// // Assert: projected pairs match canonical spellings 1..=3 and BTreeSet order matches ALL.
/// use std::collections::BTreeSet;
/// use concrete_hashing_blake3_bao::error::Blake3BaoExclusionReason;
///
/// // Arrange
/// let all = Blake3BaoExclusionReason::ALL;
///
/// // Act
/// let projected: Vec<(&'static str, u8)> =
///     all.iter().map(|reason| (reason.name(), reason.wire_code())).collect();
/// let ordered: Vec<Blake3BaoExclusionReason> = all.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(
///     projected,
///     vec![
///         ("public_plaintext_root", 1_u8),
///         ("claim_set_object_role", 2_u8),
///         ("claim_set_transcript_input", 3_u8),
///     ]
/// );
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3BaoExclusionReason {
    /// Option C1 excludes `PlaintextRootDisclosureMode::Public` (`"public_plaintext_root"`, wire code `1`).
    PublicPlaintextRoot,
    /// Option C1 excludes `MerkleObjectRole::ClaimSet` (`"claim_set_object_role"`, wire code `2`).
    ClaimSetObjectRole,
    /// Option C1 excludes `HashingByteInputRole::ClaimSetTranscript` (`"claim_set_transcript_input"`, wire code `3`).
    ClaimSetTranscriptInput,
}

/// Closed per-field `CR-02` storage-custody challenge and audit-packet verification refusal classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3BaoCustodyMismatchField {
    /// Custody challenge nonce disagreed or was invalid (`"nonce"`, wire code `1`).
    Nonce,
    /// Challenged target Merkle root disagreed (`"target_root"`, wire code `2`).
    TargetRoot,
    /// Declared total object byte length disagreed (`"total_byte_length"`, wire code `3`).
    TotalByteLength,
    /// Challenged `1 KiB` leaf index disagreed or fell out of bounds (`"challenged_leaf_index"`, wire code `4`).
    ChallengedLeafIndex,
    /// Verified leaf byte length disagreed with the expected leaf width (`"leaf_byte_length"`, wire code `5`).
    LeafByteLength,
    /// Leaf Bao inclusion proof failed verification (`"leaf_proof"`, wire code `6`).
    LeafProof,
}

/// Closed private `bao` / `blake3` processing stage that surfaced a confined engine failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3BaoEngineStage {
    /// Pre-order Bao `1 KiB`-leaf outboard encoding stage (`"outboard_encode"`, wire code `1`).
    OutboardEncode,
    /// Verified Bao slice extraction stage (`"slice_extract"`, wire code `2`).
    SliceExtract,
    /// Verified Bao slice decoding and root verification stage (`"slice_decode"`, wire code `3`).
    SliceDecode,
    /// Single-leaf custody-challenge proof verification stage (`"custody_verify"`, wire code `4`).
    CustodyVerify,
}

/// Closed secret-free engine failure category confining `bao` `std::io::ErrorKind` outcomes without leaking raw
/// `std::io::Error` values.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-IO-KIND-INVALID-DATA, BRANCH-IO-KIND-UNEXPECTED-EOF, BRANCH-IO-KIND-INVALID-INPUT, BRANCH-IO-KIND-OTHER-INTERNAL-STREAM
/// // Contract: Blake3BaoEngineFailureCategory::from_io_error_kind maps InvalidData, UnexpectedEof, InvalidInput, and all other std::io::ErrorKind values into closed secret-free categories.
/// // Arrange: InvalidData, UnexpectedEof, InvalidInput, and BrokenPipe std::io::ErrorKind values.
/// // Act: classify each ErrorKind with Blake3BaoEngineFailureCategory::from_io_error_kind.
/// // Assert: each ErrorKind maps to its exact closed Blake3BaoEngineFailureCategory variant.
/// use std::io::ErrorKind;
/// use concrete_hashing_blake3_bao::error::Blake3BaoEngineFailureCategory;
///
/// // Arrange
/// let kinds = [
///     ErrorKind::InvalidData,
///     ErrorKind::UnexpectedEof,
///     ErrorKind::InvalidInput,
///     ErrorKind::BrokenPipe,
/// ];
///
/// // Act
/// let categories: Vec<Blake3BaoEngineFailureCategory> = kinds
///     .into_iter()
///     .map(Blake3BaoEngineFailureCategory::from_io_error_kind)
///     .collect();
///
/// // Assert
/// assert_eq!(
///     categories,
///     vec![
///         Blake3BaoEngineFailureCategory::InvalidProofData,
///         Blake3BaoEngineFailureCategory::UnexpectedEndOfStream,
///         Blake3BaoEngineFailureCategory::InvalidInputRange,
///         Blake3BaoEngineFailureCategory::InternalStreamIo,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3BaoEngineFailureCategory {
    /// Bao proof, hash, or frame-integrity `InvalidData` refusal (`"invalid_proof_data"`, wire code `1`).
    InvalidProofData,
    /// Truncated outboard or slice proof stream `UnexpectedEof` refusal (`"unexpected_end_of_stream"`, wire code `2`).
    UnexpectedEndOfStream,
    /// Rejected slice-offset or stream-parameter `InvalidInput` refusal (`"invalid_input_range"`, wire code `3`).
    InvalidInputRange,
    /// Any other confined in-process stream `std::io::ErrorKind` (`"internal_stream_io"`, wire code `4`).
    InternalStreamIo,
}

/// Secret-free typed member failure classification carried by [`Blake3BaoError`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-ERROR-KIND-SPELLING, BRANCH-DIAGNOSTICS-DEBUG-AND-DISPLAY-SECRET-FREE@v2
/// // Contract: Blake3BaoErrorKind exposes distinct canonical kind_name spellings and secret-free Display formatting.
/// // Arrange: OptionC1Exclusion and BaoEngine variants.
/// // Act: inspect kind_name and format via Display.
/// // Assert: kind_name and Display contain canonical closed-enum spellings without leaking raw bytes.
/// use concrete_hashing_blake3_bao::error::{
///     Blake3BaoEngineFailureCategory, Blake3BaoEngineStage, Blake3BaoErrorKind,
///     Blake3BaoExclusionReason,
/// };
///
/// // Arrange
/// let exclusion = Blake3BaoErrorKind::OptionC1Exclusion {
///     reason: Blake3BaoExclusionReason::PublicPlaintextRoot,
/// };
/// let engine = Blake3BaoErrorKind::BaoEngine {
///     stage: Blake3BaoEngineStage::SliceDecode,
///     category: Blake3BaoEngineFailureCategory::InvalidProofData,
/// };
///
/// // Act
/// let exclusion_text = format!("{exclusion}");
/// let engine_text = format!("{engine}");
///
/// // Assert
/// assert_eq!(exclusion.kind_name(), "option_c1_exclusion");
/// assert_eq!(engine.kind_name(), "bao_engine");
/// assert!(exclusion_text.contains("option_c1_exclusion"));
/// assert!(exclusion_text.contains("public_plaintext_root"));
/// assert!(engine_text.contains("bao_engine"));
/// assert!(engine_text.contains("slice_decode"));
/// assert!(engine_text.contains("invalid_proof_data"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blake3BaoErrorKind {
    /// Upstream [`HashingDeclarationError`] preserved unchanged from [`hashing_port::declaration`].
    HashingDeclaration(HashingDeclarationError),
    /// Upstream [`SecretWrapperError`] preserved unchanged from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Upstream [`SingleUseWrapperError`] preserved unchanged from [`boundary_wrappers::single_use_wrapper`].
    SingleUseWrapper(SingleUseWrapperError),
    /// Refused `PostQuantumCategory5` or other non-`Classical128` security tier on `Blake3Bao`.
    UnsupportedSecurityTier {
        /// Unsupported [`HashingSecurityTier`] requested by the caller.
        requested_tier: HashingSecurityTier,
    },
    /// Refused Option C1 universal `CtMerkle512_4kV1` role, disclosure mode, or transcript input.
    OptionC1Exclusion {
        /// Closed [`Blake3BaoExclusionReason`] naming the excluded Option C1 surface.
        reason: Blake3BaoExclusionReason,
    },
    /// Refused pairing a confidential (`SecretMaterial` or `SingleUseMaterial`) source with a public output target.
    ConfidentialSourcePublicOutput,
    /// Refused missing verification secret on `PlaintextKeyed` or unexpected secret on unkeyed modes.
    VerificationSecretPresenceMismatch {
        /// Whether the operation's disclosure mode required a verification secret.
        expected_present: bool,
        /// Whether a verification secret was actually supplied.
        actual_present: bool,
    },
    /// Refused keyed verification secret whose width differed from `BLAKE3_BAO_CHAINING_VALUE_BYTES` (`32`).
    KeyedVerificationSecretWidthMismatch {
        /// Required keyed verification secret byte width (`32`).
        expected_bytes: usize,
        /// Actual verification secret byte width supplied.
        actual_bytes: usize,
    },
    /// Refused payload, tag, or slice exceeding a declared `BLAKE3_BAO_MAX_*_BYTES` ceiling.
    InputCeilingExceeded {
        /// Bounded [`HashingBoundedField`] whose ceiling was exceeded.
        field: HashingBoundedField,
        /// Declared maximum admissible byte ceiling.
        ceiling_bytes: usize,
        /// Actual byte length observed.
        actual_bytes: usize,
    },
    /// Refused zero or out-of-range XOF or `BYTES64_DIGEST_BYTE_LENGTH` output byte width.
    OutputByteLengthOutOfRange {
        /// Minimum admissible output byte length.
        min_bytes: usize,
        /// Maximum admissible output byte length.
        max_bytes: usize,
        /// Actual requested output byte length.
        actual_bytes: usize,
    },
    /// Refused `CommitmentSchemeId::Blake3Bao1k` `64`-byte root carrying non-zero bytes in its `32`-byte tail.
    NonCanonicalRootPadding {
        /// Expected zero-right-padded tail byte length (`32`).
        expected_zero_tail_bytes: usize,
    },
    /// Refused missing, truncated, or trailing-byte Bao `1 KiB`-leaf outboard.
    OutboardLengthMismatch {
        /// Committed object byte length governing exact outboard size.
        object_byte_length: u64,
        /// Exact expected Bao outboard byte length.
        expected_outboard_bytes: usize,
        /// Actual outboard byte length supplied.
        actual_outboard_bytes: usize,
    },
    /// Refused `u64` offset overflow or slice range extending past `object_byte_length`.
    SliceRangeOutOfBounds {
        /// Committed object byte length.
        object_byte_length: u64,
        /// Starting byte offset of the slice.
        slice_start: u64,
        /// Declared byte length of the slice.
        slice_byte_length: u32,
    },
    /// Refused corrupted slice bytes, corrupted parent chaining values, wrong verification key, or mismatched root.
    VerifiedSliceRootMismatch,
    /// Refused decoded slice byte length disagreeing with declared `slice_byte_length` or `0`-byte root-leaf width.
    VerifiedSliceLengthMismatch {
        /// Expected verified slice byte length.
        expected_bytes: usize,
        /// Actual decoded slice byte length.
        actual_bytes: usize,
    },
    /// Refused per-field `CR-02` storage-custody challenge or audit-packet mismatch.
    CustodyChallengeMismatch {
        /// Closed [`Blake3BaoCustodyMismatchField`] identifying the mismatched custody field.
        field: Blake3BaoCustodyMismatchField,
    },
    /// Confined private `bao` / `blake3` engine failure mapped into secret-free stage and category facts.
    BaoEngine {
        /// Closed [`Blake3BaoEngineStage`] where the confined engine failure occurred.
        stage: Blake3BaoEngineStage,
        /// Closed [`Blake3BaoEngineFailureCategory`] classifying the confined I/O error kind.
        category: Blake3BaoEngineFailureCategory,
    },
}

/// Total constructor parameters for [`Blake3BaoError::new`].
#[derive(Debug)]
pub struct Blake3BaoErrorConstructorParams {
    /// Closed `hashing-port` operation raising the refusal.
    pub operation: HashingOperationKind,
    /// Pre-effect recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: HashingRecoverableDisposition,
    /// Secret-free typed member failure classification.
    pub kind: Blake3BaoErrorKind,
    /// Unconsumed move-only [`SingleUseWrapper`] inputs preserved for caller recovery.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Total constructor parameters for [`Blake3BaoError::from_single_use_commit_error`].
#[derive(Debug)]
pub struct Blake3BaoSingleUseCommitErrorParams {
    /// Closed `hashing-port` operation raising the refusal.
    pub operation: HashingOperationKind,
    /// Pre-effect recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: HashingRecoverableDisposition,
    /// Move-only [`SingleUseCommitError`] preserving its refusal reason and unconsumed [`SingleUseWrapper`].
    pub commit_error: SingleUseCommitError,
}

/// Total constructor parameters for [`Blake3BaoError::from_single_use_encode_error`].
#[derive(Debug)]
pub struct Blake3BaoSingleUseEncodeErrorParams {
    /// Closed `hashing-port` operation raising the refusal.
    pub operation: HashingOperationKind,
    /// Pre-effect recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: HashingRecoverableDisposition,
    /// Move-only [`HashingSingleUseEncodeError`] preserving its refusal reason and unconsumed [`SingleUseWrapper`].
    pub encode_error: HashingSingleUseEncodeError,
}

/// Consuming move-only decomposition of [`Blake3BaoError`] returned by [`Blake3BaoError::into_parts`].
#[derive(Debug)]
pub struct Blake3BaoErrorParts {
    /// Closed `hashing-port` operation that raised the refusal.
    pub operation: HashingOperationKind,
    /// Pre-effect recoverable disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: HashingRecoverableDisposition,
    /// Secret-free typed member failure classification.
    pub kind: Blake3BaoErrorKind,
    /// Unconsumed move-only [`SingleUseWrapper`] inputs preserved for caller recovery.
    pub unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}

/// Uniquely owned secret-free thread-safe move-only concrete member error for `concrete-hashing-blake3-bao`.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-NEW-MEMBER-ERROR, BRANCH-INSPECT-MEMBER-ERROR-METADATA, BRANCH-ERROR-SOURCE-MEMBER-ORIGINATED-NONE, BRANCH-LIFT-INTO-HASHING-ERROR-WITH-SINGLE-USE-TRANSFER, BRANCH-EQ-MATCH
/// // Contract: Blake3BaoError preserves metadata, reports Blake3Bao member identity, lifts into HashingError transferring unconsumed SingleUseWrapper custody while keeping downcast_member_source intact, and compares whole-value equality.
/// // Arrange: a 4-byte secret-backed SingleUseWrapper, expected detached Blake3BaoError, and Blake3BaoErrorConstructorParams carrying VerifiedSliceRootMismatch.
/// // Act: construct Blake3BaoError::new, inspect metadata and Error::source(), lift via into_hashing_error, downcast &Blake3BaoError, extract SingleUseWrapper inputs by move, and commit the recovered wrapper.
/// // Assert: member_identifier is Blake3Bao, operation/disposition/hashing_disposition/kind/unconsumed_single_use_inputs match constructor params, source() is None, lifted HashingError reports ValueRefusal and Some(Blake3Bao), downcast_member_source equals the detached Blake3BaoError, and the recovered SingleUseWrapper commits with matching form_descriptor.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use concrete_hashing_blake3_bao::error::{
///     Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind,
/// };
/// use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
/// use hashing_port::error::{HashingDisposition, HashingRecoverableDisposition};
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 4,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
/// })?;
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(secret),
/// })?;
/// let expected_detached = Blake3BaoError::new(Blake3BaoErrorConstructorParams {
///     operation: HashingOperationKind::VerifySliceProof,
///     disposition: HashingRecoverableDisposition::ValueRefusal,
///     kind: Blake3BaoErrorKind::VerifiedSliceRootMismatch,
///     unconsumed_single_use_inputs: Vec::new(),
/// });
///
/// // Act
/// let member_error = Blake3BaoError::new(Blake3BaoErrorConstructorParams {
///     operation: HashingOperationKind::VerifySliceProof,
///     disposition: HashingRecoverableDisposition::ValueRefusal,
///     kind: Blake3BaoErrorKind::VerifiedSliceRootMismatch,
///     unconsumed_single_use_inputs: vec![wrapper],
/// });
/// let member_identifier = member_error.member_identifier();
/// let operation = member_error.operation();
/// let disposition = member_error.disposition();
/// let hashing_disposition = member_error.hashing_disposition();
/// let kind = member_error.kind().clone();
/// let unconsumed_len = member_error.unconsumed_single_use_inputs().len();
/// let source_is_none = member_error.source().is_none();
/// let hashing_error = member_error.into_hashing_error();
/// let lifted_disposition = hashing_error.disposition();
/// let lifted_member_identifier = hashing_error.member_identifier();
/// let downcast_matches =
///     hashing_error.downcast_member_source::<Blake3BaoError>() == Some(&expected_detached);
/// let mut recovered = hashing_error.into_unconsumed_single_use_inputs();
/// let recovered_len = recovered.len();
/// let committed_form = match recovered.pop() {
///     Some(recovered_wrapper) => Some(
///         recovered_wrapper
///             .commit(SingleUseCommitParams {
///                 mode: SingleUseCommitMode::OutputEmission,
///             })
///             .map_err(|err| err.reason)?
///             .form_descriptor,
///     ),
///     None => None,
/// };
///
/// // Assert
/// assert_eq!(member_identifier, HashingIdentifier::Blake3Bao);
/// assert_eq!(operation, HashingOperationKind::VerifySliceProof);
/// assert_eq!(disposition, HashingRecoverableDisposition::ValueRefusal);
/// assert_eq!(hashing_disposition, HashingDisposition::ValueRefusal);
/// assert_eq!(kind, Blake3BaoErrorKind::VerifiedSliceRootMismatch);
/// assert_eq!(unconsumed_len, 1);
/// assert!(source_is_none);
/// assert_eq!(lifted_disposition, HashingDisposition::ValueRefusal);
/// assert_eq!(lifted_member_identifier, Some(HashingIdentifier::Blake3Bao));
/// assert!(downcast_matches);
/// assert_eq!(recovered_len, 1);
/// assert_eq!(committed_form, Some(single_use_form));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Blake3BaoError {
    pub(super) operation: HashingOperationKind,
    pub(super) disposition: HashingRecoverableDisposition,
    pub(super) kind: Blake3BaoErrorKind,
    pub(super) unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
}
