//! Package-internal types, closed operation and sponge-output target identifiers, typed request payloads,
//! typed success outputs, and four-slot dispatch signature aliases for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeRequestView,
    MerkleVerifiedSliceView,
};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_CHALLENGE_NONCE_BYTES, CtMerkleSpongeMode,
    CtMerkleTreeCompressionMode,
};
use crate::error::CtMerkleError;

/// Closed identifier enumerating every pure-Rust `CT-MERKLE-512-4K-V1` tree and sponge operation dispatched by
/// [`super::execute_ct_merkle_tree_engine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum CtMerkleTreeEngineOperation {
    /// Build a `CT-MERKLE-512-4K-V1` root commitment and `3.125%` pre-order Bao outboard (`"build_outboard"`).
    BuildOutboard,
    /// Authenticate an entire object and its `3.125%` pre-order Bao outboard against an expected root
    /// (`"verify_outboard"`).
    #[cfg(test)]
    VerifyOutboard,
    /// Authenticate and extract a verified slice, pre-order Bao proof, and boundary-leaf witnesses
    /// (`"extract_slice"`).
    ExtractSlice,
    /// Stream-verify a `MerkleVerifiedSliceView` against an expected root and byte range (`"verify_slice"`).
    VerifySlice,
    /// Authenticate an outboard path and build a single-leaf custody-challenge audit packet (`"answer_challenge"`).
    AnswerChallenge,
    /// Audit a custody-challenge `(request, audit_packet)` pair root-to-leaf (`"audit_challenge"`).
    AuditChallenge,
    /// Compute a fixed `64`-byte `SHAKE256` or `cSHAKE256` digest (`"digest_bytes64"`).
    DigestBytes64,
    /// Compute an extendable-output `SHAKE256` or `cSHAKE256` byte stream (`"expand_xof"`).
    ExpandXof,
}

/// Closed output destination selector for [`CtMerkleTreeEngineOperation::DigestBytes64`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum CtMerkleDigestOutputTarget {
    /// Emit a public fixed `[u8; 64]` digest array.
    PublicFixed,
    /// Emit a `64`-byte digest wrapped under [`SecretWrapper`] zeroize-on-drop custody.
    SecretWrapped {
        /// Target [`SecretFormDescriptor`] whose `declared_byte_length()` must equal `64`.
        output_secret_form: SecretFormDescriptor,
    },
}

/// Closed output destination selector for [`CtMerkleTreeEngineOperation::ExpandXof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum CtMerkleXofOutputTarget {
    /// Emit a public `Vec<u8>` extendable-output stream of `output_byte_length` bytes (`1..=262_144`).
    PublicStream {
        /// Requested output byte length (`1..=CT_MERKLE_MAX_XOF_OUTPUT_BYTES`).
        output_byte_length: usize,
    },
    /// Emit an extendable-output stream wrapped under [`SecretWrapper`] zeroize-on-drop custody.
    SecretWrapped {
        /// Target [`SecretFormDescriptor`] whose `declared_byte_length()` must lie in `1..=262_144`.
        output_secret_form: SecretFormDescriptor,
    },
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::BuildOutboard`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) struct CtMerkleBuildOutboardPayload<'a> {
    /// Tree compression mode (`UnkeyedCshake256_512` or `KeyedKmac256_512`; `AbsentSentinel` is refused).
    pub(crate) compression_mode: CtMerkleTreeCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac256_512`.
    pub(crate) verification_secret: Option<&'a SecretWrapper>,
    /// Declared total committed object byte length bound into the root flag and outboard header.
    pub(crate) declared_total_bytes: u64,
    /// Contiguous object bytes to commit.
    pub(crate) object_bytes: &'a [u8],
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::VerifyOutboard`].
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CtMerkleVerifyOutboardPayload<'a> {
    /// Tree compression mode (`UnkeyedCshake256_512` or `KeyedKmac256_512`; `AbsentSentinel` is refused).
    pub(crate) compression_mode: CtMerkleTreeCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac256_512`.
    pub(crate) verification_secret: Option<&'a SecretWrapper>,
    /// Expected non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub(crate) expected_root: CtMerkle512Root,
    /// Expected total committed object byte length.
    pub(crate) total_byte_length: u64,
    /// Contiguous object bytes authenticated against `outboard_bytes` and `expected_root`.
    pub(crate) object_bytes: &'a [u8],
    /// Pre-order Bao outboard payload (`8`-byte `u64le` header + `(total_leaf_count - 1) * 128` bytes).
    pub(crate) outboard_bytes: &'a [u8],
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::ExtractSlice`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) struct CtMerkleExtractSlicePayload<'a> {
    /// Tree compression mode (`UnkeyedCshake256_512` or `KeyedKmac256_512`; `AbsentSentinel` is refused).
    pub(crate) compression_mode: CtMerkleTreeCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac256_512`.
    pub(crate) verification_secret: Option<&'a SecretWrapper>,
    /// Expected non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub(crate) expected_root: CtMerkle512Root,
    /// Total committed object byte length.
    pub(crate) total_byte_length: u64,
    /// Zero-based starting byte offset of the slice to extract.
    pub(crate) slice_start: u64,
    /// Byte length of the slice to extract (`0` strictly on `0`-byte root leaf).
    pub(crate) slice_byte_length: u32,
    /// Contiguous object bytes from which the slice and boundary witnesses are extracted.
    pub(crate) object_bytes: &'a [u8],
    /// Authenticated pre-order Bao outboard payload.
    pub(crate) outboard_bytes: &'a [u8],
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::VerifySlice`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) struct CtMerkleVerifySlicePayload<'a> {
    /// Tree compression mode (`UnkeyedCshake256_512` or `KeyedKmac256_512`; `AbsentSentinel` is refused).
    pub(crate) compression_mode: CtMerkleTreeCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac256_512`.
    pub(crate) verification_secret: Option<&'a SecretWrapper>,
    /// Expected non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub(crate) expected_root: CtMerkle512Root,
    /// Expected total committed object byte length.
    pub(crate) expected_total_bytes: u64,
    /// Expected zero-based starting byte offset of the slice.
    pub(crate) expected_slice_start: u64,
    /// Expected slice payload byte length.
    pub(crate) expected_slice_byte_length: u32,
    /// Candidate decoded [`MerkleVerifiedSliceView`] carrying proof, slice, and boundary-leaf witnesses.
    pub(crate) slice_view: &'a MerkleVerifiedSliceView,
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::AnswerChallenge`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) struct CtMerkleAnswerChallengePayload<'a> {
    /// Tree compression mode (`UnkeyedCshake256_512` or `KeyedKmac256_512`; `AbsentSentinel` is refused).
    pub(crate) compression_mode: CtMerkleTreeCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac256_512`.
    pub(crate) verification_secret: Option<&'a SecretWrapper>,
    /// Decoded custody-challenge request specifying target root, total length, nonce, and leaf index.
    pub(crate) request: &'a MerkleCustodyChallengeRequestView,
    /// Contiguous committed object bytes answering the challenged leaf.
    pub(crate) object_bytes: &'a [u8],
    /// Pre-order Bao outboard payload authenticating the root-to-leaf path.
    pub(crate) outboard_bytes: &'a [u8],
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::AuditChallenge`].
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) struct CtMerkleAuditChallengePayload<'a> {
    /// Tree compression mode (`UnkeyedCshake256_512` or `KeyedKmac256_512`; `AbsentSentinel` is refused).
    pub(crate) compression_mode: CtMerkleTreeCompressionMode,
    /// Optional `32`-byte `MemoryOnly` `VerificationSecret` required strictly under `KeyedKmac256_512`.
    pub(crate) verification_secret: Option<&'a SecretWrapper>,
    /// Expected custody-challenge request view.
    pub(crate) request: &'a MerkleCustodyChallengeRequestView,
    /// Candidate custody-challenge audit packet view authenticated against `request`.
    pub(crate) audit_packet: &'a MerkleCustodyChallengeAuditPacketView,
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::DigestBytes64`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CtMerkleDigestBytes64Payload<'a> {
    /// Active `Keccak-f[1600]` sponge mode (`UncustomizedShake256` or `DomainSeparatedCshake256`).
    pub(crate) sponge_mode: CtMerkleSpongeMode,
    /// Domain-separation customization string (`0` bytes for `SHAKE256`; `1..=256` bytes for `cSHAKE256`).
    pub(crate) domain_tag: &'a [u8],
    /// Contiguous input bytes absorbed directly into the sponge without copying.
    pub(crate) input_bytes: &'a [u8],
    /// Output custody target (`PublicFixed` or `SecretWrapped`).
    pub(crate) output_target: CtMerkleDigestOutputTarget,
}

/// Typed request payload for [`CtMerkleTreeEngineOperation::ExpandXof`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CtMerkleExpandXofPayload<'a> {
    /// Active `Keccak-f[1600]` sponge mode (`UncustomizedShake256` or `DomainSeparatedCshake256`).
    pub(crate) sponge_mode: CtMerkleSpongeMode,
    /// Domain-separation customization string (`0` bytes for `SHAKE256`; `1..=256` bytes for `cSHAKE256`).
    pub(crate) domain_tag: &'a [u8],
    /// Contiguous input bytes absorbed directly into the sponge without copying.
    pub(crate) input_bytes: &'a [u8],
    /// Output custody target and requested length (`PublicStream` or `SecretWrapped`).
    pub(crate) output_target: CtMerkleXofOutputTarget,
}

/// Typed success output of [`CtMerkleTreeEngineOperation::BuildOutboard`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CtMerkleBuiltOutboard {
    /// Non-zero sealed `64`-byte `CT-MERKLE-512-4K-V1` Merkle root commitment.
    pub(crate) root: CtMerkle512Root,
    /// Total committed object byte length.
    pub(crate) total_byte_length: u64,
    /// Total `4 KiB` leaf count (`1` for `0`-byte root leaf).
    pub(crate) total_leaf_count: u64,
    /// Pre-order Bao outboard payload (`8`-byte `u64le` header + `(total_leaf_count - 1) * 128` bytes).
    pub(crate) outboard_bytes: Vec<u8>,
}

/// Typed success summary of [`CtMerkleTreeEngineOperation::VerifyOutboard`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CtMerkleVerifiedOutboardSummary {
    /// Verified non-zero `64`-byte `CT-MERKLE-512-4K-V1` Merkle root commitment.
    pub(crate) root: CtMerkle512Root,
    /// Verified total committed object byte length.
    pub(crate) total_byte_length: u64,
    /// Verified total `4 KiB` leaf count (`1` for `0`-byte root leaf).
    pub(crate) total_leaf_count: u64,
    /// Total pre-order `128`-byte parent nodes authenticated (`total_leaf_count - 1`).
    pub(crate) verified_parent_nodes: u64,
}

/// Typed success output of [`CtMerkleTreeEngineOperation::ExtractSlice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CtMerkleExtractedSlice {
    /// Authenticated `64`-byte `CT-MERKLE-512-4K-V1` Merkle root commitment.
    pub(crate) root: CtMerkle512Root,
    /// Total committed object byte length.
    pub(crate) total_byte_length: u64,
    /// Zero-based starting byte offset of `slice_bytes`.
    pub(crate) slice_start: u64,
    /// Zero-based index of the first spanned `4 KiB` leaf.
    pub(crate) first_leaf_index: u64,
    /// Count of `4 KiB` leaves spanned by the slice (`1` for `0`-byte root leaf).
    pub(crate) spanned_leaf_count: u32,
    /// Exact expected byte width of the final spanned leaf (`0..=4_096`).
    pub(crate) final_leaf_byte_length: u32,
    /// Exact pre-order Bao slice proof (`8`-byte `u64le` header + visited `128`-byte parent nodes).
    pub(crate) proof_bytes: Vec<u8>,
    /// Extracted slice payload bytes.
    pub(crate) slice_bytes: Vec<u8>,
    /// Leading boundary-leaf prefix witness bytes (`object[first_leaf_index * 4_096 .. slice_start]`).
    pub(crate) leading_leaf_prefix_bytes: Vec<u8>,
    /// Trailing boundary-leaf suffix witness bytes (`object[slice_end .. last_leaf_end]`).
    pub(crate) trailing_leaf_suffix_bytes: Vec<u8>,
}

/// Typed success summary of [`CtMerkleTreeEngineOperation::VerifySlice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CtMerkleVerifiedSliceSummary {
    /// Authenticated `64`-byte `CT-MERKLE-512-4K-V1` Merkle root commitment.
    pub(crate) root: CtMerkle512Root,
    /// Total committed object byte length.
    pub(crate) total_byte_length: u64,
    /// Zero-based starting byte offset of the verified slice.
    pub(crate) slice_start: u64,
    /// Verified slice payload byte length.
    pub(crate) slice_byte_length: u32,
    /// Zero-based index of the first spanned `4 KiB` leaf.
    pub(crate) first_leaf_index: u64,
    /// Count of `4 KiB` leaves spanned by the verified slice.
    pub(crate) spanned_leaf_count: u32,
    /// Exact byte width of the final spanned leaf (`0..=4_096`).
    pub(crate) final_leaf_byte_length: u32,
}

/// Typed success summary of [`CtMerkleTreeEngineOperation::AuditChallenge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CtMerkleAuditedChallengeSummary {
    /// Authenticated target `64`-byte `CT-MERKLE-512-4K-V1` Merkle root commitment.
    pub(crate) target_root: CtMerkle512Root,
    /// Verified non-zero `32`-byte custody-challenge replay nonce.
    pub(crate) challenge_nonce: [u8; CT_MERKLE_CHALLENGE_NONCE_BYTES],
    /// Verified total committed object byte length.
    pub(crate) total_byte_length: u64,
    /// Verified zero-based challenged `4 KiB` leaf index.
    pub(crate) challenged_leaf_index: u64,
    /// Exact verified leaf payload byte count (`0..=4_096`).
    pub(crate) verified_leaf_bytes: u32,
    /// Exact verified root-to-leaf Bao path byte count (`8 + depth * 128`).
    pub(crate) verified_path_bytes: usize,
}

/// Typed success output of [`CtMerkleTreeEngineOperation::DigestBytes64`].
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) enum CtMerkleDigestBytes64Output {
    /// Public `64`-byte digest array.
    PublicFixed([u8; CT_MERKLE_CHAINING_VALUE_BYTES]),
    /// `64`-byte digest held under [`SecretWrapper`] zeroize-on-drop custody.
    SecretWrapped(SecretWrapper),
}

/// Typed success output of [`CtMerkleTreeEngineOperation::ExpandXof`].
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) enum CtMerkleExpandXofOutput {
    /// Public extendable-output byte stream.
    PublicStream(Vec<u8>),
    /// Extendable-output byte stream held under [`SecretWrapper`] zeroize-on-drop custody.
    SecretWrapped(SecretWrapper),
}

/// Fieldless collaborator struct for [`super::execute_ct_merkle_tree_engine`] holding zero port handles under
/// least authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExecuteCtMerkleTreeEngineDeps {}

/// Fieldless control struct for [`super::execute_ct_merkle_tree_engine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExecuteCtMerkleTreeEngineParams {}

/// Closed single-argument typed dispatch payload enum binding each [`CtMerkleTreeEngineOperation`] to its exact
/// typed request struct without illegal `(operation, payload)` combinations.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) enum ExecuteCtMerkleTreeEnginePayload<'a> {
    /// Dispatch [`CtMerkleTreeEngineOperation::BuildOutboard`].
    BuildOutboard(CtMerkleBuildOutboardPayload<'a>),
    /// Dispatch [`CtMerkleTreeEngineOperation::VerifyOutboard`].
    #[cfg(test)]
    VerifyOutboard(CtMerkleVerifyOutboardPayload<'a>),
    /// Dispatch [`CtMerkleTreeEngineOperation::ExtractSlice`].
    ExtractSlice(CtMerkleExtractSlicePayload<'a>),
    /// Dispatch [`CtMerkleTreeEngineOperation::VerifySlice`].
    VerifySlice(CtMerkleVerifySlicePayload<'a>),
    /// Dispatch [`CtMerkleTreeEngineOperation::AnswerChallenge`].
    AnswerChallenge(CtMerkleAnswerChallengePayload<'a>),
    /// Dispatch [`CtMerkleTreeEngineOperation::AuditChallenge`].
    AuditChallenge(CtMerkleAuditChallengePayload<'a>),
    /// Dispatch [`CtMerkleTreeEngineOperation::DigestBytes64`].
    DigestBytes64(CtMerkleDigestBytes64Payload<'a>),
    /// Dispatch [`CtMerkleTreeEngineOperation::ExpandXof`].
    ExpandXof(CtMerkleExpandXofPayload<'a>),
}

/// Closed typed success return enum emitted by [`super::execute_ct_merkle_tree_engine`].
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub(crate) enum ExecuteCtMerkleTreeEngineSuccessReturn {
    /// Result of [`CtMerkleTreeEngineOperation::BuildOutboard`].
    BuiltOutboard(CtMerkleBuiltOutboard),
    /// Result of [`CtMerkleTreeEngineOperation::VerifyOutboard`].
    #[cfg(test)]
    VerifiedOutboard(CtMerkleVerifiedOutboardSummary),
    /// Result of [`CtMerkleTreeEngineOperation::ExtractSlice`].
    ExtractedSlice(CtMerkleExtractedSlice),
    /// Result of [`CtMerkleTreeEngineOperation::VerifySlice`].
    VerifiedSlice(CtMerkleVerifiedSliceSummary),
    /// Result of [`CtMerkleTreeEngineOperation::AnswerChallenge`].
    AnsweredChallenge(MerkleCustodyChallengeAuditPacketView),
    /// Result of [`CtMerkleTreeEngineOperation::AuditChallenge`].
    AuditedChallenge(CtMerkleAuditedChallengeSummary),
    /// Result of [`CtMerkleTreeEngineOperation::DigestBytes64`].
    DigestedBytes64(CtMerkleDigestBytes64Output),
    /// Result of [`CtMerkleTreeEngineOperation::ExpandXof`].
    ExpandedXof(CtMerkleExpandXofOutput),
}

/// Two-arm return alias for [`super::execute_ct_merkle_tree_engine`].
pub(crate) type ExecuteCtMerkleTreeEngineReturn =
    Result<ExecuteCtMerkleTreeEngineSuccessReturn, CtMerkleError>;

/// Function-pointer signature alias for [`super::execute_ct_merkle_tree_engine`].
#[cfg(test)]
pub(crate) type ExecuteCtMerkleTreeEngineFn = for<'a> fn(
    &ExecuteCtMerkleTreeEngineDeps,
    ExecuteCtMerkleTreeEngineParams,
    ExecuteCtMerkleTreeEnginePayload<'a>,
) -> ExecuteCtMerkleTreeEngineReturn;

/// Internal validated tree-compression mode paired with its admitted verification secret.
pub(super) enum AdmittedCompressionSecret<'a> {
    /// Unkeyed `cSHAKE256-512` tree compression with no verification secret.
    Unkeyed,
    /// Keyed Option H1 `KMAC256` tree compression carrying a validated `32`-byte `VerificationSecret`.
    Keyed(&'a SecretWrapper),
}

/// Internal two-arm return alias for compression-mode and verification-secret admission.
pub(super) type AdmitCompressionSecretReturn<'a> =
    Result<AdmittedCompressionSecret<'a>, CtMerkleError>;

/// Internal borrowed `128`-byte pre-order Bao parent node and its `64`-byte child chaining values.
pub(super) struct ParentNodeSlices<'a> {
    /// Full `128`-byte `(CV_L || CV_R)` parent node slice.
    pub(super) node_bytes: &'a [u8],
    /// Left child `64`-byte chaining value slice (`CV_L`).
    pub(super) left_cv: &'a [u8],
    /// Right child `64`-byte chaining value slice (`CV_R`).
    pub(super) right_cv: &'a [u8],
}

/// Internal two-arm return alias for subtree chaining-value computation and verification.
pub(super) type SubtreeChainingReturn = Result<[u8; CT_MERKLE_CHAINING_VALUE_BYTES], CtMerkleError>;

/// Internal unit two-arm return alias for in-place validation and proof-extraction helpers.
pub(super) type CtMerkleCheckReturn = Result<(), CtMerkleError>;
