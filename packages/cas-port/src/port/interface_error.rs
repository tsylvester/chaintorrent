//! Secret-free uniquely owned validation error enum and unit validation return alias for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleCommitmentError, MerkleOutboardForm, MerkleRoot, MerkleRootForm,
    MerkleVerifiedSliceForm,
};

use crate::declaration::{CasDeclarationError, CasOperationKind, CasProjectPinId};

use super::interface::CasPortDomain;

/// Two-arm unit receipt-conformance and policy-validation return alias for [`super`].
pub type CasPortUnitValidationReturn = Result<(), CasPortValidationError>;

/// Secret-free uniquely owned validation error returned by `cas-port::port` boundary admissions, payload fingerprinting, and output receipt conformance checks.
///
/// # Examples
///
/// ```
/// // Covers: PR-04, BRANCH-PORT-ERROR-AND-DEBUG-SECRET-FREE
/// // Contract: CasPortValidationError formats secret-free diagnostics using canonical closed-set spellings and exposes Error::source exclusively on wrapped upstream errors.
/// // Arrange: one local UnknownBoundarySpelling error and one wrapped Declaration error.
/// // Act: render Display and inspect std::error::Error::source on both errors.
/// // Assert: local error names "commit_visibility" with None source, while wrapped error returns Some source.
/// use std::error::Error;
///
/// use cas_port::declaration::CasDeclarationError;
/// use cas_port::port::{CasPortDomain, CasPortValidationError};
///
/// // Arrange
/// let local_err = CasPortValidationError::UnknownBoundarySpelling {
///     domain: CasPortDomain::CommitVisibility,
/// };
/// let wrapped_err = CasPortValidationError::Declaration(CasDeclarationError::AllZeroProjectPinId);
///
/// // Act
/// let local_msg = local_err.to_string();
/// let local_source = local_err.source();
/// let wrapped_source = wrapped_err.source();
///
/// // Assert
/// assert!(local_msg.contains("commit_visibility"));
/// assert!(local_source.is_none());
/// assert!(wrapped_source.is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasPortValidationError {
    /// Underlying [`CasDeclarationError`] carried unchanged.
    Declaration(CasDeclarationError),
    /// Underlying [`SecretWrapperError`] carried unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] carried unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] carried unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] carried unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`MerkleCommitmentError`] carried unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Boundary text matched no canonical spelling in `domain` (raw input text is never stored).
    UnknownBoundarySpelling {
        /// Closed domain that rejected the boundary spelling.
        domain: CasPortDomain,
    },
    /// Boundary `u8` wire code was `0_u8` or outside `domain`'s declared range.
    UnknownWireCode {
        /// Closed domain that rejected `wire_code`.
        domain: CasPortDomain,
        /// Rejected boundary wire code.
        wire_code: u8,
    },
    /// Input operation arm disagreed with the governing stage plan operation kind.
    OperationKindMismatch {
        /// Expected operation declared by stage plan parameters.
        expected_operation: CasOperationKind,
        /// Actual operation carried by the runtime input.
        actual_operation: CasOperationKind,
    },
    /// Caller context slice exceeded [`super::MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES`].
    FingerprintContextExceedsMaximum {
        /// Actual caller context byte length.
        actual_byte_length: usize,
        /// Maximum admitted caller context byte length.
        max_byte_length: usize,
    },
    /// Checked integer arithmetic or integer width conversion overflowed during transcript or stream framing.
    TranscriptLengthOverflow,
    /// Slice vector length exceeded [`super::MAX_CAS_COMMIT_SLICE_COUNT`].
    SliceCountExceedsMaximum {
        /// Actual slice count received.
        actual_count: usize,
        /// Maximum admitted slice count.
        max_count: usize,
    },
    /// Declared or observed tarball byte length exceeded `MAX_CAS_TARBALL_BYTE_LENGTH`.
    TarballByteLengthExceedsMaximum {
        /// Rejected tarball byte length.
        actual_bytes: u64,
        /// Maximum admitted tarball byte length.
        max_bytes: u64,
    },
    /// Committed root product carried a [`MerkleRootForm`] disagreeing with `expected_form`.
    CommittedRootFormMismatch {
        /// Expected `PlaintextPublic` Merkle root form.
        expected_form: MerkleRootForm,
        /// Actual Merkle root form carried by the boundary product.
        actual_form: MerkleRootForm,
    },
    /// Tarball outboard product carried a [`MerkleOutboardForm`] disagreeing with `expected_form`.
    OutboardFormMismatch {
        /// Expected `PlaintextPublic` Merkle outboard form.
        expected_form: MerkleOutboardForm,
        /// Actual Merkle outboard form carried by the boundary product.
        actual_form: MerkleOutboardForm,
    },
    /// Verified slice product at `slice_index` carried a [`MerkleVerifiedSliceForm`] disagreeing with `expected_form`.
    VerifiedSliceFormMismatch {
        /// Zero-based index of the offending slice product.
        slice_index: usize,
        /// Expected `PlaintextPublic` verified-slice form.
        expected_form: MerkleVerifiedSliceForm,
        /// Actual verified-slice form carried by the product.
        actual_form: MerkleVerifiedSliceForm,
    },
    /// Decoded boundary commitment root disagreed with the authoritative `expected_root`.
    DecodedRootDoesNotMatchVerifiedRoot {
        /// Authoritative verified `CT-MERKLE-512-4K-V1` root.
        expected_root: Box<CtMerkle512Root>,
        /// Decoded root commitment that disagreed with `expected_root`.
        actual_root: Box<MerkleRoot>,
    },
    /// Served tarball carried an empty `tarball_slices` vector (`PR-04`, `PR-06`).
    EmptyServedSliceStream,
    /// Decoded outboard `total_byte_length` disagreed with the served tarball's declared length.
    OutboardTotalLengthMismatch {
        /// Expected tarball total byte length.
        expected_total_bytes: u64,
        /// Actual total byte length decoded from `tarball_outboard`.
        actual_total_bytes: u64,
    },
    /// Decoded slice `total_byte_length` at `slice_index` disagreed with the served tarball's declared length.
    SliceTotalLengthMismatch {
        /// Zero-based index of the offending slice.
        slice_index: usize,
        /// Expected tarball total byte length.
        expected_total_bytes: u64,
        /// Actual total byte length decoded from the slice.
        actual_total_bytes: u64,
    },
    /// Verified slice at `slice_index` violated contiguous zero-gap offset ordering or non-empty progress.
    NonContiguousSliceOffset {
        /// Zero-based index of the non-contiguous or empty slice.
        slice_index: usize,
        /// Expected starting byte offset.
        expected_offset: u64,
        /// Actual starting byte offset decoded from the slice.
        actual_offset: u64,
    },
    /// Served slice stream ended without covering the full `[0, declared_total_bytes)` byte range.
    IncompleteServedSliceStream {
        /// Declared total byte length of the served tarball.
        declared_total_bytes: u64,
        /// Total contiguous bytes covered by the slice stream.
        covered_bytes: u64,
    },
    /// `FinalizeCommit` output still reported `ProvisionalAwaitingFinalizer` visibility (`PR-04`).
    FinalizedCommitRemainsProvisional,
    /// `PinProject` output omitted `project_pin_id` from `resolving_projects` (`PR-05`).
    PinnedProjectMissingFromResolvingSet {
        /// Live-project pin identifier expected to be present in `resolving_projects`.
        project_pin_id: CasProjectPinId,
    },
    /// `UnpinProject` output still retained `project_pin_id` inside `resolving_projects` (`PR-05`).
    UnpinnedProjectStillPresentInResolvingSet {
        /// Live-project pin identifier expected to be absent from `resolving_projects`.
        project_pin_id: CasProjectPinId,
    },
    /// Cache policy report carried more eviction warnings than [`super::MAX_CAS_EVICTION_WARNING_RECORDS`].
    EvictionWarningCountExceedsMaximum {
        /// Actual eviction warning count.
        actual_count: usize,
        /// Maximum admitted eviction warning count.
        max_count: usize,
    },
    /// Cache policy report disabled `exposes_eviction_warnings` while carrying warnings or using `EvictUnpinnedLeastRecentlyUsedWithWarning`.
    EvictionWarningsDisabledWithActiveWarnings,
    /// Cache policy report carried more eviction warnings than `evicted_artifact_count`.
    EvictionWarningCountExceedsEvictedCount {
        /// Number of eviction warning records present.
        warning_count: u64,
        /// Total evicted artifact count reported.
        evicted_artifact_count: u64,
    },
    /// Cache policy report violated live-project pin or shared-artifact count inequalities (`PR-05`).
    InvalidCachePolicyPinAccounting,
    /// Cache policy report failed `pinned_plaintext_bytes + unpinned_evictable_bytes == retained_plaintext_bytes` (`PR-05`).
    CachePolicyBytePartitionMismatch {
        /// Reported total retained plaintext bytes.
        retained_bytes: u64,
        /// Reported pinned plaintext bytes.
        pinned_bytes: u64,
        /// Reported unpinned evictable plaintext bytes.
        unpinned_bytes: u64,
    },
    /// Cache policy report `available_quota_headroom_bytes` disagreed with `quota_form` (`PR-05`).
    QuotaHeadroomMismatch,
}
