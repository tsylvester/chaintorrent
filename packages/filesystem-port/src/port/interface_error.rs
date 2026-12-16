//! Secret-free [`FilesystemPortError`] and move-only recovery-preserving [`FilesystemFreshInputError`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemDeclarationError, FilesystemHolderScope,
    FilesystemOperationKind, FilesystemPathFormDescriptor, PrincipalPermissionFormDescriptor,
};
use crate::error::FilesystemRecoveredInputs;

use super::interface_identifiers::FilesystemPortDomain;

/// Uniquely owned, thread-safe, secret-free validation and boundary-admission error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemPortError {
    /// Underlying [`FilesystemDeclarationError`] carried unchanged.
    Declaration(FilesystemDeclarationError),
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: FilesystemPortDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed identifier wire code in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: FilesystemPortDomain,
        /// Unrecognized zero or out-of-range `u8` wire code.
        wire_code: u8,
    },
    /// Relative UTF-8 path byte length lay outside `MIN_PATH_SEGMENT_BYTE_LENGTH..=MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH`.
    RelativePathByteLengthOutOfBounds {
        /// Actual UTF-8 byte length presented.
        actual_bytes: usize,
        /// Minimum permitted byte length (`1`).
        min_bytes: usize,
        /// Maximum permitted byte length (`1_024`).
        max_bytes: usize,
    },
    /// Relative path began or ended with `'/'` or contained `'\\'`, `':'`, `'\0'`, or an ASCII control byte.
    RelativePathContainsForbiddenCharacter {
        /// Offending byte rejected fail-closed.
        offending_byte: u8,
    },
    /// Relative path contained an empty `//` segment.
    EmptyRelativePathSegment,
    /// Relative path contained a segment exceeding `MAX_PATH_SEGMENT_BYTE_LENGTH` (`255`).
    RelativePathSegmentExceedsMaximum {
        /// Actual segment UTF-8 byte length.
        actual_bytes: usize,
        /// Maximum permitted segment byte length (`255`).
        max_bytes: usize,
    },
    /// Relative path contained a `.` or `..` traversal segment (`SI-05`).
    RelativePathTraversalSegment,
    /// Relative path contained a segment ending in ASCII `'.'` or `' '`.
    RelativePathTrailingDotOrSpace,
    /// Relative path segment count exceeded `MAX_RELATIVE_PATH_DEPTH` (`16`).
    RelativePathDepthExceedsMaximum {
        /// Actual segment count.
        actual_depth: usize,
        /// Maximum permitted relative path depth (`16`).
        max_depth: usize,
    },
    /// Relative path leading segment matched [`super::RESERVED_STAGING_DIRECTORY_SEGMENT`] (`"tmp"`, ASCII case-insensitive).
    RelativePathCollidesWithStagingDirectory,
    /// Relative path depth exceeded the target path form descriptor's declared `max_relative_depth`.
    RelativePathExceedsDeclaredFormDepth {
        /// Actual `ScopedRelativePath::depth()`.
        actual_depth: u8,
        /// Declared `max_relative_depth` bound on the target path form.
        declared_max_depth: u8,
    },
    /// `SameVolumeStagingTemp` `staging_key.scope_kind()` disagreed with `scope_kind`.
    StagingKeyScopeMismatch {
        /// Declared `scope_kind` on `SameVolumeStagingTemp`.
        expected_scope: IdempotencyScopeKind,
        /// Actual `staging_key.scope_kind()`.
        actual_scope: IdempotencyScopeKind,
    },
    /// Public or at-rest ciphertext write payload exceeded `MAX_ATOMIC_WRITE_PAYLOAD_BYTES` (`268_435_456`).
    WritePayloadExceedsAbsoluteMaximum {
        /// Actual byte slice length presented.
        actual_bytes: usize,
        /// Governing absolute maximum payload byte ceiling.
        max_bytes: u64,
    },
    /// `FilesystemWritePayload` content disagreed with `write_form.payload_persistence()` or carried `MemoryOnly` secret material.
    WritePayloadPersistenceFormMismatch {
        /// Declared [`AtomicWriteFormDescriptor`] whose persistence class disagreed with `content`.
        write_form: AtomicWriteFormDescriptor,
    },
    /// `ReadEntry` or `FilesystemReadEntry` requested or carried `SecretCustodyClass::MemoryOnly` secret material.
    MemoryOnlyReadSecretFormRefused {
        /// Memory-only secret material kind refused for disk read wrapping.
        material_kind: SecretMaterialKind,
    },
    /// `FilesystemResumeOperationDirective::AtomicWrite` carried `optional_expected_byte_length > MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
    ResumeExpectedBytesExceedMaximum {
        /// Actual expected resume byte length presented.
        actual_bytes: u64,
        /// Governing absolute maximum payload byte ceiling.
        max_bytes: u64,
    },
    /// Content-addressed `PlaintextCasStore` (`PR-04`) or `CiphertextStore` `AtomicWrite` resume omitted `MerkleRootProduct`.
    ContentAddressedResumeRequiresMerkleRoot {
        /// Content-addressed holder scope requiring `MerkleRootProduct` commitment verification.
        holder_scope: FilesystemHolderScope,
    },
    /// `FilesystemPortCallPayload` carried a top-level `IdempotencyScopeKind::SagaRun` key.
    SagaRunScopeDisallowed,
    /// `FilesystemPortCallPayload::envelope` operation disagreed with the expected `FilesystemOperationKind`.
    EnvelopeOperationMismatch {
        /// Expected stage [`FilesystemOperationKind`].
        expected_operation: FilesystemOperationKind,
        /// Actual operation kind carried by `envelope`.
        actual_operation: FilesystemOperationKind,
    },
    /// Read-only `ReadCommittedEntry` invocation carried a lease `FencingToken`.
    ReadOnlyOperationCarriesFencingToken,
    /// Irreversible disk-mutating invocation omitted a required monotonic lease `FencingToken`.
    MutatingOperationRequiresFencingToken {
        /// Mutating operation kind missing `optional_fencing_token`.
        operation_kind: FilesystemOperationKind,
    },
    /// `FilesystemEntryKind::Directory` read entry violated directory permission, zero-byte, metadata-only, or no-Merkle-root invariants.
    InvalidDirectoryReadEntry,
    /// `FilesystemEntryKind::RegularFile` read entry carried `DirectoryExclusive` permission (`SI-05`).
    DirectoryPermissionOnRegularFileRead {
        /// Rejected directory permission posture observed on a regular-file read.
        actual_permission: PrincipalPermissionFormDescriptor,
    },
    /// `FilesystemEntryKind::RegularFile` read entry carried `FilesystemReadContent::DirectoryMetadataOnly`.
    RegularFileReadMissingContent,
    /// `FilesystemEntryKind::RegularFile` `byte_length` exceeded `MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
    ReadEntryBytesExceedMaximum {
        /// Rejected `byte_length` value.
        actual_bytes: u64,
        /// Governing absolute maximum byte ceiling.
        max_bytes: u64,
    },
    /// `FilesystemEntryKind::RegularFile` `byte_length` disagreed with the carried payload or secret declared byte length.
    ReadEntryByteLengthMismatch {
        /// Declared `byte_length` on `FilesystemReadEntryParams`.
        declared_bytes: u64,
        /// Actual byte length carried by `FilesystemReadContent`.
        actual_content_bytes: usize,
    },
    /// `FilesystemAtomicWriteOutcomeParams::committed_byte_length` exceeded `MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
    CommittedBytesExceedMaximum {
        /// Rejected `committed_byte_length` value.
        actual_bytes: u64,
        /// Governing absolute maximum byte ceiling.
        max_bytes: u64,
    },
    /// `FilesystemAtomicWriteOutcomeParams::settled_output_custody.is_single_use()` disagreed with `optional_single_use_commit_receipt.is_some()`.
    SingleUseCustodyReceiptMismatch {
        /// Declared output-slot custody mode.
        settled_output_custody: OutputSlotCustodyMode,
        /// Whether `optional_single_use_commit_receipt` was `Some(_)`.
        has_commit_receipt: bool,
    },
    /// `FilesystemOutputParams::detail.operation_kind()` disagreed with `output_form.operation_kind()`.
    OutputOperationMismatch {
        /// Expected operation kind from `FilesystemOutputFormDescriptor`.
        expected_operation: FilesystemOperationKind,
        /// Actual operation kind from `FilesystemOperationOutput`.
        actual_operation: FilesystemOperationKind,
    },
    /// `FilesystemOutputParams::target_path.path_form_descriptor()` disagreed with `output_form.committed_path_form()`.
    OutputPathFormMismatch {
        /// Expected committed path form from `FilesystemOutputFormDescriptor`.
        expected_path_form: FilesystemPathFormDescriptor,
        /// Actual path form projected from `FilesystemTargetPath`.
        actual_path_form: FilesystemPathFormDescriptor,
    },
    /// `FilesystemOutputParams::applied_permission` disagreed with `output_form.applied_permission_form()`.
    OutputPermissionFormMismatch {
        /// Expected applied permission form from `FilesystemOutputFormDescriptor`.
        expected_permission: PrincipalPermissionFormDescriptor,
        /// Actual `applied_permission` on `FilesystemOutputParams`.
        actual_permission: PrincipalPermissionFormDescriptor,
    },
    /// Observed read or committed write byte length exceeded `output_form.max_output_bytes()`.
    OutputBytesExceedDeclaredMaximum {
        /// Observed read or committed write byte length.
        actual_bytes: u64,
        /// Governing `output_form.max_output_bytes()` ceiling.
        max_output_bytes: u64,
    },
    /// Verified `MerkleRootProduct` form/presence disagreed with `output_form.verified_merkle_root_form()`.
    OutputMerkleRootFormMismatch {
        /// Expected optional `MerkleRootForm` from `FilesystemOutputFormDescriptor`.
        expected_form: Option<MerkleRootForm>,
        /// Actual optional `MerkleRootForm` observed on the read or write output.
        actual_form: Option<MerkleRootForm>,
    },
}

/// Move-only pre-custody refusal returned by [`super::FilesystemFreshInput::try_new`] preserving unconsumed single-use and secret wrappers (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(PartialEq, Eq)]
pub struct FilesystemFreshInputError {
    /// Secret-free validation refusal reason.
    pub(super) reason: FilesystemPortError,
    /// Optional unconsumed single-use and secret wrappers preserved by move.
    pub(super) optional_recovered_inputs: Option<Box<FilesystemRecoveredInputs>>,
}
