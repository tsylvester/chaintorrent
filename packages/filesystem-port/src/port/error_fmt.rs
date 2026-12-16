//! Slot attribution (`offending_slot`), secret-free `Display` and `std::error::Error` chains, and recovery accessors for [`super::FilesystemPortError`] and [`super::FilesystemFreshInputError`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{FilesystemDeclarationError, FilesystemInputSlot};
use crate::error::FilesystemRecoveredInputs;

use super::interface::{FilesystemFreshInputError, FilesystemPortError};

const fn declaration_error_offending_slot(
    error: &FilesystemDeclarationError,
) -> Option<FilesystemInputSlot> {
    match error {
        FilesystemDeclarationError::PathDepthBelowMinimum { .. }
        | FilesystemDeclarationError::PathDepthExceedsMaximum { .. }
        | FilesystemDeclarationError::IdentityPartitionDisallowedForScope { .. }
        | FilesystemDeclarationError::PlaintextCasRequiresCtMerkle512TwoLevel { .. }
        | FilesystemDeclarationError::InvalidCiphertextStoreMerklePathForm { .. }
        | FilesystemDeclarationError::ContentAddressingDisallowedForScope { .. }
        | FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp => {
            Some(FilesystemInputSlot::TargetPath)
        }
        FilesystemDeclarationError::PermissionDisallowedForHolderScope { .. }
        | FilesystemDeclarationError::RootDirectoryRequiresDirectoryExclusivePermission {
            ..
        }
        | FilesystemDeclarationError::AtomicWriteSlotPermissionMismatch { .. } => {
            Some(FilesystemInputSlot::PrincipalPermission)
        }
        FilesystemDeclarationError::DirectoryPermissionInvalidForAtomicFileWrite
        | FilesystemDeclarationError::AtomicWriteMaxBytesOutOfBounds { .. }
        | FilesystemDeclarationError::CustodySecretEnvelopeDisallowedForScope { .. }
        | FilesystemDeclarationError::OutputCustodyDisagreesWithPersistence { .. }
        | FilesystemDeclarationError::InputSlotScopeMismatch { .. }
        | FilesystemDeclarationError::AtomicWriteOperationMissingWriteForm
        | FilesystemDeclarationError::NonWriteOperationCarriesAtomicWriteForm { .. }
        | FilesystemDeclarationError::CompensableWriteRequiresProvisionalBackupSwap => {
            Some(FilesystemInputSlot::AtomicWritePayload)
        }
        FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused { .. }
        | FilesystemDeclarationError::SingleUseByteLengthExceedsMaxPayload { .. }
        | FilesystemDeclarationError::AtomicWriteSlotSingleUseMismatch { .. } => {
            Some(FilesystemInputSlot::SingleUseToken)
        }
        FilesystemDeclarationError::MissingRequiredMerkleRootForm { .. }
        | FilesystemDeclarationError::InvalidPlaintextCasMerkleRootForm { .. }
        | FilesystemDeclarationError::InvalidCiphertextStoreMerkleRootForm { .. }
        | FilesystemDeclarationError::UnexpectedMerkleRootFormForNonContentScope { .. }
        | FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch { .. } => {
            Some(FilesystemInputSlot::MerkleCommitmentRoot)
        }
        FilesystemDeclarationError::IdempotencyPrimitive(_)
        | FilesystemDeclarationError::UnknownIdentifierName { .. }
        | FilesystemDeclarationError::UnknownWireCode { .. }
        | FilesystemDeclarationError::InvalidCompensableFinalizerWiring { .. }
        | FilesystemDeclarationError::InvalidCompensableCompensationWiring { .. }
        | FilesystemDeclarationError::RefusalAfterEffectWithoutPostAdmissionRefusal
        | FilesystemDeclarationError::CompensableFinalityMissingWiring
        | FilesystemDeclarationError::ResumableFinalityCarriesCompensableWiring
        | FilesystemDeclarationError::ResumableFinalityCannotRefuseAfterEffect
        | FilesystemDeclarationError::PlanHolderScopeMismatch { .. }
        | FilesystemDeclarationError::ReadOnlyOperationCarriesIrreversibleFinality
        | FilesystemDeclarationError::MutatingOperationRequiresIrreversibleFinality { .. }
        | FilesystemDeclarationError::MaxIoBytesOutOfBounds { .. }
        | FilesystemDeclarationError::CallDeadlineOutOfBounds { .. }
        | FilesystemDeclarationError::FingerprintContextExceedsMaximum { .. }
        | FilesystemDeclarationError::FingerprintTranscriptOverflow
        | FilesystemDeclarationError::EmptyAdmittedOperations
        | FilesystemDeclarationError::EmptyAdmittedPathForms
        | FilesystemDeclarationError::AdmittedPathFormsExceedMaximum { .. }
        | FilesystemDeclarationError::DeclarationPathFormScopeMismatch { .. }
        | FilesystemDeclarationError::EmptyAdmittedPermissionForms
        | FilesystemDeclarationError::AdmittedAtomicWriteFormsExceedMaximum { .. }
        | FilesystemDeclarationError::MissingAdmittedAtomicWriteForms
        | FilesystemDeclarationError::DeclarationAtomicWriteScopeMismatch { .. }
        | FilesystemDeclarationError::AdmittedSingleUseFormsExceedMaximum { .. }
        | FilesystemDeclarationError::AdmittedFinalityDeclarationsExceedMaximum { .. }
        | FilesystemDeclarationError::MissingAdmittedFinalityDeclarations => None,
    }
}

impl FilesystemPortError {
    /// Projects slot-attributable validation refusals onto `Some(FilesystemInputSlot)` (`None` on stage-wide, execution-context, or output refusals).
    #[must_use]
    pub const fn offending_slot(&self) -> Option<FilesystemInputSlot> {
        match self {
            Self::Declaration(inner) => declaration_error_offending_slot(inner),
            Self::RelativePathByteLengthOutOfBounds { .. }
            | Self::RelativePathContainsForbiddenCharacter { .. }
            | Self::EmptyRelativePathSegment
            | Self::RelativePathSegmentExceedsMaximum { .. }
            | Self::RelativePathTraversalSegment
            | Self::RelativePathTrailingDotOrSpace
            | Self::RelativePathDepthExceedsMaximum { .. }
            | Self::RelativePathCollidesWithStagingDirectory
            | Self::RelativePathExceedsDeclaredFormDepth { .. }
            | Self::StagingKeyScopeMismatch { .. } => Some(FilesystemInputSlot::TargetPath),
            Self::WritePayloadExceedsAbsoluteMaximum { .. }
            | Self::WritePayloadPersistenceFormMismatch { .. } => {
                Some(FilesystemInputSlot::AtomicWritePayload)
            }
            Self::ContentAddressedResumeRequiresMerkleRoot { .. } => {
                Some(FilesystemInputSlot::MerkleCommitmentRoot)
            }
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::MemoryOnlyReadSecretFormRefused { .. }
            | Self::ResumeExpectedBytesExceedMaximum { .. }
            | Self::SagaRunScopeDisallowed
            | Self::EnvelopeOperationMismatch { .. }
            | Self::ReadOnlyOperationCarriesFencingToken
            | Self::MutatingOperationRequiresFencingToken { .. }
            | Self::InvalidDirectoryReadEntry
            | Self::DirectoryPermissionOnRegularFileRead { .. }
            | Self::RegularFileReadMissingContent
            | Self::ReadEntryBytesExceedMaximum { .. }
            | Self::ReadEntryByteLengthMismatch { .. }
            | Self::CommittedBytesExceedMaximum { .. }
            | Self::SingleUseCustodyReceiptMismatch { .. }
            | Self::OutputOperationMismatch { .. }
            | Self::OutputPathFormMismatch { .. }
            | Self::OutputPermissionFormMismatch { .. }
            | Self::OutputBytesExceedDeclaredMaximum { .. }
            | Self::OutputMerkleRootFormMismatch { .. } => None,
        }
    }
}

impl std::fmt::Display for FilesystemPortError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => write!(f, "{inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' for filesystem port domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for filesystem port domain {}",
                domain.name()
            ),
            Self::RelativePathByteLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "relative path UTF-8 byte length {actual_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
            Self::RelativePathContainsForbiddenCharacter { offending_byte } => write!(
                f,
                "relative path contains forbidden separator or control byte 0x{offending_byte:02X}"
            ),
            Self::EmptyRelativePathSegment => {
                f.write_str("relative path contains an empty '//' segment")
            }
            Self::RelativePathSegmentExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "relative path segment byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::RelativePathTraversalSegment => {
                f.write_str("relative path contains forbidden '.' or '..' traversal segment")
            }
            Self::RelativePathTrailingDotOrSpace => {
                f.write_str("relative path segment cannot end with ASCII '.' or ' '")
            }
            Self::RelativePathDepthExceedsMaximum {
                actual_depth,
                max_depth,
            } => write!(
                f,
                "relative path depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::RelativePathCollidesWithStagingDirectory => f.write_str(
                "relative path leading segment collides with reserved 'tmp' staging directory",
            ),
            Self::RelativePathExceedsDeclaredFormDepth {
                actual_depth,
                declared_max_depth,
            } => write!(
                f,
                "relative path depth {actual_depth} exceeds path form declared maximum {declared_max_depth}"
            ),
            Self::StagingKeyScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "staging key scope {} does not match declared staging path scope {}",
                actual_scope.name(),
                expected_scope.name()
            ),
            Self::WritePayloadExceedsAbsoluteMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "write payload byte length {actual_bytes} exceeds absolute maximum {max_bytes}"
            ),
            Self::WritePayloadPersistenceFormMismatch { write_form } => write!(
                f,
                "write payload content does not match declared persistence class {} on scope {}",
                write_form.payload_persistence().kind().name(),
                write_form.holder_scope().name()
            ),
            Self::MemoryOnlyReadSecretFormRefused { material_kind } => write!(
                f,
                "memory-only secret material kind {} is disallowed on disk reads",
                material_kind.name()
            ),
            Self::ResumeExpectedBytesExceedMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "resume expected byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::ContentAddressedResumeRequiresMerkleRoot { holder_scope } => write!(
                f,
                "content-addressed atomic-write resume on {} requires a verified MerkleRootProduct",
                holder_scope.name()
            ),
            Self::SagaRunScopeDisallowed => write!(
                f,
                "filesystem port invocation disallows root {} idempotency keys",
                IdempotencyScopeKind::SagaRun.name()
            ),
            Self::EnvelopeOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "invocation envelope operation {} disagrees with expected stage operation {}",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::ReadOnlyOperationCarriesFencingToken => {
                f.write_str("read-only filesystem operation cannot carry a lease fencing token")
            }
            Self::MutatingOperationRequiresFencingToken { operation_kind } => write!(
                f,
                "mutating filesystem operation {} requires a monotonic lease fencing token",
                operation_kind.name()
            ),
            Self::InvalidDirectoryReadEntry => f.write_str(
                "directory read entry requires DirectoryExclusive permission, 0 byte length, DirectoryMetadataOnly content, and no Merkle root",
            ),
            Self::DirectoryPermissionOnRegularFileRead { actual_permission } => write!(
                f,
                "regular-file read entry cannot carry directory permission posture {}",
                actual_permission.name()
            ),
            Self::RegularFileReadMissingContent => f.write_str(
                "regular-file read entry cannot carry DirectoryMetadataOnly content",
            ),
            Self::ReadEntryBytesExceedMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "regular-file read byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::ReadEntryByteLengthMismatch {
                declared_bytes,
                actual_content_bytes,
            } => write!(
                f,
                "regular-file read declared byte length {declared_bytes} disagrees with content byte length {actual_content_bytes}"
            ),
            Self::CommittedBytesExceedMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "atomic-write committed byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::SingleUseCustodyReceiptMismatch {
                settled_output_custody,
                has_commit_receipt,
            } => write!(
                f,
                "output-slot custody mode {} disagrees with single-use commit receipt presence ({has_commit_receipt})",
                settled_output_custody.name()
            ),
            Self::OutputOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "output detail operation {} disagrees with output form operation {}",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::OutputPathFormMismatch {
                expected_path_form,
                actual_path_form,
            } => write!(
                f,
                "output target path form ({}, {}) disagrees with output form ({}, {})",
                actual_path_form.kind().name(),
                actual_path_form.holder_scope().name(),
                expected_path_form.kind().name(),
                expected_path_form.holder_scope().name()
            ),
            Self::OutputPermissionFormMismatch {
                expected_permission,
                actual_permission,
            } => write!(
                f,
                "output applied permission {} disagrees with output form permission {}",
                actual_permission.name(),
                expected_permission.name()
            ),
            Self::OutputBytesExceedDeclaredMaximum {
                actual_bytes,
                max_output_bytes,
            } => write!(
                f,
                "output byte length {actual_bytes} exceeds output form maximum {max_output_bytes}"
            ),
            Self::OutputMerkleRootFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "output verified Merkle root form {actual_form:?} disagrees with output form {expected_form:?}"
            ),
        }
    }
}

impl std::error::Error for FilesystemPortError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::RelativePathByteLengthOutOfBounds { .. }
            | Self::RelativePathContainsForbiddenCharacter { .. }
            | Self::EmptyRelativePathSegment
            | Self::RelativePathSegmentExceedsMaximum { .. }
            | Self::RelativePathTraversalSegment
            | Self::RelativePathTrailingDotOrSpace
            | Self::RelativePathDepthExceedsMaximum { .. }
            | Self::RelativePathCollidesWithStagingDirectory
            | Self::RelativePathExceedsDeclaredFormDepth { .. }
            | Self::StagingKeyScopeMismatch { .. }
            | Self::WritePayloadExceedsAbsoluteMaximum { .. }
            | Self::WritePayloadPersistenceFormMismatch { .. }
            | Self::MemoryOnlyReadSecretFormRefused { .. }
            | Self::ResumeExpectedBytesExceedMaximum { .. }
            | Self::ContentAddressedResumeRequiresMerkleRoot { .. }
            | Self::SagaRunScopeDisallowed
            | Self::EnvelopeOperationMismatch { .. }
            | Self::ReadOnlyOperationCarriesFencingToken
            | Self::MutatingOperationRequiresFencingToken { .. }
            | Self::InvalidDirectoryReadEntry
            | Self::DirectoryPermissionOnRegularFileRead { .. }
            | Self::RegularFileReadMissingContent
            | Self::ReadEntryBytesExceedMaximum { .. }
            | Self::ReadEntryByteLengthMismatch { .. }
            | Self::CommittedBytesExceedMaximum { .. }
            | Self::SingleUseCustodyReceiptMismatch { .. }
            | Self::OutputOperationMismatch { .. }
            | Self::OutputPathFormMismatch { .. }
            | Self::OutputPermissionFormMismatch { .. }
            | Self::OutputBytesExceedDeclaredMaximum { .. }
            | Self::OutputMerkleRootFormMismatch { .. } => None,
        }
    }
}

impl FilesystemFreshInputError {
    /// Borrows the secret-free [`FilesystemPortError`] explaining why [`super::FilesystemFreshInput::try_new`] refused construction.
    #[must_use]
    pub const fn reason(&self) -> &FilesystemPortError {
        &self.reason
    }

    /// Consumes `self` and recovers any unconsumed single-use and secret wrappers intact.
    #[must_use]
    pub fn into_recovered_inputs(self) -> Option<FilesystemRecoveredInputs> {
        self.optional_recovered_inputs.map(|boxed| *boxed)
    }
}

impl std::fmt::Debug for FilesystemFreshInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemFreshInputError")
            .field("reason", &self.reason)
            .field(
                "optional_recovered_inputs",
                &self.optional_recovered_inputs.as_deref(),
            )
            .finish()
    }
}

impl std::fmt::Display for FilesystemFreshInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.optional_recovered_inputs.as_deref() {
            Some(recovered) => write!(
                f,
                "filesystem fresh input refused ({}; recovered={recovered})",
                self.reason
            ),
            None => write!(f, "filesystem fresh input refused ({})", self.reason),
        }
    }
}

impl std::error::Error for FilesystemFreshInputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}
