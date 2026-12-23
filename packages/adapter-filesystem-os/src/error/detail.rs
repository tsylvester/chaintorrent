//! Failure-kind projection, OS I/O error confinement, upstream `source_error` delegation, and secret-free `Display` for [`super::OsFilesystemFailureDetail`].

use super::interface::{
    OsFilesystemErrorAdmissionError, OsFilesystemFailureDetail, OsFilesystemFailureKind,
    OsIoFailureKind, OsIoFailureParams,
};

impl OsFilesystemFailureDetail {
    /// Projects this failure detail onto its closed unit [`OsFilesystemFailureKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> OsFilesystemFailureKind {
        match self {
            Self::IoOperation { .. } => OsFilesystemFailureKind::IoOperation,
            Self::PermissionPosture { .. } => OsFilesystemFailureKind::PermissionPosture,
            Self::SymlinkOrReparsePoint { .. } => OsFilesystemFailureKind::SymlinkOrReparsePoint,
            Self::UnexpectedEntryKind { .. } => OsFilesystemFailureKind::UnexpectedEntryKind,
            Self::RootConfinementEscape { .. } => OsFilesystemFailureKind::RootConfinementEscape,
            Self::CrossVolumeStagingMove { .. } => OsFilesystemFailureKind::CrossVolumeStagingMove,
            Self::HolderScopeMismatch { .. } => OsFilesystemFailureKind::HolderScopeMismatch,
            Self::WritePayloadExceedsMaxIo { .. } => {
                OsFilesystemFailureKind::WritePayloadExceedsMaxIo
            }
            Self::ReadEntryExceedsMaxIo { .. } => OsFilesystemFailureKind::ReadEntryExceedsMaxIo,
            Self::MerkleCommitmentMismatch { .. } => {
                OsFilesystemFailureKind::MerkleCommitmentMismatch
            }
            Self::MissingTargetEntry { .. } => OsFilesystemFailureKind::MissingTargetEntry,
            Self::IdempotentTargetContentMismatch { .. } => {
                OsFilesystemFailureKind::IdempotentTargetContentMismatch
            }
            Self::MissingProvisionalBackup { .. } => {
                OsFilesystemFailureKind::MissingProvisionalBackup
            }
            Self::MissingStagingArtifact { .. } => OsFilesystemFailureKind::MissingStagingArtifact,
            Self::ResumeByteLengthMismatch { .. } => {
                OsFilesystemFailureKind::ResumeByteLengthMismatch
            }
            Self::CallDeadlineExceeded { .. } => OsFilesystemFailureKind::CallDeadlineExceeded,
            Self::BlockingTaskJoin { .. } => OsFilesystemFailureKind::BlockingTaskJoin,
            Self::Declaration(_) => OsFilesystemFailureKind::Declaration,
            Self::Port(_) => OsFilesystemFailureKind::Port,
            Self::SecretWrapper(_) => OsFilesystemFailureKind::SecretWrapper,
            Self::SingleUseWrapper(_) => OsFilesystemFailureKind::SingleUseWrapper,
            Self::IdempotencyPrimitive(_) => OsFilesystemFailureKind::IdempotencyPrimitive,
        }
    }

    /// Confines a borrowed [`std::io::Error`] into an owned secret-free [`OsFilesystemFailureDetail::IoOperation`] without retaining OS error text or path strings.
    #[must_use]
    pub fn from_io_error(params: OsIoFailureParams<'_>) -> Self {
        let io_kind = OsIoFailureKind::from_io_error_kind(params.io_error.kind());
        let optional_raw_os_error = params.io_error.raw_os_error();
        Self::IoOperation {
            phase: params.phase,
            io_kind,
            optional_raw_os_error,
        }
    }

    /// Surfaces any carried upstream typed error intact for [`std::error::Error::source`], returning `None` for adapter-local variants.
    #[must_use]
    pub fn source_error(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::Port(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IoOperation { .. }
            | Self::PermissionPosture { .. }
            | Self::SymlinkOrReparsePoint { .. }
            | Self::UnexpectedEntryKind { .. }
            | Self::RootConfinementEscape { .. }
            | Self::CrossVolumeStagingMove { .. }
            | Self::HolderScopeMismatch { .. }
            | Self::WritePayloadExceedsMaxIo { .. }
            | Self::ReadEntryExceedsMaxIo { .. }
            | Self::MerkleCommitmentMismatch { .. }
            | Self::MissingTargetEntry { .. }
            | Self::IdempotentTargetContentMismatch { .. }
            | Self::MissingProvisionalBackup { .. }
            | Self::MissingStagingArtifact { .. }
            | Self::ResumeByteLengthMismatch { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::BlockingTaskJoin { .. } => None,
        }
    }
}

impl std::fmt::Display for OsFilesystemFailureDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::IoOperation {
                phase,
                io_kind,
                optional_raw_os_error,
            } => match optional_raw_os_error {
                Some(code) => write!(
                    f,
                    "{kind_name}(phase={}, io_kind={}, raw_os_error={code})",
                    phase.name(),
                    io_kind.name()
                ),
                None => write!(
                    f,
                    "{kind_name}(phase={}, io_kind={}, raw_os_error=none)",
                    phase.name(),
                    io_kind.name()
                ),
            },
            Self::PermissionPosture {
                permission_form,
                violation,
            } => write!(
                f,
                "{kind_name}(permission_form={}, violation={})",
                permission_form.name(),
                violation.name()
            ),
            Self::SymlinkOrReparsePoint {
                path_form_kind,
                phase,
            } => write!(
                f,
                "{kind_name}(path_form_kind={}, phase={})",
                path_form_kind.name(),
                phase.name()
            ),
            Self::UnexpectedEntryKind {
                expected_kind,
                phase,
            } => write!(
                f,
                "{kind_name}(expected_kind={}, phase={})",
                expected_kind.name(),
                phase.name()
            ),
            Self::RootConfinementEscape {
                path_form_kind,
                phase,
            } => write!(
                f,
                "{kind_name}(path_form_kind={}, phase={})",
                path_form_kind.name(),
                phase.name()
            ),
            Self::CrossVolumeStagingMove { phase } => {
                write!(f, "{kind_name}(phase={})", phase.name())
            }
            Self::HolderScopeMismatch {
                adapter_scope,
                requested_scope,
            } => write!(
                f,
                "{kind_name}(adapter_scope={}, requested_scope={})",
                adapter_scope.name(),
                requested_scope.name()
            ),
            Self::WritePayloadExceedsMaxIo {
                actual_bytes,
                max_io_bytes,
            } => write!(
                f,
                "{kind_name}(actual_bytes={actual_bytes}, max_io_bytes={max_io_bytes})"
            ),
            Self::ReadEntryExceedsMaxIo {
                actual_bytes,
                max_io_bytes,
            } => write!(
                f,
                "{kind_name}(actual_bytes={actual_bytes}, max_io_bytes={max_io_bytes})"
            ),
            Self::MerkleCommitmentMismatch { path_form_kind } => {
                write!(f, "{kind_name}(path_form_kind={})", path_form_kind.name())
            }
            Self::MissingTargetEntry { path_form_kind } => {
                write!(f, "{kind_name}(path_form_kind={})", path_form_kind.name())
            }
            Self::IdempotentTargetContentMismatch { path_form_kind } => {
                write!(f, "{kind_name}(path_form_kind={})", path_form_kind.name())
            }
            Self::MissingProvisionalBackup { rollback_mode } => {
                write!(f, "{kind_name}(rollback_mode={})", rollback_mode.name())
            }
            Self::MissingStagingArtifact { artifact_role } => {
                write!(f, "{kind_name}(artifact_role={})", artifact_role.name())
            }
            Self::ResumeByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{kind_name}(expected_bytes={expected_bytes}, actual_bytes={actual_bytes})"
            ),
            Self::CallDeadlineExceeded {
                deadline_millis,
                phase,
            } => write!(
                f,
                "{kind_name}(deadline_millis={deadline_millis}, phase={})",
                phase.name()
            ),
            Self::BlockingTaskJoin { phase } => {
                write!(f, "{kind_name}(phase={})", phase.name())
            }
            Self::Declaration(err) => write!(f, "{kind_name}({err})"),
            Self::Port(err) => write!(f, "{kind_name}({err})"),
            Self::SecretWrapper(err) => write!(f, "{kind_name}({err})"),
            Self::SingleUseWrapper(err) => write!(f, "{kind_name}({err})"),
            Self::IdempotencyPrimitive(err) => write!(f, "{kind_name}({err})"),
        }
    }
}

impl std::fmt::Display for OsFilesystemErrorAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized os filesystem error identifier name {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid os filesystem error wire code {wire_code} in domain {}",
                domain.name()
            ),
        }
    }
}

impl std::error::Error for OsFilesystemErrorAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}
