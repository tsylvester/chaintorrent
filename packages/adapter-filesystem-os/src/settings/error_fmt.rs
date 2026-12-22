//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`super::OsFilesystemSettingsError`].

use std::fmt;

use super::interface::OsFilesystemSettingsError;

impl fmt::Display for OsFilesystemSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentNotObject { actual_kind } => write!(
                f,
                "OS filesystem settings document must be a JSON object, found {}",
                actual_kind.name()
            ),
            Self::OversizedFieldName {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "OS filesystem settings key length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::UnknownField { field_name } => {
                write!(f, "unknown OS filesystem settings field '{field_name}'")
            }
            Self::MissingRequiredField { field } => {
                write!(
                    f,
                    "missing required OS filesystem settings field '{}'",
                    field.name()
                )
            }
            Self::UnexpectedValueKind {
                field,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "OS filesystem settings field '{}' expected {}, found {}",
                field.name(),
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::InvalidIntegerRepresentation { field } => write!(
                f,
                "OS filesystem settings field '{}' must be a valid unsigned integer",
                field.name()
            ),
            Self::UnsupportedSchemaVersion {
                actual_version,
                supported_version,
            } => write!(
                f,
                "unsupported OS filesystem settings schema_version {actual_version}; expected {supported_version}"
            ),
            Self::OversizedHolderScopeName {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "OS filesystem settings holder_scope length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::FilesystemDeclaration(inner) => {
                write!(f, "OS filesystem settings holder_scope refused: {inner}")
            }
            Self::EmptyRootDirectory => {
                write!(f, "OS filesystem settings root_directory must not be empty")
            }
            Self::RootDirectoryTooLong {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "OS filesystem settings root_directory length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::RootDirectoryControlCharacter => write!(
                f,
                "OS filesystem settings root_directory must not contain control characters"
            ),
            Self::RootDirectoryNotAbsolute => write!(
                f,
                "OS filesystem settings root_directory must be a host-absolute path with a root directory"
            ),
            Self::RootDirectoryNonCanonicalSegment => write!(
                f,
                "OS filesystem settings root_directory must not contain non-canonical '.' or '..' segments"
            ),
            Self::RootDirectoryMissingDirectorySegment => write!(
                f,
                "OS filesystem settings root_directory must include at least one normal directory segment"
            ),
            Self::RootDirectorySegmentTooLong {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "OS filesystem settings root_directory segment length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "OS filesystem settings call_deadline_millis {actual_millis} lies outside {min_millis}..={max_millis}"
            ),
            Self::MaxIoBytesOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "OS filesystem settings max_io_bytes {actual_bytes} lies outside {min_bytes}..={max_bytes}"
            ),
        }
    }
}

impl std::error::Error for OsFilesystemSettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FilesystemDeclaration(inner) => Some(inner),
            Self::DocumentNotObject { .. }
            | Self::OversizedFieldName { .. }
            | Self::UnknownField { .. }
            | Self::MissingRequiredField { .. }
            | Self::UnexpectedValueKind { .. }
            | Self::InvalidIntegerRepresentation { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::OversizedHolderScopeName { .. }
            | Self::EmptyRootDirectory
            | Self::RootDirectoryTooLong { .. }
            | Self::RootDirectoryControlCharacter
            | Self::RootDirectoryNotAbsolute
            | Self::RootDirectoryNonCanonicalSegment
            | Self::RootDirectoryMissingDirectorySegment
            | Self::RootDirectorySegmentTooLong { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::MaxIoBytesOutOfBounds { .. } => None,
        }
    }
}
