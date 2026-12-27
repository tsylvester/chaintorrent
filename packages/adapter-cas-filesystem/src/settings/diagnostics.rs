//! Closed-set `ALL`/`name` implementations and `Display`/`std::error::Error` implementations for [`super`].

use std::fmt;

use super::interface::{
    FilesystemCasJsonExpectedType, FilesystemCasPathRejectionReason, FilesystemCasSettingsError,
    FilesystemCasSettingsField,
};

impl FilesystemCasSettingsField {
    /// All [`FilesystemCasSettingsField`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 13] = [
        Self::SchemaVersion,
        Self::CasRootPath,
        Self::StagingSubdirName,
        Self::QuotaMode,
        Self::MaxRetainedBytes,
        Self::EvictionPolicy,
        Self::MaxTarballBytes,
        Self::CallDeadlineMillis,
        Self::MaxConcurrentCommits,
        Self::MaxPinnedProjectsPerRoot,
        Self::SymlinkPolicy,
        Self::CiphertextIsolation,
        Self::HitAccessBoundary,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling for this field.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::CasRootPath => "cas_root_path",
            Self::StagingSubdirName => "staging_subdir_name",
            Self::QuotaMode => "quota_mode",
            Self::MaxRetainedBytes => "max_retained_bytes",
            Self::EvictionPolicy => "eviction_policy",
            Self::MaxTarballBytes => "max_tarball_bytes",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxConcurrentCommits => "max_concurrent_commits",
            Self::MaxPinnedProjectsPerRoot => "max_pinned_projects_per_root",
            Self::SymlinkPolicy => "symlink_policy",
            Self::CiphertextIsolation => "ciphertext_isolation",
            Self::HitAccessBoundary => "hit_access_boundary",
        }
    }
}

impl FilesystemCasJsonExpectedType {
    /// All [`FilesystemCasJsonExpectedType`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [Self::Object, Self::String, Self::UnsignedInteger];

    /// Returns the canonical lowercase snake-case spelling for this expected JSON type.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::String => "string",
            Self::UnsignedInteger => "unsigned_integer",
        }
    }
}

impl FilesystemCasPathRejectionReason {
    /// All [`FilesystemCasPathRejectionReason`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 7] = [
        Self::Empty,
        Self::ExceedsMaxLength,
        Self::ContainsNulByte,
        Self::NotAbsolute,
        Self::ContainsParentTraversal,
        Self::ContainsPathSeparator,
        Self::ReservedDotSegment,
    ];

    /// Returns the canonical lowercase snake-case spelling for this path rejection reason.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::ExceedsMaxLength => "exceeds_max_length",
            Self::ContainsNulByte => "contains_nul_byte",
            Self::NotAbsolute => "not_absolute",
            Self::ContainsParentTraversal => "contains_parent_traversal",
            Self::ContainsPathSeparator => "contains_path_separator",
            Self::ReservedDotSegment => "reserved_dot_segment",
        }
    }
}

impl fmt::Display for FilesystemCasSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::RawJsonExceedsCeiling {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "raw filesystem CAS settings JSON size {actual_bytes} exceeds ceiling {max_bytes}"
            ),
            Self::MalformedJsonSyntax => {
                write!(
                    formatter,
                    "filesystem CAS settings JSON syntax is malformed"
                )
            }
            Self::JsonDepthExceedsCeiling { max_depth } => write!(
                formatter,
                "filesystem CAS settings JSON nesting depth exceeds ceiling {max_depth}"
            ),
            Self::UnexpectedJsonType { field, expected } => match field {
                Some(field) => write!(
                    formatter,
                    "filesystem CAS settings field '{}' requires JSON type '{}'",
                    field.name(),
                    expected.name()
                ),
                None => write!(
                    formatter,
                    "filesystem CAS settings root requires JSON type '{}'",
                    expected.name()
                ),
            },
            Self::UnknownSettingsKey => {
                write!(formatter, "filesystem CAS settings contains an unknown key")
            }
            Self::MissingRequiredField { field } => write!(
                formatter,
                "filesystem CAS settings is missing required field '{}'",
                field.name()
            ),
            Self::UnsupportedSchemaVersion {
                declared_version,
                supported_version,
            } => write!(
                formatter,
                "filesystem CAS settings schema_version {declared_version} is unsupported (expected {supported_version})"
            ),
            Self::InvalidPath { field, reason } => write!(
                formatter,
                "filesystem CAS settings field '{}' rejected path: {}",
                field.name(),
                reason.name()
            ),
            Self::Declaration(ref inner) => {
                write!(
                    formatter,
                    "filesystem CAS settings declaration error: {inner}"
                )
            }
            Self::UnexpectedMaxRetainedBytesForUnboundedQuota => write!(
                formatter,
                "filesystem CAS settings forbids max_retained_bytes under unbounded_retention"
            ),
            Self::MissingMaxRetainedBytesForBoundedQuota => write!(
                formatter,
                "filesystem CAS settings requires max_retained_bytes under bounded_bytes"
            ),
            Self::BoundedQuotaBelowTarballCeiling {
                quota_bytes,
                max_tarball_bytes,
            } => write!(
                formatter,
                "filesystem CAS bounded quota {quota_bytes} is below max_tarball_bytes {max_tarball_bytes}"
            ),
            Self::CallDeadlineOutOfBounds {
                declared_millis,
                min_millis,
                max_millis,
            } => write!(
                formatter,
                "filesystem CAS call_deadline_millis {declared_millis} outside [{min_millis}, {max_millis}]"
            ),
            Self::ConcurrencyLimitOutOfBounds {
                declared_limit,
                min_limit,
                max_limit,
            } => write!(
                formatter,
                "filesystem CAS max_concurrent_commits {declared_limit} outside [{min_limit}, {max_limit}]"
            ),
            Self::PinCardinalityLimitOutOfBounds {
                declared_limit,
                min_limit,
                max_limit,
            } => write!(
                formatter,
                "filesystem CAS max_pinned_projects_per_root {declared_limit} outside [{min_limit}, {max_limit}]"
            ),
            Self::NonCompliantPolicyOverride { field } => write!(
                formatter,
                "filesystem CAS settings refused non-compliant policy override on '{}'",
                field.name()
            ),
        }
    }
}

impl std::error::Error for FilesystemCasSettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match *self {
            Self::Declaration(ref inner) => Some(inner),
            Self::RawJsonExceedsCeiling { .. }
            | Self::MalformedJsonSyntax
            | Self::JsonDepthExceedsCeiling { .. }
            | Self::UnexpectedJsonType { .. }
            | Self::UnknownSettingsKey
            | Self::MissingRequiredField { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::InvalidPath { .. }
            | Self::UnexpectedMaxRetainedBytesForUnboundedQuota
            | Self::MissingMaxRetainedBytesForBoundedQuota
            | Self::BoundedQuotaBelowTarballCeiling { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::ConcurrencyLimitOutOfBounds { .. }
            | Self::PinCardinalityLimitOutOfBounds { .. }
            | Self::NonCompliantPolicyOverride { .. } => None,
        }
    }
}
