//! Inherent methods, boundary admissions, read-only accessors, and error trait implementations for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use storage_port::declaration::{
    StorageDeclarationError, StorageIdentifier, StorageRootIdentifier,
};

use super::interface::{
    DatabasePathRefusalReason, RedbStorageSettingKey, RedbStorageSettingKeyAdmissionReturn,
    RedbStorageSettings, RedbStorageSettingsError,
};

impl RedbStorageSettingKey {
    /// All closed setting keys in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ScopedStoreRoots,
        Self::DatabasePath,
        Self::CacheSizeBytes,
        Self::CallDeadlineMillis,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this setting key.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ScopedStoreRoots => "scoped_store_roots",
            Self::DatabasePath => "database_path",
            Self::CacheSizeBytes => "cache_size_bytes",
            Self::CallDeadlineMillis => "call_deadline_millis",
        }
    }

    /// Admits a boundary setting-key spelling against [`Self::ALL`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> RedbStorageSettingKeyAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(RedbStorageSettingsError::UnknownSettingKey {
            key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbStorageSettingKey {
    type Error = RedbStorageSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl DatabasePathRefusalReason {
    /// All closed syntactic `database_path` refusal reasons in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Empty,
        Self::ExceedsMaximumBytes,
        Self::ContainsNulOrControlChar,
        Self::ContainsParentTraversal,
        Self::EndsWithPathSeparator,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this refusal reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::ExceedsMaximumBytes => "exceeds_maximum_bytes",
            Self::ContainsNulOrControlChar => "contains_nul_or_control_char",
            Self::ContainsParentTraversal => "contains_parent_traversal",
            Self::EndsWithPathSeparator => "ends_with_path_separator",
        }
    }
}

impl RedbStorageSettings {
    /// Returns the fixed storage family member identifier ([`StorageIdentifier::Redb`]).
    #[must_use]
    pub const fn member_id(&self) -> StorageIdentifier {
        StorageIdentifier::Redb
    }

    /// Returns the admitted non-empty holder-scoped [`StorageRootIdentifier`] set.
    #[must_use]
    pub fn scoped_store_roots(&self) -> &BTreeSet<StorageRootIdentifier> {
        &self.scoped_store_roots
    }

    /// Returns the syntactically validated repointable `database_path` string.
    #[must_use]
    pub fn database_path(&self) -> &str {
        &self.database_path
    }

    /// Returns the bounded `redb` page-cache size in bytes.
    #[must_use]
    pub const fn cache_size_bytes(&self) -> u64 {
        self.cache_size_bytes
    }

    /// Returns the bounded operational call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }
}

impl From<StorageDeclarationError> for RedbStorageSettingsError {
    fn from(source: StorageDeclarationError) -> Self {
        Self::StorageDeclaration(source)
    }
}

impl fmt::Display for RedbStorageSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentExceedsMaximumBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "redb storage settings document byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::ExpectedJsonObject => {
                write!(f, "redb storage settings payload must be a JSON object")
            }
            Self::UnknownSettingKey { key } => {
                write!(f, "unrecognized redb storage setting key `{key}`")
            }
            Self::MissingRequiredSetting { key } => {
                write!(f, "missing required redb storage setting `{}`", key.name())
            }
            Self::InvalidSettingType { key } => {
                write!(
                    f,
                    "invalid JSON type for redb storage setting `{}`",
                    key.name()
                )
            }
            Self::EmptyScopedStoreRoots => {
                write!(
                    f,
                    "redb storage setting `scoped_store_roots` must not be empty"
                )
            }
            Self::ScopedStoreRootsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "redb storage setting `scoped_store_roots` count {actual_count} exceeds maximum {max_count}"
            ),
            Self::StorageDeclaration(source) => {
                write!(f, "redb storage declaration validation failed: {source}")
            }
            Self::DuplicateScopedStoreRoot { store_root } => write!(
                f,
                "duplicate store root `{}` in redb storage setting `scoped_store_roots`",
                store_root.name()
            ),
            Self::InvalidDatabasePath { reason } => write!(
                f,
                "invalid redb storage setting `database_path`: {}",
                reason.name()
            ),
            Self::SettingOutOfBounds {
                key,
                actual_value,
                min_value,
                max_value,
            } => write!(
                f,
                "redb storage setting `{}` value {actual_value} is outside inclusive bounds {min_value}..={max_value}",
                key.name()
            ),
        }
    }
}

impl Error for RedbStorageSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StorageDeclaration(source) => Some(source),
            Self::DocumentExceedsMaximumBytes { .. }
            | Self::ExpectedJsonObject
            | Self::UnknownSettingKey { .. }
            | Self::MissingRequiredSetting { .. }
            | Self::InvalidSettingType { .. }
            | Self::EmptyScopedStoreRoots
            | Self::ScopedStoreRootsExceedMaximum { .. }
            | Self::DuplicateScopedStoreRoot { .. }
            | Self::InvalidDatabasePath { .. }
            | Self::SettingOutOfBounds { .. } => None,
        }
    }
}
