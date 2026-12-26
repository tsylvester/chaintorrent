//! Declared intake, path, cache, and call-deadline bounds and defaults, closed setting identifiers,
//! admitted [`RedbStorageSettings`] value object, [`RedbStorageSettingsError`] refusal surface,
//! and four-slot admission signature types for [`super`].

use std::collections::BTreeSet;

use storage_port::declaration::{StorageDeclarationError, StorageRootIdentifier};

/// Pre-parse serialized byte ceiling (`16_384`, `16 KiB`) on untrusted settings JSON documents bounding memory and CPU work before inspecting object entries (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 16_384_usize;

/// Syntactic UTF-8 byte ceiling (`4_096`, `4 KiB`) on `database_path` strings preventing unbounded path allocation.
pub const MAX_DATABASE_PATH_BYTES: usize = 4_096_usize;

/// Inclusive minimum `redb` page-cache size in bytes (`1_048_576`, `1 MiB`) keeping transactional B-tree reads responsive.
pub const MIN_REDB_CACHE_SIZE_BYTES: u64 = 1_048_576_u64;

/// Shipped default `redb` page-cache size in bytes (`16_777_216`, `16 MiB`), applied when `"cache_size_bytes"` is omitted.
pub const DEFAULT_REDB_CACHE_SIZE_BYTES: u64 = 16_777_216_u64;

/// Inclusive maximum `redb` page-cache size in bytes (`1_073_741_824`, `1 GiB`) bounding memory allocation to prevent OOM.
pub const MAX_REDB_CACHE_SIZE_BYTES: u64 = 1_073_741_824_u64;

/// Inclusive minimum operational call deadline in milliseconds (`50`, `50 ms`) bounding transactional and checkpoint calls (`XA-03@v2`).
pub const MIN_REDB_CALL_DEADLINE_MILLIS: u64 = 50_u64;

/// Shipped default operational call deadline in milliseconds (`5_000`, `5 s`), applied when `"call_deadline_millis"` is omitted.
pub const DEFAULT_REDB_CALL_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Inclusive maximum operational call deadline in milliseconds (`60_000`, `60 s`) preventing indefinite hangs while accommodating crash-consistent `fsync` and checkpoint verification (`XA-03@v2`).
pub const MAX_REDB_CALL_DEADLINE_MILLIS: u64 = 60_000_u64;

const _: () = assert!(
    DEFAULT_REDB_CACHE_SIZE_BYTES >= MIN_REDB_CACHE_SIZE_BYTES
        && DEFAULT_REDB_CACHE_SIZE_BYTES <= MAX_REDB_CACHE_SIZE_BYTES
);
const _: () = assert!(
    DEFAULT_REDB_CALL_DEADLINE_MILLIS >= MIN_REDB_CALL_DEADLINE_MILLIS
        && DEFAULT_REDB_CALL_DEADLINE_MILLIS <= MAX_REDB_CALL_DEADLINE_MILLIS
);

/// Closed setting-key identifier for `adapter-storage-redb` JSON configuration objects.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, ST-02, BRANCH-SETTING-KEY-SPELLING, BRANCH-SETTING-KEY-ADMIT-KNOWN, BRANCH-SETTING-KEY-REFUSE-UNKNOWN
/// // Contract: RedbStorageSettingKey::name maps every closed variant to its canonical spelling, try_from_name and TryFrom<&str> round-trip known keys while refusing unknown keys, and ALL is strictly ascending under Ord.
/// // Arrange: RedbStorageSettingKey::ALL and an unrecognized key spelling "journal_mode".
/// // Act: project name(), admit every spelling via try_from_name and TryFrom::try_from, reject "journal_mode", and collect reversed ALL into a BTreeSet.
/// // Assert: every canonical spelling round-trips, "journal_mode" returns UnknownSettingKey, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_storage_redb::settings::{RedbStorageSettingKey, RedbStorageSettingsError};
///
/// // Arrange
/// let all = RedbStorageSettingKey::ALL;
/// let unknown = "journal_mode";
///
/// // Act
/// let names: Vec<&'static str> = all.into_iter().map(RedbStorageSettingKey::name).collect();
/// let round_tripped: Result<Vec<RedbStorageSettingKey>, RedbStorageSettingsError> = names
///     .iter()
///     .map(|spelling| RedbStorageSettingKey::try_from(*spelling))
///     .collect();
/// let rejected = RedbStorageSettingKey::try_from_name(unknown);
/// let ordered: Vec<RedbStorageSettingKey> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     names,
///     vec![
///         "scoped_store_roots",
///         "database_path",
///         "cache_size_bytes",
///         "call_deadline_millis",
///     ]
/// );
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(RedbStorageSettingsError::UnknownSettingKey {
///         key: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), RedbStorageSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbStorageSettingKey {
    /// Required non-empty array of holder-scoped [`StorageRootIdentifier`] spellings (`"scoped_store_roots"`).
    ScopedStoreRoots,
    /// Required repointable database path string (`"database_path"`).
    DatabasePath,
    /// Optional `redb` page-cache size in bytes (`"cache_size_bytes"`).
    CacheSizeBytes,
    /// Optional operational call deadline in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
}

/// Two-arm boundary admission return type for [`RedbStorageSettingKey::try_from_name`].
pub type RedbStorageSettingKeyAdmissionReturn =
    Result<RedbStorageSettingKey, RedbStorageSettingsError>;

/// Closed identifier typing syntactic `database_path` refusals without raw prose strings.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, ST-02, BRANCH-SETTING-KEY-SPELLING
/// // Contract: DatabasePathRefusalReason::name maps all five closed variants to distinct lowercase snake-case spellings and ALL is strictly ascending under Ord.
/// // Arrange: DatabasePathRefusalReason::ALL.
/// // Act: project name() over ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["empty", "exceeds_maximum_bytes", "contains_nul_or_control_char", "contains_parent_traversal", "ends_with_path_separator"] and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_storage_redb::settings::DatabasePathRefusalReason;
///
/// // Arrange
/// let all = DatabasePathRefusalReason::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all
///     .into_iter()
///     .map(DatabasePathRefusalReason::name)
///     .collect();
/// let ordered: Vec<DatabasePathRefusalReason> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     spellings,
///     vec![
///         "empty",
///         "exceeds_maximum_bytes",
///         "contains_nul_or_control_char",
///         "contains_parent_traversal",
///         "ends_with_path_separator",
///     ]
/// );
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DatabasePathRefusalReason {
    /// `database_path` string was empty (`"empty"`).
    Empty,
    /// `database_path` UTF-8 byte length exceeded [`MAX_DATABASE_PATH_BYTES`] (`"exceeds_maximum_bytes"`).
    ExceedsMaximumBytes,
    /// `database_path` contained NUL (`'\0'`) or an ASCII control character (`"contains_nul_or_control_char"`).
    ContainsNulOrControlChar,
    /// `database_path` contained a parent-directory traversal segment `..` (`"contains_parent_traversal"`).
    ContainsParentTraversal,
    /// `database_path` ended with a path separator `'/'` or `'\\'` (`"ends_with_path_separator"`).
    EndsWithPathSeparator,
}

/// Validated holder-scoped operational settings for `StorageIdentifier::Redb`, constructed exclusively via [`super::admit_redb_storage_settings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbStorageSettings {
    pub(super) scoped_store_roots: BTreeSet<StorageRootIdentifier>,
    pub(super) database_path: String,
    pub(super) cache_size_bytes: u64,
    pub(super) call_deadline_millis: u64,
}

/// Fieldless collaborator slot for [`super::admit_redb_storage_settings`] because pre-fold settings admission invokes zero external ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitRedbStorageSettingsDeps {}

/// Fieldless caller-parameter slot for [`super::admit_redb_storage_settings`] because all bounds and defaults are statically declared constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitRedbStorageSettingsParams {}

/// Success return wrapping admitted [`RedbStorageSettings`] from [`super::admit_redb_storage_settings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitRedbStorageSettingsSuccessReturn {
    /// Validated holder-scoped operational settings bound to `StorageIdentifier::Redb`.
    pub settings: RedbStorageSettings,
}

/// Two-arm return alias for [`super::admit_redb_storage_settings`].
pub type AdmitRedbStorageSettingsReturn =
    Result<AdmitRedbStorageSettingsSuccessReturn, RedbStorageSettingsError>;

/// Standalone four-slot validating function signature implemented by [`super::admit_redb_storage_settings`].
pub type AdmitRedbStorageSettingsFn = fn(
    &AdmitRedbStorageSettingsDeps,
    AdmitRedbStorageSettingsParams,
    serde_json::Value,
) -> AdmitRedbStorageSettingsReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal for [`super`], separate from `StorageError`, composition refusals, and runtime value refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, ST-02, BRANCH-NON-OBJECT-PAYLOAD, BRANCH-INVALID-SCOPED-STORE-ROOTS
/// // Contract: RedbStorageSettingsError formats secret-free diagnostics, downcasts StorageDeclaration via Error::source, and returns None on local refusal variants.
/// // Arrange: an ExpectedJsonObject refusal and a StorageDeclaration refusal wrapping UnknownIdentifierName.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: ExpectedJsonObject reports no source while StorageDeclaration downcasts to the exact StorageDeclarationError.
/// use std::error::Error;
/// use adapter_storage_redb::settings::RedbStorageSettingsError;
/// use storage_port::declaration::{StorageDeclarationDomain, StorageDeclarationError};
///
/// // Arrange
/// let local_refusal = RedbStorageSettingsError::ExpectedJsonObject;
/// let decl_err = StorageDeclarationError::UnknownIdentifierName {
///     domain: StorageDeclarationDomain::StoreRoot,
///     unrecognized_name: "unknown_root".to_owned(),
/// };
/// let wrapped = RedbStorageSettingsError::from(decl_err.clone());
///
/// // Act
/// let local_msg = local_refusal.to_string();
/// let local_source = local_refusal.source();
/// let recovered = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<StorageDeclarationError>());
///
/// // Assert
/// assert!(!local_msg.is_empty());
/// assert!(local_source.is_none());
/// assert_eq!(recovered, Some(&decl_err));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbStorageSettingsError {
    /// Serialized byte length of untrusted settings JSON exceeded [`MAX_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsMaximumBytes {
        /// Actual serialized byte length of the rejected document.
        actual_bytes: usize,
        /// Inclusive maximum permitted serialized byte length ([`MAX_SETTINGS_DOCUMENT_BYTES`]).
        max_bytes: usize,
    },
    /// Top-level untrusted settings JSON payload was not a JSON object.
    ExpectedJsonObject,
    /// Top-level JSON object contained a key outside `RedbStorageSettingKey::ALL`.
    UnknownSettingKey {
        /// Unrecognized configuration key spelling.
        key: String,
    },
    /// Required least-authority or path key (`ScopedStoreRoots` or `DatabasePath`) was absent.
    MissingRequiredSetting {
        /// Closed identifier of the missing required setting.
        key: RedbStorageSettingKey,
    },
    /// Present setting key held a JSON value (or array element) of an invalid JSON type.
    InvalidSettingType {
        /// Closed identifier of the offending setting key.
        key: RedbStorageSettingKey,
    },
    /// `"scoped_store_roots"` JSON array was empty.
    EmptyScopedStoreRoots,
    /// `"scoped_store_roots"` JSON array exceeded `StorageRootIdentifier::ALL.len()`.
    ScopedStoreRootsExceedMaximum {
        /// Actual number of entries supplied.
        actual_count: usize,
        /// Inclusive maximum allowed entry count (`StorageRootIdentifier::ALL.len()`).
        max_count: usize,
    },
    /// Upstream [`storage_port::declaration`] refusal surfaced unchanged via `std::error::Error::source`.
    StorageDeclaration(StorageDeclarationError),
    /// `"scoped_store_roots"` repeated an admitted [`StorageRootIdentifier`].
    DuplicateScopedStoreRoot {
        /// Repeated holder-scoped store root identifier.
        store_root: StorageRootIdentifier,
    },
    /// `"database_path"` failed syntactic validation without OS filesystem I/O.
    InvalidDatabasePath {
        /// Closed syntactic refusal reason.
        reason: DatabasePathRefusalReason,
    },
    /// Numeric setting (`CacheSizeBytes` or `CallDeadlineMillis`) fell outside its declared inclusive bounds.
    SettingOutOfBounds {
        /// Closed identifier of the out-of-bounds setting key.
        key: RedbStorageSettingKey,
        /// Rejected unsigned integer value.
        actual_value: u64,
        /// Inclusive minimum permitted value.
        min_value: u64,
        /// Inclusive maximum permitted value.
        max_value: u64,
    },
}
