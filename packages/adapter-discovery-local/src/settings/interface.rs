//! Public constants, closed setting identifiers, admitted settings value object, four-slot admission signature types, and pre-fold configuration refusal error for [`super`].

use discovery_port::declaration::DiscoveryPerSourceCandidateLimit;
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;

/// Maximum serialized JSON byte length admitted for untrusted local-discovery settings documents (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Maximum top-level JSON object key count admitted for untrusted local-discovery settings documents (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_KEYS: usize = 16;

/// Maximum UTF-8 byte length admitted for any string setting field value (`XA-01`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 64;

/// Declared default per-query candidate peer limit (`SW-02@v3`, within `1..=256`).
pub const DEFAULT_MAX_CANDIDATES_PER_QUERY: usize = 64;

/// Minimum admitted per-query call deadline in milliseconds (`XA-10@v3`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Maximum admitted per-query call deadline in milliseconds (`XA-10@v3`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Declared default per-query call deadline in milliseconds (`XA-10@v3`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 2_000;

/// Minimum admitted initial exponential retry backoff in milliseconds (`XA-10@v3`).
pub const MIN_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 50;

/// Maximum admitted initial exponential retry backoff in milliseconds (`XA-10@v3`).
pub const MAX_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 10_000;

/// Declared default initial exponential retry backoff in milliseconds (`XA-10@v3`).
pub const DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 250;

/// Minimum admitted exponential retry backoff ceiling in milliseconds (`XA-10@v3`).
pub const MIN_RETRY_BACKOFF_CEILING_MILLIS: u64 = 100;

/// Maximum admitted exponential retry backoff ceiling in milliseconds (`XA-10@v3`).
pub const MAX_RETRY_BACKOFF_CEILING_MILLIS: u64 = 60_000;

/// Declared default exponential retry backoff ceiling in milliseconds (`XA-10@v3`).
pub const DEFAULT_RETRY_BACKOFF_CEILING_MILLIS: u64 = 5_000;

/// Minimum admitted retry attempt count (`0` permits single-shot discovery, `XA-10@v3`).
pub const MIN_MAX_RETRY_ATTEMPTS: u8 = 0;

/// Maximum admitted retry attempt count (`XA-10@v3`).
pub const MAX_MAX_RETRY_ATTEMPTS: u8 = 8;

/// Declared default retry attempt count (`XA-10@v3`).
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3;

/// Closed schema version identifier for local LAN discovery settings documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoverySettingsSchemaVersion {
    /// Initial schema version (`"v1"`).
    V1,
}

/// Closed LAN interface scope identifier confining broadcast/mDNS peer discovery (`SW-02@v3`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: LocalInterfaceScope round-trips every canonical spelling and refuses unknown spellings.
/// // Arrange: every variant in LocalInterfaceScope::ALL and an unknown spelling.
/// // Act: project name() and admit via try_from_name and TryFrom<&str>.
/// // Assert: every known spelling round-trips and unknown text returns UnknownInterfaceScope.
/// use adapter_discovery_local::settings::{LocalDiscoverySettingsRefusal, LocalInterfaceScope};
///
/// // Arrange
/// let unknown = "public_internet";
///
/// // Act
/// let round_tripped: Vec<_> = LocalInterfaceScope::ALL
///     .iter()
///     .map(|&scope| {
///         let spelling = scope.name();
///         (
///             scope,
///             LocalInterfaceScope::try_from_name(spelling),
///             LocalInterfaceScope::try_from(spelling),
///         )
///     })
///     .collect();
/// let unknown_outcome = LocalInterfaceScope::try_from_name(unknown);
///
/// // Assert
/// for (scope, from_name, from_trait) in round_tripped {
///     assert_eq!(from_name, Ok(scope));
///     assert_eq!(from_trait, Ok(scope));
/// }
/// assert_eq!(
///     unknown_outcome,
///     Err(LocalDiscoverySettingsRefusal::UnknownInterfaceScope {
///         scope: unknown.to_owned(),
///     }),
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalInterfaceScope {
    /// Restrict local discovery sockets to loopback interfaces only (`"loopback_only"`).
    LoopbackOnly,
    /// Restrict local discovery sockets to RFC-1918 and link-local LAN interfaces (`"private_lan_interfaces"`).
    PrivateLanInterfaces,
    /// Bind local discovery sockets across all local interfaces (`"all_local_interfaces"`).
    AllLocalInterfaces,
}

/// Closed field identifier for local-discovery JSON settings documents (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoverySettingField {
    /// Schema version key (`"schema_version"`).
    SchemaVersion,
    /// Interface scope key (`"interface_scope"`).
    InterfaceScope,
    /// Per-query candidate peer limit key (`"max_candidates_per_query"`).
    MaxCandidatesPerQuery,
    /// Per-query call deadline key (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Initial retry backoff key (`"retry_initial_backoff_millis"`).
    RetryInitialBackoffMillis,
    /// Retry backoff ceiling key (`"retry_backoff_ceiling_millis"`).
    RetryBackoffCeilingMillis,
    /// Maximum retry attempts key (`"max_retry_attempts"`).
    MaxRetryAttempts,
}

/// Admitted pre-fold local LAN discovery settings value object (`XA-01`, `SW-02@v3`, `XA-10@v3`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
/// // Contract: LocalDiscoverySettings::defaults() constructs canonical settings bound to DiscoveryIdentifier::Local.
/// // Arrange: no untrusted payload required.
/// // Act: call LocalDiscoverySettings::defaults() and inspect accessors.
/// // Assert: every field matches its declared default constant and member_identifier() is Local.
/// use adapter_discovery_local::settings::{
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY,
///     DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
///     DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, LocalDiscoverySettings,
///     LocalDiscoverySettingsSchemaVersion, LocalInterfaceScope,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let expected_member = DiscoveryIdentifier::Local;
///
/// // Act
/// let settings = LocalDiscoverySettings::defaults();
///
/// // Assert
/// assert_eq!(settings.member_identifier(), expected_member);
/// assert_eq!(settings.schema_version(), LocalDiscoverySettingsSchemaVersion::V1);
/// assert_eq!(settings.interface_scope(), LocalInterfaceScope::PrivateLanInterfaces);
/// assert_eq!(settings.max_candidates_per_query().get(), DEFAULT_MAX_CANDIDATES_PER_QUERY);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.retry_initial_backoff_millis(), DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS);
/// assert_eq!(settings.retry_backoff_ceiling_millis(), DEFAULT_RETRY_BACKOFF_CEILING_MILLIS);
/// assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalDiscoverySettings {
    pub(super) schema_version: LocalDiscoverySettingsSchemaVersion,
    pub(super) interface_scope: LocalInterfaceScope,
    pub(super) max_candidates_per_query: DiscoveryPerSourceCandidateLimit,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Fieldless dependencies slot for [`super::admit_local_discovery_settings`] (pure pre-fold admission calls zero injected ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLocalDiscoverySettingsDeps {}

/// Fieldless parameters slot for [`super::admit_local_discovery_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLocalDiscoverySettingsParams {}

/// Named two-arm return alias for [`super::admit_local_discovery_settings`].
pub type AdmitLocalDiscoverySettingsReturn =
    Result<LocalDiscoverySettings, LocalDiscoverySettingsRefusal>;

/// Named standalone function pointer type for [`super::admit_local_discovery_settings`].
pub type AdmitLocalDiscoverySettingsFn = fn(
    &AdmitLocalDiscoverySettingsDeps,
    AdmitLocalDiscoverySettingsParams,
    serde_json::Value,
) -> AdmitLocalDiscoverySettingsReturn;

/// Distinct secret-free pre-fold configuration refusal for local-discovery settings admission (`XA-01`, `SW-02@v3`, `XA-10@v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalDiscoverySettingsRefusal {
    /// Serialized untrusted JSON document exceeded [`MAX_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsSizeLimit {
        /// Serialized byte length of the untrusted document.
        actual_bytes: usize,
        /// Declared maximum serialized byte length ceiling.
        max_bytes: usize,
    },
    /// Untrusted JSON root value was not a JSON object.
    DocumentNotObject,
    /// Untrusted JSON object contained more keys than [`MAX_SETTINGS_DOCUMENT_KEYS`].
    TooManyDocumentKeys {
        /// Key count present in the untrusted JSON object.
        actual_keys: usize,
        /// Declared maximum key count ceiling.
        max_keys: usize,
    },
    /// Untrusted JSON object contained an unrecognized setting key.
    UnknownSettingKey {
        /// First unrecognized key encountered in deterministic `BTreeMap` order.
        key: String,
    },
    /// Present setting field had an invalid JSON value type or exceeded [`MAX_SETTINGS_STRING_BYTES`].
    InvalidFieldType {
        /// Offending declared setting field.
        field: LocalDiscoverySettingField,
    },
    /// `schema_version` held an unrecognized schema version spelling.
    UnsupportedSchemaVersion {
        /// Unrecognized schema version string.
        version: String,
    },
    /// `interface_scope` held an unrecognized LAN interface scope spelling.
    UnknownInterfaceScope {
        /// Unrecognized interface scope string.
        scope: String,
    },
    /// `max_candidates_per_query` lay outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT`.
    MaxCandidatesPerQueryOutOfBounds {
        /// Out-of-bounds integer value from the untrusted document.
        actual: u64,
        /// Declared inclusive minimum candidate limit.
        min: usize,
        /// Declared inclusive maximum candidate limit.
        max: usize,
    },
    /// `call_deadline_millis` lay outside [`MIN_CALL_DEADLINE_MILLIS`]..=[`MAX_CALL_DEADLINE_MILLIS`].
    CallDeadlineOutOfBounds {
        /// Out-of-bounds call deadline in milliseconds.
        actual_millis: u64,
        /// Declared inclusive minimum call deadline in milliseconds.
        min_millis: u64,
        /// Declared inclusive maximum call deadline in milliseconds.
        max_millis: u64,
    },
    /// `retry_initial_backoff_millis` lay outside [`MIN_RETRY_INITIAL_BACKOFF_MILLIS`]..=[`MAX_RETRY_INITIAL_BACKOFF_MILLIS`].
    RetryInitialBackoffOutOfBounds {
        /// Out-of-bounds initial backoff in milliseconds.
        actual_millis: u64,
        /// Declared inclusive minimum initial backoff in milliseconds.
        min_millis: u64,
        /// Declared inclusive maximum initial backoff in milliseconds.
        max_millis: u64,
    },
    /// `retry_backoff_ceiling_millis` lay outside [`MIN_RETRY_BACKOFF_CEILING_MILLIS`]..=[`MAX_RETRY_BACKOFF_CEILING_MILLIS`].
    RetryBackoffCeilingOutOfBounds {
        /// Out-of-bounds backoff ceiling in milliseconds.
        actual_millis: u64,
        /// Declared inclusive minimum backoff ceiling in milliseconds.
        min_millis: u64,
        /// Declared inclusive maximum backoff ceiling in milliseconds.
        max_millis: u64,
    },
    /// `retry_backoff_ceiling_millis` was strictly less than `retry_initial_backoff_millis`.
    BackoffCeilingBelowInitialDelay {
        /// Admitted initial retry backoff in milliseconds.
        initial_millis: u64,
        /// Admitted retry backoff ceiling in milliseconds.
        ceiling_millis: u64,
    },
    /// `max_retry_attempts` lay outside [`MIN_MAX_RETRY_ATTEMPTS`]..=[`MAX_MAX_RETRY_ATTEMPTS`].
    MaxRetryAttemptsOutOfBounds {
        /// Out-of-bounds retry attempt count.
        actual: u64,
        /// Declared inclusive minimum retry attempt count.
        min: u8,
        /// Declared inclusive maximum retry attempt count.
        max: u8,
    },
}

/// Persisted regression fixture for local-discovery settings admission replayed by unit tests and the fuzz target.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalDiscoverySettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub name: &'static str,
    /// Untrusted raw JSON bytes expected to be refused by settings admission.
    pub raw_json_bytes: Vec<u8>,
}

/// Named `proptest` boxed strategy alias emitting untrusted JSON documents for local-discovery settings admission.
#[cfg(any(test, feature = "test-support"))]
pub type LocalDiscoverySettingsJsonStrategy = BoxedStrategy<serde_json::Value>;
