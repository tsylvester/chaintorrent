//! Public constants, closed setting identifiers, admitted settings value object, four-slot admission signature types, and pre-fold configuration refusal error for [`super`].

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    MIN_DISCOVERY_LOCATORS_PER_QUERY,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;
use protocol_products::deployment_identity::SettlementTierIdentifier;

/// Maximum serialized JSON byte length admitted for untrusted `seeder_map` discovery settings documents (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Maximum top-level JSON object key count admitted for untrusted `seeder_map` discovery settings documents (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_KEYS: usize = 16;

/// Maximum UTF-8 byte length admitted for any string setting field value (`XA-01`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 64;

/// Minimum admitted `Deployment.locators` count queried per discovery invocation (`SW-02@v3`, `BS20@v2`, matching [`MIN_DISCOVERY_LOCATORS_PER_QUERY`]).
pub const MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY: u8 = 1;

/// Maximum admitted `Deployment.locators` count queried per discovery invocation (`SW-02@v3`, `BS20@v2`, matching [`MAX_DISCOVERY_LOCATORS_PER_QUERY`]).
pub const MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY: u8 = 16;

const _: () = {
    assert!(MIN_DISCOVERY_LOCATORS_PER_QUERY == 1);
    assert!(MAX_DISCOVERY_LOCATORS_PER_QUERY == 16);
};

/// Declared default `Deployment.locators` count queried per discovery invocation (`SW-02@v3`, `BS20@v2`).
pub const DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY: u8 = 8;

/// Declared default minimum settlement finality tier gating Layer-2 `seeder_map` chain reads (`BS16@v2`).
pub const DEFAULT_MINIMUM_SETTLEMENT_TIER: SettlementTierIdentifier =
    SettlementTierIdentifier::Soft;

/// Declared default per-query candidate peer limit (`SW-02@v3`, within `1..=256`).
pub const DEFAULT_MAX_CANDIDATES_PER_QUERY: usize = 64;

/// Minimum admitted per-query call deadline in milliseconds (`XA-10@v3`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Maximum admitted per-query call deadline in milliseconds (`XA-10@v3`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 60_000;

/// Declared default per-query call deadline in milliseconds (`XA-10@v3`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000;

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

/// Closed schema version identifier for Layer-2 `seeder_map` discovery settings documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeederMapDiscoverySettingsSchemaVersion {
    /// Initial schema version (`"v1"`).
    V1,
}

/// Closed field identifier for Layer-2 `seeder_map` discovery JSON settings documents (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: SeederMapDiscoverySettingField round-trips every canonical spelling and refuses unknown spellings.
/// // Arrange: every variant in SeederMapDiscoverySettingField::ALL and an unknown key.
/// // Act: project name() and admit via try_from_name and TryFrom<&str>.
/// // Assert: every known spelling round-trips and unknown text returns UnknownSettingKey.
/// use adapter_discovery_seeder_map::settings::{
///     SeederMapDiscoverySettingField, SeederMapDiscoverySettingsRefusal,
/// };
///
/// // Arrange
/// let unknown = "undeclared_option";
///
/// // Act
/// let round_tripped: Vec<_> = SeederMapDiscoverySettingField::ALL
///     .iter()
///     .map(|&field| {
///         let spelling = field.name();
///         (
///             field,
///             SeederMapDiscoverySettingField::try_from_name(spelling),
///             SeederMapDiscoverySettingField::try_from(spelling),
///         )
///     })
///     .collect();
/// let unknown_outcome = SeederMapDiscoverySettingField::try_from_name(unknown);
///
/// // Assert
/// for (field, from_name, from_trait) in round_tripped {
///     assert_eq!(from_name, Ok(field));
///     assert_eq!(from_trait, Ok(field));
/// }
/// assert_eq!(
///     unknown_outcome,
///     Err(SeederMapDiscoverySettingsRefusal::UnknownSettingKey {
///         key: unknown.to_owned(),
///     }),
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeederMapDiscoverySettingField {
    /// Schema version key (`"schema_version"`).
    SchemaVersion,
    /// Per-query `Deployment.locators` limit key (`"max_deployment_locators_per_query"`).
    MaxDeploymentLocatorsPerQuery,
    /// Minimum settlement finality tier key (`"minimum_settlement_tier"`).
    MinimumSettlementTier,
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

/// Admitted pre-fold Layer-2 `seeder_map` discovery settings value object (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, BS16@v2, BS20@v2, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
/// // Contract: SeederMapDiscoverySettings::defaults() constructs canonical settings bound to DiscoveryIdentifier::SeederMap.
/// // Arrange: no untrusted payload required.
/// // Act: call SeederMapDiscoverySettings::defaults() and inspect accessors.
/// // Assert: every field matches its declared default constant and member_identifier() is SeederMap.
/// use adapter_discovery_seeder_map::settings::{
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY,
///     DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, DEFAULT_MAX_RETRY_ATTEMPTS,
///     DEFAULT_MINIMUM_SETTLEMENT_TIER, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
///     DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, SeederMapDiscoverySettings,
///     SeederMapDiscoverySettingsSchemaVersion,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let expected_member = DiscoveryIdentifier::SeederMap;
///
/// // Act
/// let settings = SeederMapDiscoverySettings::defaults();
///
/// // Assert
/// assert_eq!(settings.member_identifier(), expected_member);
/// assert_eq!(settings.schema_version(), SeederMapDiscoverySettingsSchemaVersion::V1);
/// assert_eq!(
///     settings.max_deployment_locators_per_query(),
///     DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY
/// );
/// assert_eq!(
///     settings.minimum_settlement_tier(),
///     DEFAULT_MINIMUM_SETTLEMENT_TIER
/// );
/// assert_eq!(
///     settings.max_candidates_per_query().get(),
///     DEFAULT_MAX_CANDIDATES_PER_QUERY
/// );
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(
///     settings.retry_initial_backoff_millis(),
///     DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS
/// );
/// assert_eq!(
///     settings.retry_backoff_ceiling_millis(),
///     DEFAULT_RETRY_BACKOFF_CEILING_MILLIS
/// );
/// assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeederMapDiscoverySettings {
    pub(super) schema_version: SeederMapDiscoverySettingsSchemaVersion,
    pub(super) max_deployment_locators_per_query: u8,
    pub(super) minimum_settlement_tier: SettlementTierIdentifier,
    pub(super) max_candidates_per_query: DiscoveryPerSourceCandidateLimit,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Fieldless dependencies slot for [`super::admit_seeder_map_discovery_settings`] (pure pre-fold admission calls zero injected ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitSeederMapDiscoverySettingsDeps {}

/// Fieldless parameters slot for [`super::admit_seeder_map_discovery_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitSeederMapDiscoverySettingsParams {}

/// Named two-arm return alias for [`super::admit_seeder_map_discovery_settings`].
pub type AdmitSeederMapDiscoverySettingsReturn =
    Result<SeederMapDiscoverySettings, SeederMapDiscoverySettingsRefusal>;

/// Named standalone function pointer type for [`super::admit_seeder_map_discovery_settings`].
pub type AdmitSeederMapDiscoverySettingsFn = fn(
    &AdmitSeederMapDiscoverySettingsDeps,
    AdmitSeederMapDiscoverySettingsParams,
    serde_json::Value,
) -> AdmitSeederMapDiscoverySettingsReturn;

/// Distinct secret-free pre-fold configuration refusal for Layer-2 `seeder_map` discovery settings admission (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeederMapDiscoverySettingsRefusal {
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
        field: SeederMapDiscoverySettingField,
    },
    /// `schema_version` held an unrecognized schema version spelling.
    UnsupportedSchemaVersion {
        /// Unrecognized schema version string.
        version: String,
    },
    /// `minimum_settlement_tier` held an unrecognized [`SettlementTierIdentifier`] spelling.
    UnknownMinimumSettlementTier {
        /// Unrecognized settlement tier string.
        tier: String,
    },
    /// `max_deployment_locators_per_query` lay outside [`MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY`]..=[`MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY`].
    MaxDeploymentLocatorsPerQueryOutOfBounds {
        /// Out-of-bounds integer value from the untrusted document.
        actual: u64,
        /// Declared inclusive minimum deployment-locator query limit.
        min: u8,
        /// Declared inclusive maximum deployment-locator query limit.
        max: u8,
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

/// Persisted regression fixture for Layer-2 `seeder_map` discovery settings admission replayed by unit tests and the fuzz target.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeederMapDiscoverySettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub name: &'static str,
    /// Untrusted raw JSON bytes expected to be refused by settings admission.
    pub raw_json_bytes: Vec<u8>,
}

/// Named `proptest` boxed strategy alias emitting untrusted JSON documents for Layer-2 `seeder_map` discovery settings admission.
#[cfg(any(test, feature = "test-support"))]
pub type SeederMapDiscoverySettingsJsonStrategy = BoxedStrategy<serde_json::Value>;
