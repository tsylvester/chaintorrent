//! Public constants, closed setting identifiers, admitted settings value object, four-slot admission signature types, and pre-fold configuration refusal error for [`super`].

use discovery_port::declaration::DiscoveryPerSourceCandidateLimit;
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;

/// Maximum serialized JSON byte length admitted for untrusted PEX-discovery settings documents (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Maximum top-level JSON object key count admitted for untrusted PEX-discovery settings documents (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_KEYS: usize = 16;

/// Maximum UTF-8 byte length admitted for any string setting field value (`XA-01`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 64;

/// Minimum admitted concurrent peer-exchange partner fan-out per query (`SW-02@v3`).
pub const MIN_MAX_PEER_FAN_OUT: u8 = 1;

/// Maximum admitted concurrent peer-exchange partner fan-out per query (`SW-02@v3`).
pub const MAX_MAX_PEER_FAN_OUT: u8 = 32;

/// Declared default concurrent peer-exchange partner fan-out per query (`SW-02@v3`).
pub const DEFAULT_MAX_PEER_FAN_OUT: u8 = 8;

/// Minimum admitted sequential BEP-11 PEX observation rounds per query (`SW-02@v3`).
pub const MIN_MAX_OBSERVATION_ROUNDS: u8 = 1;

/// Maximum admitted sequential BEP-11 PEX observation rounds per query (`SW-02@v3`).
pub const MAX_MAX_OBSERVATION_ROUNDS: u8 = 16;

/// Declared default sequential BEP-11 PEX observation rounds per query (`SW-02@v3`).
pub const DEFAULT_MAX_OBSERVATION_ROUNDS: u8 = 3;

/// Minimum admitted per-message BEP-11 `ut_pex` payload byte ceiling (`SW-02@v3`).
pub const MIN_MAX_PEX_MESSAGE_BYTES: u16 = 512;

/// Maximum admitted per-message BEP-11 `ut_pex` payload byte ceiling (`SW-02@v3`).
pub const MAX_MAX_PEX_MESSAGE_BYTES: u16 = 16_384;

/// Declared default per-message BEP-11 `ut_pex` payload byte ceiling (`SW-02@v3`).
pub const DEFAULT_MAX_PEX_MESSAGE_BYTES: u16 = 4_096;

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

/// Closed schema version identifier for PEX peer-discovery settings documents.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: PexDiscoverySettingsSchemaVersion round-trips every canonical spelling and refuses unknown versions.
/// // Arrange: every variant in PexDiscoverySettingsSchemaVersion::ALL and an unknown version string.
/// // Act: project name() and admit via try_from_name and TryFrom<&str>.
/// // Assert: every known spelling round-trips and unknown text returns UnsupportedSchemaVersion.
/// use adapter_discovery_pex::settings::{
///     PexDiscoverySettingsRefusal, PexDiscoverySettingsSchemaVersion,
/// };
///
/// // Arrange
/// let unknown = "v2";
///
/// // Act
/// let round_tripped: Vec<_> = PexDiscoverySettingsSchemaVersion::ALL
///     .iter()
///     .map(|&version| {
///         let spelling = version.name();
///         (
///             version,
///             PexDiscoverySettingsSchemaVersion::try_from_name(spelling),
///             PexDiscoverySettingsSchemaVersion::try_from(spelling),
///         )
///     })
///     .collect();
/// let unknown_outcome = PexDiscoverySettingsSchemaVersion::try_from_name(unknown);
///
/// // Assert
/// for (version, from_name, from_trait) in round_tripped {
///     assert_eq!(from_name, Ok(version));
///     assert_eq!(from_trait, Ok(version));
/// }
/// assert_eq!(
///     unknown_outcome,
///     Err(PexDiscoverySettingsRefusal::UnsupportedSchemaVersion {
///         version: unknown.to_owned(),
///     }),
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexDiscoverySettingsSchemaVersion {
    /// Initial schema version (`"v1"`).
    V1,
}

/// Closed field identifier for PEX-discovery JSON settings documents (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexDiscoverySettingField {
    /// Schema version key (`"schema_version"`).
    SchemaVersion,
    /// Concurrent peer-exchange partner fan-out key (`"max_peer_fan_out"`).
    MaxPeerFanOut,
    /// Sequential BEP-11 PEX observation rounds key (`"max_observation_rounds"`).
    MaxObservationRounds,
    /// Maximum BEP-11 `ut_pex` message payload byte ceiling key (`"max_pex_message_bytes"`).
    MaxPexMessageBytes,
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

/// Admitted pre-fold PEX peer-discovery settings value object (`XA-01`, `SW-02@v3`, `XA-10@v3`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
/// // Contract: PexDiscoverySettings::defaults() constructs canonical settings bound to DiscoveryIdentifier::Pex.
/// // Arrange: no untrusted payload required.
/// // Act: call PexDiscoverySettings::defaults() and inspect every accessor.
/// // Assert: every field matches its declared default constant and member_identifier() is Pex.
/// use adapter_discovery_pex::settings::{
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_MAX_CANDIDATES_PER_QUERY,
///     DEFAULT_MAX_OBSERVATION_ROUNDS, DEFAULT_MAX_PEER_FAN_OUT,
///     DEFAULT_MAX_PEX_MESSAGE_BYTES, DEFAULT_MAX_RETRY_ATTEMPTS,
///     DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
///     PexDiscoverySettings, PexDiscoverySettingsSchemaVersion,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let expected_member = DiscoveryIdentifier::Pex;
///
/// // Act
/// let settings = PexDiscoverySettings::defaults();
///
/// // Assert
/// assert_eq!(settings.member_identifier(), expected_member);
/// assert_eq!(settings.schema_version(), PexDiscoverySettingsSchemaVersion::V1);
/// assert_eq!(settings.max_peer_fan_out(), DEFAULT_MAX_PEER_FAN_OUT);
/// assert_eq!(settings.max_observation_rounds(), DEFAULT_MAX_OBSERVATION_ROUNDS);
/// assert_eq!(settings.max_pex_message_bytes(), DEFAULT_MAX_PEX_MESSAGE_BYTES);
/// assert_eq!(settings.max_candidates_per_query().get(), DEFAULT_MAX_CANDIDATES_PER_QUERY);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.retry_initial_backoff_millis(), DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS);
/// assert_eq!(settings.retry_backoff_ceiling_millis(), DEFAULT_RETRY_BACKOFF_CEILING_MILLIS);
/// assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexDiscoverySettings {
    pub(super) schema_version: PexDiscoverySettingsSchemaVersion,
    pub(super) max_peer_fan_out: u8,
    pub(super) max_observation_rounds: u8,
    pub(super) max_pex_message_bytes: u16,
    pub(super) max_candidates_per_query: DiscoveryPerSourceCandidateLimit,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Fieldless dependencies slot for [`super::admit_pex_discovery_settings`] (pure pre-fold admission calls zero injected ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitPexDiscoverySettingsDeps {}

/// Fieldless parameters slot for [`super::admit_pex_discovery_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitPexDiscoverySettingsParams {}

/// Named two-arm return alias for [`super::admit_pex_discovery_settings`].
pub type AdmitPexDiscoverySettingsReturn =
    Result<PexDiscoverySettings, PexDiscoverySettingsRefusal>;

/// Named standalone function pointer type for [`super::admit_pex_discovery_settings`].
pub type AdmitPexDiscoverySettingsFn = fn(
    &AdmitPexDiscoverySettingsDeps,
    AdmitPexDiscoverySettingsParams,
    serde_json::Value,
) -> AdmitPexDiscoverySettingsReturn;

/// Distinct secret-free pre-fold configuration refusal for PEX-discovery settings admission (`XA-01`, `SW-02@v3`, `XA-10@v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PexDiscoverySettingsRefusal {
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
        field: PexDiscoverySettingField,
    },
    /// `schema_version` held an unrecognized schema version spelling.
    UnsupportedSchemaVersion {
        /// Unrecognized schema version string.
        version: String,
    },
    /// `max_peer_fan_out` lay outside [`MIN_MAX_PEER_FAN_OUT`]..=[`MAX_MAX_PEER_FAN_OUT`].
    MaxPeerFanOutOutOfBounds {
        /// Out-of-bounds peer fan-out value from the untrusted document.
        actual: u64,
        /// Declared inclusive minimum peer fan-out.
        min: u8,
        /// Declared inclusive maximum peer fan-out.
        max: u8,
    },
    /// `max_observation_rounds` lay outside [`MIN_MAX_OBSERVATION_ROUNDS`]..=[`MAX_MAX_OBSERVATION_ROUNDS`].
    MaxObservationRoundsOutOfBounds {
        /// Out-of-bounds observation rounds value from the untrusted document.
        actual: u64,
        /// Declared inclusive minimum observation rounds.
        min: u8,
        /// Declared inclusive maximum observation rounds.
        max: u8,
    },
    /// `max_pex_message_bytes` lay outside [`MIN_MAX_PEX_MESSAGE_BYTES`]..=[`MAX_MAX_PEX_MESSAGE_BYTES`].
    MaxPexMessageBytesOutOfBounds {
        /// Out-of-bounds PEX message byte ceiling from the untrusted document.
        actual: u64,
        /// Declared inclusive minimum PEX message byte ceiling.
        min: u16,
        /// Declared inclusive maximum PEX message byte ceiling.
        max: u16,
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

/// Persisted regression fixture for PEX-discovery settings admission replayed by unit tests and the fuzz target.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PexDiscoverySettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub name: &'static str,
    /// Untrusted raw JSON bytes expected to be refused by settings admission.
    pub raw_json_bytes: Vec<u8>,
}

/// Named `proptest` boxed strategy alias emitting untrusted JSON documents for PEX-discovery settings admission.
#[cfg(any(test, feature = "test-support"))]
pub type PexDiscoverySettingsJsonStrategy = BoxedStrategy<serde_json::Value>;
