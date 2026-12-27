//! Declared intake, tracker-URL, fan-out, HTTP/UDP response-size, candidate-limit, deadline, and
//! retry-backoff bounds and defaults, closed setting identifiers, [`TrackerEndpointUrl`] and
//! [`TrackerDiscoverySettings`] value objects, [`TrackerDiscoverySettingsRefusal`] error surface,
//! and four-slot admission signature types for [`super`].

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

/// Pre-admission serialized JSON byte ceiling (`8_192`, `8 KiB`) bounding memory and CPU work before object traversal (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 8_192_usize;

/// Pre-admission top-level JSON object key ceiling (`16`) bounding object traversal (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_KEYS: usize = 16_usize;

/// Pre-admission per-string UTF-8 byte ceiling (`512`) accommodating HTTP/UDP tracker announce URLs with hostnames, explicit ports, and `/announce` paths while rejecting oversized untrusted strings before parsing (`XA-01`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 512_usize;

/// Inclusive minimum tracker endpoint count (`1`) ensuring a non-empty tracker list (`SW-02@v3`).
pub const MIN_TRACKER_ENDPOINTS: usize = 1_usize;

/// Inclusive maximum tracker endpoint count (`16`) bounding tracker fan-out amplification (`SW-02@v3`).
pub const MAX_TRACKER_ENDPOINTS: usize = 16_usize;

/// Shipped default HTTP/UDP tracker announce URLs applied when `"tracker_urls"` is omitted (`SW-02@v3`).
pub const DEFAULT_TRACKER_URLS: [&str; 2] = [
    "udp://tracker.chaintorrent.org:6969/announce",
    "http://tracker.chaintorrent.org:6969/announce",
];

/// Inclusive minimum simultaneous outbound tracker announce fan-out (`1`) (`SW-02@v3`).
pub const MIN_ANNOUNCE_FAN_OUT: u8 = 1_u8;

/// Inclusive maximum simultaneous outbound tracker announce fan-out (`8`) (`SW-02@v3`).
pub const MAX_ANNOUNCE_FAN_OUT: u8 = 8_u8;

/// Shipped default simultaneous outbound tracker announce fan-out (`2`) applied when `"announce_fan_out"` is omitted (`SW-02@v3`).
pub const DEFAULT_ANNOUNCE_FAN_OUT: u8 = 2_u8;

/// Inclusive minimum HTTP tracker response body ceiling in bytes (`4_096`, `4 KiB`) (`SW-02@v3`).
pub const MIN_MAX_HTTP_RESPONSE_BYTES: u32 = 4_096_u32;

/// Inclusive maximum HTTP tracker response body ceiling in bytes (`262_144`, `256 KiB`) (`SW-02@v3`).
pub const MAX_MAX_HTTP_RESPONSE_BYTES: u32 = 262_144_u32;

/// Shipped default HTTP tracker response body ceiling in bytes (`65_536`, `64 KiB`) applied when `"max_http_response_bytes"` is omitted (`SW-02@v3`).
pub const DEFAULT_MAX_HTTP_RESPONSE_BYTES: u32 = 65_536_u32;

/// Inclusive minimum BEP-15 UDP tracker datagram receive buffer size in bytes (`512`) (`SW-02@v3`).
pub const MIN_MAX_UDP_DATAGRAM_BYTES: u16 = 512_u16;

/// Inclusive maximum BEP-15 UDP tracker datagram receive buffer size in bytes (`4_096`) (`SW-02@v3`).
pub const MAX_MAX_UDP_DATAGRAM_BYTES: u16 = 4_096_u16;

/// Shipped default BEP-15 UDP tracker datagram receive buffer size in bytes (`1_500`, standard Ethernet MTU) applied when `"max_udp_datagram_bytes"` is omitted (`SW-02@v3`).
pub const DEFAULT_MAX_UDP_DATAGRAM_BYTES: u16 = 1_500_u16;

/// Shipped default per-query candidate peer ceiling (`64`, within `1..=256`) applied when `"max_candidates_per_query"` is omitted (`SW-02@v3`).
pub const DEFAULT_MAX_CANDIDATES_PER_QUERY: usize = 64_usize;

/// Inclusive minimum per-query call deadline in milliseconds (`100`) preventing zero-timeout thrashing (`XA-10@v3`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100_u64;

/// Inclusive maximum per-query call deadline in milliseconds (`60_000`) preventing unbounded waits (`XA-10@v3`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 60_000_u64;

/// Shipped default per-query call deadline in milliseconds (`5_000`) applied when `"call_deadline_millis"` is omitted (`XA-10@v3`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Inclusive minimum exponential retry initial backoff delay in milliseconds (`50`) (`XA-10@v3`).
pub const MIN_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 50_u64;

/// Inclusive maximum exponential retry initial backoff delay in milliseconds (`10_000`) (`XA-10@v3`).
pub const MAX_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 10_000_u64;

/// Shipped default exponential retry initial backoff delay in milliseconds (`250`) applied when `"retry_initial_backoff_millis"` is omitted (`XA-10@v3`).
pub const DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 250_u64;

/// Inclusive minimum exponential retry backoff ceiling in milliseconds (`100`) (`XA-10@v3`).
pub const MIN_RETRY_BACKOFF_CEILING_MILLIS: u64 = 100_u64;

/// Inclusive maximum exponential retry backoff ceiling in milliseconds (`60_000`) (`XA-10@v3`).
pub const MAX_RETRY_BACKOFF_CEILING_MILLIS: u64 = 60_000_u64;

/// Shipped default exponential retry backoff ceiling in milliseconds (`5_000`) applied when `"retry_backoff_ceiling_millis"` is omitted (`XA-10@v3`).
pub const DEFAULT_RETRY_BACKOFF_CEILING_MILLIS: u64 = 5_000_u64;

/// Inclusive minimum retry attempt count (`0`, allowing single-shot announces) (`XA-10@v3`).
pub const MIN_MAX_RETRY_ATTEMPTS: u8 = 0_u8;

/// Inclusive maximum retry attempt count (`8`) bounding exponential retry loops (`XA-10@v3`).
pub const MAX_MAX_RETRY_ATTEMPTS: u8 = 8_u8;

/// Shipped default retry attempt count (`3`) applied when `"max_retry_attempts"` is omitted (`XA-10@v3`).
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3_u8;

const _: () = assert!(
    DEFAULT_TRACKER_URLS.len() >= MIN_TRACKER_ENDPOINTS
        && DEFAULT_TRACKER_URLS.len() <= MAX_TRACKER_ENDPOINTS
);
const _: () = assert!(
    DEFAULT_ANNOUNCE_FAN_OUT >= MIN_ANNOUNCE_FAN_OUT
        && DEFAULT_ANNOUNCE_FAN_OUT <= MAX_ANNOUNCE_FAN_OUT
);
const _: () = assert!(
    DEFAULT_MAX_HTTP_RESPONSE_BYTES >= MIN_MAX_HTTP_RESPONSE_BYTES
        && DEFAULT_MAX_HTTP_RESPONSE_BYTES <= MAX_MAX_HTTP_RESPONSE_BYTES
);
const _: () = assert!(
    DEFAULT_MAX_UDP_DATAGRAM_BYTES >= MIN_MAX_UDP_DATAGRAM_BYTES
        && DEFAULT_MAX_UDP_DATAGRAM_BYTES <= MAX_MAX_UDP_DATAGRAM_BYTES
);
const _: () = assert!(
    DEFAULT_MAX_CANDIDATES_PER_QUERY >= MIN_CANDIDATES_PER_SOURCE_LIMIT
        && DEFAULT_MAX_CANDIDATES_PER_QUERY <= MAX_CANDIDATES_PER_SOURCE_LIMIT
);
const _: () = assert!(
    DEFAULT_CALL_DEADLINE_MILLIS >= MIN_CALL_DEADLINE_MILLIS
        && DEFAULT_CALL_DEADLINE_MILLIS <= MAX_CALL_DEADLINE_MILLIS
);
const _: () = assert!(
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS >= MIN_RETRY_INITIAL_BACKOFF_MILLIS
        && DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS <= MAX_RETRY_INITIAL_BACKOFF_MILLIS
);
const _: () = assert!(
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS >= MIN_RETRY_BACKOFF_CEILING_MILLIS
        && DEFAULT_RETRY_BACKOFF_CEILING_MILLIS <= MAX_RETRY_BACKOFF_CEILING_MILLIS
);
const _: () = assert!(DEFAULT_RETRY_BACKOFF_CEILING_MILLIS >= DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS);
const _: () =
    assert!(MIN_MAX_RETRY_ATTEMPTS == 0 && DEFAULT_MAX_RETRY_ATTEMPTS <= MAX_MAX_RETRY_ATTEMPTS);

/// Closed schema version identifier for `adapter-discovery-tracker` JSON settings documents.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: TrackerDiscoverySettingsSchemaVersion::name maps every closed variant to its canonical spelling and try_from_name/TryFrom<&str> round-trip known versions while refusing unknown versions.
/// // Arrange: TrackerDiscoverySettingsSchemaVersion::V1 and an unknown version string "v2".
/// // Act: project name(), admit "v1" via try_from_name and TryFrom::try_from, and reject "v2".
/// // Assert: "v1" round-trips to V1 and "v2" returns UnsupportedSchemaVersion.
/// use adapter_discovery_tracker::settings::{
///     TrackerDiscoverySettingsRefusal, TrackerDiscoverySettingsSchemaVersion,
/// };
///
/// // Arrange
/// let version = TrackerDiscoverySettingsSchemaVersion::V1;
/// let unknown = "v2";
///
/// // Act
/// let spelling = version.name();
/// let by_method = TrackerDiscoverySettingsSchemaVersion::try_from_name(spelling)?;
/// let by_trait = TrackerDiscoverySettingsSchemaVersion::try_from(spelling)?;
/// let refused = TrackerDiscoverySettingsSchemaVersion::try_from_name(unknown);
///
/// // Assert
/// assert_eq!(spelling, "v1");
/// assert_eq!(by_method, TrackerDiscoverySettingsSchemaVersion::V1);
/// assert_eq!(by_trait, TrackerDiscoverySettingsSchemaVersion::V1);
/// assert_eq!(
///     refused,
///     Err(TrackerDiscoverySettingsRefusal::UnsupportedSchemaVersion {
///         version: unknown.to_owned(),
///     })
/// );
/// # Ok::<(), TrackerDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerDiscoverySettingsSchemaVersion {
    /// Initial schema version (`"v1"`).
    V1,
}

/// Closed admitted tracker transport scheme identifier (`http` and `udp` only; `https` is refused until TLS crates are pinned).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN, BRANCH-TRACKER-SCHEME-DEFAULT-PORT
/// // Contract: TrackerEndpointScheme::name maps Http/Udp to "http"/"udp", default_port returns Some(80)/None, and try_from_name/TryFrom<&str> refuse "https" with UnknownTrackerScheme.
/// // Arrange: TrackerEndpointScheme::ALL and the unsupported scheme "https".
/// // Act: map ALL via name() and default_port(), round-trip every spelling through TryFrom<&str>, and reject "https".
/// // Assert: canonical spellings and default ports match, known schemes round-trip, and "https" returns UnknownTrackerScheme.
/// use adapter_discovery_tracker::settings::{
///     TrackerDiscoverySettingsRefusal, TrackerEndpointScheme,
/// };
///
/// // Arrange
/// let all = TrackerEndpointScheme::ALL;
/// let unsupported = "https";
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(TrackerEndpointScheme::name).collect();
/// let ports: Vec<Option<u16>> = all
///     .into_iter()
///     .map(TrackerEndpointScheme::default_port)
///     .collect();
/// let round_tripped: Result<Vec<TrackerEndpointScheme>, TrackerDiscoverySettingsRefusal> =
///     spellings
///         .iter()
///         .map(|spelling| TrackerEndpointScheme::try_from(*spelling))
///         .collect();
/// let refused = TrackerEndpointScheme::try_from_name(unsupported);
///
/// // Assert
/// assert_eq!(spellings, vec!["http", "udp"]);
/// assert_eq!(ports, vec![Some(80), None]);
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     refused,
///     Err(TrackerDiscoverySettingsRefusal::UnknownTrackerScheme {
///         scheme: unsupported.to_owned(),
///     })
/// );
/// # Ok::<(), TrackerDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerEndpointScheme {
    /// Unencrypted HTTP tracker announce transport (`"http"`, default port `80`).
    Http,
    /// BEP-15 UDP tracker announce transport (`"udp"`, explicit port required).
    Udp,
}

/// Closed setting-field identifier typing JSON keys and `InvalidFieldType` refusals without raw prose text.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: TrackerDiscoverySettingField::name maps all ten closed fields to canonical snake-case spellings and try_from_name/TryFrom<&str> round-trip known fields while refusing unknown keys.
/// // Arrange: TrackerDiscoverySettingField::ALL and an unknown key spelling "tracker_secret".
/// // Act: map ALL via name(), round-trip every spelling through TryFrom<&str>, and reject "tracker_secret".
/// // Assert: all ten fields round-trip identically and "tracker_secret" returns UnknownSettingKey.
/// use adapter_discovery_tracker::settings::{
///     TrackerDiscoverySettingField, TrackerDiscoverySettingsRefusal,
/// };
///
/// // Arrange
/// let all = TrackerDiscoverySettingField::ALL;
/// let unknown = "tracker_secret";
///
/// // Act
/// let spellings: Vec<&'static str> = all
///     .into_iter()
///     .map(TrackerDiscoverySettingField::name)
///     .collect();
/// let round_tripped: Result<Vec<TrackerDiscoverySettingField>, TrackerDiscoverySettingsRefusal> =
///     spellings
///         .iter()
///         .map(|spelling| TrackerDiscoverySettingField::try_from(*spelling))
///         .collect();
/// let refused = TrackerDiscoverySettingField::try_from_name(unknown);
///
/// // Assert
/// assert_eq!(spellings.len(), 10);
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     refused,
///     Err(TrackerDiscoverySettingsRefusal::UnknownSettingKey {
///         key: unknown.to_owned(),
///     })
/// );
/// # Ok::<(), TrackerDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerDiscoverySettingField {
    /// Optional schema version string (`"schema_version"`).
    SchemaVersion,
    /// Optional non-empty bounded `http://` or `udp://` tracker endpoint URL array (`"tracker_urls"`).
    TrackerUrls,
    /// Optional simultaneous outbound tracker announce fan-out (`"announce_fan_out"`).
    AnnounceFanOut,
    /// Optional HTTP tracker response body ceiling in bytes (`"max_http_response_bytes"`).
    MaxHttpResponseBytes,
    /// Optional BEP-15 UDP tracker datagram receive buffer ceiling in bytes (`"max_udp_datagram_bytes"`).
    MaxUdpDatagramBytes,
    /// Optional per-query candidate peer limit (`"max_candidates_per_query"`).
    MaxCandidatesPerQuery,
    /// Optional per-query call deadline in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Optional exponential retry initial backoff delay in milliseconds (`"retry_initial_backoff_millis"`).
    RetryInitialBackoffMillis,
    /// Optional exponential retry backoff ceiling in milliseconds (`"retry_backoff_ceiling_millis"`).
    RetryBackoffCeilingMillis,
    /// Optional maximum retry attempt count (`"max_retry_attempts"`).
    MaxRetryAttempts,
}

/// Validated HTTP or UDP tracker endpoint URL value object (`http://...` or `udp://...`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-02@v3, BRANCH-TRACKER-URL-ADMIT-VALID, BRANCH-TRACKER-URL-REFUSE-UNSUPPORTED-SCHEME, BRANCH-TRACKER-URL-REFUSE-INVALID
/// // Contract: TrackerEndpointUrl::try_from_url admits valid http:// (defaulting omitted port to 80 and path to /announce) and udp:// URLs, refuses https:// with UnsupportedTrackerScheme, and refuses malformed URLs with InvalidTrackerUrl.
/// // Arrange: an omitted-port HTTP URL, a UDP URL with explicit port, an HTTPS URL, and a UDP URL missing a port.
/// // Act: parse all four via TrackerEndpointUrl::try_from_url.
/// // Assert: valid URLs normalize scheme/host/port/path and canonical_url(), https:// returns UnsupportedTrackerScheme, and portless udp:// returns InvalidTrackerUrl.
/// use adapter_discovery_tracker::settings::{
///     TrackerDiscoverySettingsRefusal, TrackerEndpointScheme, TrackerEndpointUrl,
/// };
///
/// // Arrange
/// let http_raw = "HTTP://Tracker.Example.COM";
/// let udp_raw = "udp://[2001:db8::1]:6969/announce";
/// let https_raw = "https://tracker.example.com/announce";
/// let portless_udp_raw = "udp://tracker.example.com/announce";
///
/// // Act
/// let http_url = TrackerEndpointUrl::try_from_url(http_raw, 0)?;
/// let udp_url = TrackerEndpointUrl::try_from_url(udp_raw, 1)?;
/// let https_err = TrackerEndpointUrl::try_from_url(https_raw, 2);
/// let portless_err = TrackerEndpointUrl::try_from_url(portless_udp_raw, 3);
///
/// // Assert
/// assert_eq!(http_url.scheme(), TrackerEndpointScheme::Http);
/// assert_eq!(http_url.host(), "tracker.example.com");
/// assert_eq!(http_url.port(), 80);
/// assert_eq!(http_url.path(), "/announce");
/// assert_eq!(http_url.canonical_url(), "http://tracker.example.com:80/announce");
/// assert_eq!(udp_url.scheme(), TrackerEndpointScheme::Udp);
/// assert_eq!(udp_url.host(), "2001:db8::1");
/// assert_eq!(udp_url.port(), 6969);
/// assert_eq!(udp_url.path(), "/announce");
/// assert_eq!(udp_url.canonical_url(), udp_raw);
/// assert_eq!(
///     https_err,
///     Err(TrackerDiscoverySettingsRefusal::UnsupportedTrackerScheme {
///         index: 2,
///         url: https_raw.to_owned(),
///         scheme: "https".to_owned(),
///     })
/// );
/// assert_eq!(
///     portless_err,
///     Err(TrackerDiscoverySettingsRefusal::InvalidTrackerUrl {
///         index: 3,
///         url: portless_udp_raw.to_owned(),
///     })
/// );
/// # Ok::<(), TrackerDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackerEndpointUrl {
    pub(super) scheme: TrackerEndpointScheme,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path: String,
}

/// Validated operational settings for `DiscoveryIdentifier::Tracker`, constructed exclusively via
/// [`TrackerDiscoverySettings::defaults`] or [`super::admit_tracker_discovery_settings`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TrackerDiscoverySettings {
    pub(super) schema_version: TrackerDiscoverySettingsSchemaVersion,
    pub(super) tracker_urls: Vec<TrackerEndpointUrl>,
    pub(super) announce_fan_out: u8,
    pub(super) max_http_response_bytes: u32,
    pub(super) max_udp_datagram_bytes: u16,
    pub(super) max_candidates_per_query: DiscoveryPerSourceCandidateLimit,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Fieldless collaborator slot for [`super::admit_tracker_discovery_settings`] because pure pre-fold admission calls zero injected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitTrackerDiscoverySettingsDeps {}

/// Fieldless caller-parameter slot for [`super::admit_tracker_discovery_settings`] because all bounds and defaults are statically declared constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitTrackerDiscoverySettingsParams {}

/// Two-arm return alias for [`super::admit_tracker_discovery_settings`].
pub type AdmitTrackerDiscoverySettingsReturn =
    Result<TrackerDiscoverySettings, TrackerDiscoverySettingsRefusal>;

/// Standalone four-slot validating function signature implemented by [`super::admit_tracker_discovery_settings`].
pub type AdmitTrackerDiscoverySettingsFn = fn(
    &AdmitTrackerDiscoverySettingsDeps,
    AdmitTrackerDiscoverySettingsParams,
    serde_json::Value,
) -> AdmitTrackerDiscoverySettingsReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal for [`super`],
/// separate from `DiscoveryError` and `TrackerDiscoveryError`, returning `None` from `std::error::Error::source`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-SETTINGS-NOT-OBJECT, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
/// // Contract: TrackerDiscoverySettingsRefusal formats non-empty secret-free Display diagnostics and returns None from std::error::Error::source.
/// // Arrange: DocumentNotObject and InvalidFieldType refusals.
/// // Act: format both via Display and inspect std::error::Error::source().
/// // Assert: both Display strings are non-empty and both report no inner error source.
/// use std::error::Error;
/// use adapter_discovery_tracker::settings::{
///     TrackerDiscoverySettingField, TrackerDiscoverySettingsRefusal,
/// };
///
/// // Arrange
/// let not_object = TrackerDiscoverySettingsRefusal::DocumentNotObject;
/// let invalid_type = TrackerDiscoverySettingsRefusal::InvalidFieldType {
///     field: TrackerDiscoverySettingField::AnnounceFanOut,
/// };
///
/// // Act
/// let not_object_msg = not_object.to_string();
/// let invalid_type_msg = invalid_type.to_string();
///
/// // Assert
/// assert!(!not_object_msg.is_empty());
/// assert!(!invalid_type_msg.is_empty());
/// assert!(not_object.source().is_none());
/// assert!(invalid_type.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrackerDiscoverySettingsRefusal {
    /// Serialized byte length of untrusted settings JSON exceeded [`MAX_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsSizeLimit {
        /// Actual serialized byte length of the rejected document.
        actual_bytes: usize,
        /// Inclusive maximum permitted serialized byte length ([`MAX_SETTINGS_DOCUMENT_BYTES`]).
        max_bytes: usize,
    },
    /// Top-level untrusted settings JSON payload was not a JSON object.
    DocumentNotObject,
    /// Top-level JSON object key count exceeded [`MAX_SETTINGS_DOCUMENT_KEYS`].
    TooManyDocumentKeys {
        /// Actual number of top-level keys in the rejected object.
        actual_keys: usize,
        /// Inclusive maximum permitted top-level key count ([`MAX_SETTINGS_DOCUMENT_KEYS`]).
        max_keys: usize,
    },
    /// Top-level JSON object contained a key outside `TrackerDiscoverySettingField::ALL`.
    UnknownSettingKey {
        /// Unrecognized configuration key spelling.
        key: String,
    },
    /// Present setting key held a JSON value of an invalid JSON type or oversized string length.
    InvalidFieldType {
        /// Closed identifier of the offending setting field.
        field: TrackerDiscoverySettingField,
    },
    /// `"schema_version"` held a bounded string outside `TrackerDiscoverySettingsSchemaVersion::ALL`.
    UnsupportedSchemaVersion {
        /// Unrecognized schema version string.
        version: String,
    },
    /// Boundary scheme token lay outside `TrackerEndpointScheme::ALL` (including `"https"`).
    UnknownTrackerScheme {
        /// Unrecognized tracker transport scheme string.
        scheme: String,
    },
    /// `"tracker_urls"` JSON array was empty.
    EmptyTrackerUrls,
    /// `"tracker_urls"` JSON array length exceeded [`MAX_TRACKER_ENDPOINTS`].
    TooManyTrackerUrls {
        /// Actual number of tracker URL entries supplied.
        actual_count: usize,
        /// Inclusive maximum allowed tracker URL entry count ([`MAX_TRACKER_ENDPOINTS`]).
        max_count: usize,
    },
    /// `"tracker_urls"` element at `index` used an unsupported transport scheme (such as `"https"` or `"wss"`).
    UnsupportedTrackerScheme {
        /// Zero-based index of the first offending tracker URL entry.
        index: usize,
        /// Rejected tracker URL string.
        url: String,
        /// Lowercased unsupported scheme token.
        scheme: String,
    },
    /// `"tracker_urls"` element at `index` failed bounded manual ASCII tracker URL validation.
    InvalidTrackerUrl {
        /// Zero-based index of the first offending tracker URL entry.
        index: usize,
        /// Rejected tracker URL string.
        url: String,
    },
    /// `"announce_fan_out"` fell outside `MIN_ANNOUNCE_FAN_OUT..=MAX_ANNOUNCE_FAN_OUT`.
    AnnounceFanOutOutOfBounds {
        /// Rejected unsigned integer value.
        actual: u64,
        /// Inclusive minimum permitted value ([`MIN_ANNOUNCE_FAN_OUT`]).
        min: u8,
        /// Inclusive maximum permitted value ([`MAX_ANNOUNCE_FAN_OUT`]).
        max: u8,
    },
    /// `"max_http_response_bytes"` fell outside `MIN_MAX_HTTP_RESPONSE_BYTES..=MAX_MAX_HTTP_RESPONSE_BYTES`.
    MaxHttpResponseBytesOutOfBounds {
        /// Rejected unsigned integer HTTP response ceiling value.
        actual: u64,
        /// Inclusive minimum permitted HTTP response ceiling ([`MIN_MAX_HTTP_RESPONSE_BYTES`]).
        min: u32,
        /// Inclusive maximum permitted HTTP response ceiling ([`MAX_MAX_HTTP_RESPONSE_BYTES`]).
        max: u32,
    },
    /// `"max_udp_datagram_bytes"` fell outside `MIN_MAX_UDP_DATAGRAM_BYTES..=MAX_MAX_UDP_DATAGRAM_BYTES`.
    MaxUdpDatagramBytesOutOfBounds {
        /// Rejected unsigned integer datagram size value.
        actual: u64,
        /// Inclusive minimum permitted datagram size ([`MIN_MAX_UDP_DATAGRAM_BYTES`]).
        min: u16,
        /// Inclusive maximum permitted datagram size ([`MAX_MAX_UDP_DATAGRAM_BYTES`]).
        max: u16,
    },
    /// `"max_candidates_per_query"` fell outside `MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT`.
    MaxCandidatesPerQueryOutOfBounds {
        /// Rejected unsigned integer value.
        actual: u64,
        /// Inclusive minimum permitted value ([`MIN_CANDIDATES_PER_SOURCE_LIMIT`]).
        min: usize,
        /// Inclusive maximum permitted value ([`MAX_CANDIDATES_PER_SOURCE_LIMIT`]).
        max: usize,
    },
    /// `"call_deadline_millis"` fell outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Rejected unsigned integer deadline value in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted deadline ([`MIN_CALL_DEADLINE_MILLIS`]).
        min_millis: u64,
        /// Inclusive maximum permitted deadline ([`MAX_CALL_DEADLINE_MILLIS`]).
        max_millis: u64,
    },
    /// `"retry_initial_backoff_millis"` fell outside `MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS`.
    RetryInitialBackoffOutOfBounds {
        /// Rejected unsigned integer initial backoff value in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted initial backoff ([`MIN_RETRY_INITIAL_BACKOFF_MILLIS`]).
        min_millis: u64,
        /// Inclusive maximum permitted initial backoff ([`MAX_RETRY_INITIAL_BACKOFF_MILLIS`]).
        max_millis: u64,
    },
    /// `"retry_backoff_ceiling_millis"` fell outside `MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS`.
    RetryBackoffCeilingOutOfBounds {
        /// Rejected unsigned integer backoff ceiling value in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted backoff ceiling ([`MIN_RETRY_BACKOFF_CEILING_MILLIS`]).
        min_millis: u64,
        /// Inclusive maximum permitted backoff ceiling ([`MAX_RETRY_BACKOFF_CEILING_MILLIS`]).
        max_millis: u64,
    },
    /// `"retry_backoff_ceiling_millis"` was strictly less than `"retry_initial_backoff_millis"`.
    BackoffCeilingBelowInitialDelay {
        /// Admitted initial retry backoff in milliseconds.
        initial_millis: u64,
        /// Rejected retry backoff ceiling in milliseconds.
        ceiling_millis: u64,
    },
    /// `"max_retry_attempts"` fell outside `MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS`.
    MaxRetryAttemptsOutOfBounds {
        /// Rejected unsigned integer retry attempt count.
        actual: u64,
        /// Inclusive minimum permitted retry attempt count ([`MIN_MAX_RETRY_ATTEMPTS`]).
        min: u8,
        /// Inclusive maximum permitted retry attempt count ([`MAX_MAX_RETRY_ATTEMPTS`]).
        max: u8,
    },
}
