//! Declared intake, bootstrap, fan-out, concurrency, candidate-limit, UDP, deadline, and retry-backoff
//! bounds and defaults, closed setting identifiers, [`DhtBootstrapNode`] and [`DhtDiscoverySettings`]
//! value objects, [`DhtDiscoverySettingsRefusal`] error surface, and four-slot admission signature types
//! for [`super`].

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

/// Pre-admission serialized JSON byte ceiling (`8_192`, `8 KiB`) bounding memory and CPU work before object traversal (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 8_192_usize;

/// Pre-admission top-level JSON object key ceiling (`16`) bounding object traversal (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_KEYS: usize = 16_usize;

/// Pre-admission per-string UTF-8 byte ceiling (`255`) accommodating DNS hostnames with `:port` suffixes while rejecting oversized untrusted strings before decoding (`XA-01`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 255_usize;

/// Inclusive minimum mainline DHT bootstrap node count (`1`) ensuring a non-empty seed set (`SW-02@v3`).
pub const MIN_BOOTSTRAP_NODES: usize = 1_usize;

/// Inclusive maximum mainline DHT bootstrap node count (`16`) bounding bootstrap fan-out amplification (`SW-02@v3`).
pub const MAX_BOOTSTRAP_NODES: usize = 16_usize;

/// Shipped default mainline DHT bootstrap endpoints applied when `"bootstrap_nodes"` is omitted (`SW-02@v3`).
pub const DEFAULT_BOOTSTRAP_ENDPOINTS: [&str; 2] =
    ["router.bittorrent.com:6881", "dht.transmissionbt.com:6881"];

/// Inclusive minimum per-step Kademlia query fan-out (`1`) (`SW-02@v3`).
pub const MIN_QUERY_FAN_OUT: u8 = 1_u8;

/// Inclusive maximum per-step Kademlia query fan-out (`16`) bounding per-step UDP fan-out (`SW-02@v3`).
pub const MAX_QUERY_FAN_OUT: u8 = 16_u8;

/// Shipped default Kademlia `alpha` query fan-out (`3`) applied when `"query_fan_out"` is omitted (`SW-02@v3`).
pub const DEFAULT_QUERY_FAN_OUT: u8 = 3_u8;

/// Inclusive minimum concurrent active DHT lookup ceiling (`1`) (`SW-02@v3`).
pub const MIN_MAX_CONCURRENT_LOOKUPS: u8 = 1_u8;

/// Inclusive maximum concurrent active DHT lookup ceiling (`32`) bounding simultaneous lookups over one local UDP socket (`SW-02@v3`).
pub const MAX_MAX_CONCURRENT_LOOKUPS: u8 = 32_u8;

/// Shipped default concurrent active DHT lookup ceiling (`4`) applied when `"max_concurrent_lookups"` is omitted (`SW-02@v3`).
pub const DEFAULT_MAX_CONCURRENT_LOOKUPS: u8 = 4_u8;

/// Shipped default per-query candidate peer ceiling (`64`, within `1..=256`) applied when `"max_candidates_per_query"` is omitted (`SW-02@v3`).
pub const DEFAULT_MAX_CANDIDATES_PER_QUERY: usize = 64_usize;

/// Shipped default UDP bind port (`0`, OS-assigned ephemeral UDP port) applied when `"udp_bind_port"` is omitted (`SW-02@v3`).
pub const DEFAULT_UDP_BIND_PORT: u16 = 0_u16;

/// Inclusive minimum explicit non-ephemeral UDP bind port (`1_024`) refusing privileged ports `1..=1_023` (`SW-02@v3`).
pub const MIN_EXPLICIT_UDP_BIND_PORT: u16 = 1_024_u16;

/// Inclusive maximum UDP bind port (`65_535`) (`SW-02@v3`).
pub const MAX_UDP_BIND_PORT: u16 = 65_535_u16;

/// Inclusive minimum KRPC UDP datagram receive buffer size in bytes (`512`) (`SW-02@v3`).
pub const MIN_UDP_DATAGRAM_BYTES: u16 = 512_u16;

/// Inclusive maximum KRPC UDP datagram receive buffer size in bytes (`4_096`) bounding per-packet receive buffers against amplification (`SW-02@v3`).
pub const MAX_UDP_DATAGRAM_BYTES: u16 = 4_096_u16;

/// Shipped default KRPC UDP datagram receive buffer size in bytes (`1_500`, standard Ethernet MTU) applied when `"max_udp_datagram_bytes"` is omitted (`SW-02@v3`).
pub const DEFAULT_MAX_UDP_DATAGRAM_BYTES: u16 = 1_500_u16;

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

/// Inclusive minimum retry attempt count (`0`, allowing single-shot discovery) (`XA-10@v3`).
pub const MIN_MAX_RETRY_ATTEMPTS: u8 = 0_u8;

/// Inclusive maximum retry attempt count (`8`) bounding exponential retry loops (`XA-10@v3`).
pub const MAX_MAX_RETRY_ATTEMPTS: u8 = 8_u8;

/// Shipped default retry attempt count (`3`) applied when `"max_retry_attempts"` is omitted (`XA-10@v3`).
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3_u8;

const _: () = assert!(
    DEFAULT_BOOTSTRAP_ENDPOINTS.len() >= MIN_BOOTSTRAP_NODES
        && DEFAULT_BOOTSTRAP_ENDPOINTS.len() <= MAX_BOOTSTRAP_NODES
);
const _: () = assert!(
    DEFAULT_QUERY_FAN_OUT >= MIN_QUERY_FAN_OUT && DEFAULT_QUERY_FAN_OUT <= MAX_QUERY_FAN_OUT
);
const _: () = assert!(
    DEFAULT_MAX_CONCURRENT_LOOKUPS >= MIN_MAX_CONCURRENT_LOOKUPS
        && DEFAULT_MAX_CONCURRENT_LOOKUPS <= MAX_MAX_CONCURRENT_LOOKUPS
);
const _: () = assert!(
    DEFAULT_MAX_CANDIDATES_PER_QUERY >= MIN_CANDIDATES_PER_SOURCE_LIMIT
        && DEFAULT_MAX_CANDIDATES_PER_QUERY <= MAX_CANDIDATES_PER_SOURCE_LIMIT
);
const _: () = assert!(DEFAULT_UDP_BIND_PORT == 0 && MIN_EXPLICIT_UDP_BIND_PORT < MAX_UDP_BIND_PORT);
const _: () = assert!(
    DEFAULT_MAX_UDP_DATAGRAM_BYTES >= MIN_UDP_DATAGRAM_BYTES
        && DEFAULT_MAX_UDP_DATAGRAM_BYTES <= MAX_UDP_DATAGRAM_BYTES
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

/// Closed schema version identifier for `adapter-discovery-dht` JSON settings documents.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: DhtDiscoverySettingsSchemaVersion::name maps every closed variant to its canonical spelling and try_from_name/TryFrom<&str> round-trip known versions while refusing unknown versions.
/// // Arrange: DhtDiscoverySettingsSchemaVersion::V1 and an unknown version string "v2".
/// // Act: project name(), admit "v1" via try_from_name and TryFrom::try_from, and reject "v2".
/// // Assert: "v1" round-trips to V1 and "v2" returns UnsupportedSchemaVersion.
/// use adapter_discovery_dht::settings::{
///     DhtDiscoverySettingsRefusal, DhtDiscoverySettingsSchemaVersion,
/// };
///
/// // Arrange
/// let version = DhtDiscoverySettingsSchemaVersion::V1;
/// let unknown = "v2";
///
/// // Act
/// let spelling = version.name();
/// let by_method = DhtDiscoverySettingsSchemaVersion::try_from_name(spelling)?;
/// let by_trait = DhtDiscoverySettingsSchemaVersion::try_from(spelling)?;
/// let refused = DhtDiscoverySettingsSchemaVersion::try_from_name(unknown);
///
/// // Assert
/// assert_eq!(spelling, "v1");
/// assert_eq!(by_method, DhtDiscoverySettingsSchemaVersion::V1);
/// assert_eq!(by_trait, DhtDiscoverySettingsSchemaVersion::V1);
/// assert_eq!(
///     refused,
///     Err(DhtDiscoverySettingsRefusal::UnsupportedSchemaVersion {
///         version: unknown.to_owned(),
///     })
/// );
/// # Ok::<(), DhtDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtDiscoverySettingsSchemaVersion {
    /// Initial schema version (`"v1"`).
    V1,
}

/// Closed local UDP socket bind-scope identifier for `adapter-discovery-dht`.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: DhtUdpBindScope::name maps all three variants to canonical snake-case spellings and try_from_name/TryFrom<&str> round-trip known scopes while refusing unknown spellings.
/// // Arrange: DhtUdpBindScope::ALL and an unrecognized scope spelling "any_interface".
/// // Act: map ALL via name(), round-trip every spelling through TryFrom<&str>, and reject "any_interface".
/// // Assert: canonical spellings match and "any_interface" returns UnknownUdpBindScope.
/// use adapter_discovery_dht::settings::{DhtDiscoverySettingsRefusal, DhtUdpBindScope};
///
/// // Arrange
/// let all = DhtUdpBindScope::ALL;
/// let unknown = "any_interface";
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(DhtUdpBindScope::name).collect();
/// let round_tripped: Result<Vec<DhtUdpBindScope>, DhtDiscoverySettingsRefusal> = spellings
///     .iter()
///     .map(|spelling| DhtUdpBindScope::try_from(*spelling))
///     .collect();
/// let refused = DhtUdpBindScope::try_from_name(unknown);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     vec!["loopback_only", "ipv4_unspecified", "dual_stack_unspecified"]
/// );
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     refused,
///     Err(DhtDiscoverySettingsRefusal::UnknownUdpBindScope {
///         scope: unknown.to_owned(),
///     })
/// );
/// # Ok::<(), DhtDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtUdpBindScope {
    /// Bind exclusively to the local loopback interface (`"loopback_only"`).
    LoopbackOnly,
    /// Bind to the unprivileged IPv4 unspecified address (`"ipv4_unspecified"`, default).
    Ipv4Unspecified,
    /// Bind to the unprivileged dual-stack unspecified address (`"dual_stack_unspecified"`).
    DualStackUnspecified,
}

/// Closed setting-field identifier typing JSON keys and `InvalidFieldType` refusals without raw prose text.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: DhtDiscoverySettingField::name maps all twelve closed fields to canonical snake-case spellings and try_from_name/TryFrom<&str> round-trip known fields while refusing unknown keys.
/// // Arrange: DhtDiscoverySettingField::ALL and an unknown key spelling "dht_secret".
/// // Act: map ALL via name(), round-trip every spelling through TryFrom<&str>, and reject "dht_secret".
/// // Assert: all twelve fields round-trip identically and "dht_secret" returns UnknownSettingKey.
/// use adapter_discovery_dht::settings::{DhtDiscoverySettingField, DhtDiscoverySettingsRefusal};
///
/// // Arrange
/// let all = DhtDiscoverySettingField::ALL;
/// let unknown = "dht_secret";
///
/// // Act
/// let spellings: Vec<&'static str> = all
///     .into_iter()
///     .map(DhtDiscoverySettingField::name)
///     .collect();
/// let round_tripped: Result<Vec<DhtDiscoverySettingField>, DhtDiscoverySettingsRefusal> =
///     spellings
///         .iter()
///         .map(|spelling| DhtDiscoverySettingField::try_from(*spelling))
///         .collect();
/// let refused = DhtDiscoverySettingField::try_from_name(unknown);
///
/// // Assert
/// assert_eq!(spellings.len(), 12);
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     refused,
///     Err(DhtDiscoverySettingsRefusal::UnknownSettingKey {
///         key: unknown.to_owned(),
///     })
/// );
/// # Ok::<(), DhtDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtDiscoverySettingField {
    /// Optional schema version string (`"schema_version"`).
    SchemaVersion,
    /// Optional non-empty bounded bootstrap endpoint string array (`"bootstrap_nodes"`).
    BootstrapNodes,
    /// Optional Kademlia query fan-out integer (`"query_fan_out"`).
    QueryFanOut,
    /// Optional concurrent active DHT lookup ceiling (`"max_concurrent_lookups"`).
    MaxConcurrentLookups,
    /// Optional per-query candidate peer limit (`"max_candidates_per_query"`).
    MaxCandidatesPerQuery,
    /// Optional local UDP socket bind-scope string (`"udp_bind_scope"`).
    UdpBindScope,
    /// Optional local UDP socket bind port (`"udp_bind_port"`).
    UdpBindPort,
    /// Optional KRPC UDP datagram receive buffer ceiling in bytes (`"max_udp_datagram_bytes"`).
    MaxUdpDatagramBytes,
    /// Optional per-query call deadline in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Optional exponential retry initial backoff delay in milliseconds (`"retry_initial_backoff_millis"`).
    RetryInitialBackoffMillis,
    /// Optional exponential retry backoff ceiling in milliseconds (`"retry_backoff_ceiling_millis"`).
    RetryBackoffCeilingMillis,
    /// Optional maximum retry attempt count (`"max_retry_attempts"`).
    MaxRetryAttempts,
}

/// Validated mainline DHT bootstrap endpoint value object (`host:port` or `[ipv6]:port`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-02@v3, BRANCH-BOOTSTRAP-NODE-ADMIT-VALID, BRANCH-BOOTSTRAP-NODE-REFUSE-INVALID
/// // Contract: DhtBootstrapNode::try_from_endpoint admits valid hostname:port and [ipv6]:port endpoints with nonzero ports and refuses malformed endpoints with InvalidBootstrapEndpoint.
/// // Arrange: a hostname endpoint, a bracketed IPv6 endpoint, and a zero-port endpoint.
/// // Act: parse all three through DhtBootstrapNode::try_from_endpoint and project host(), port(), and endpoint().
/// // Assert: valid endpoints preserve host/port and round-trip endpoint(), while port 0 returns InvalidBootstrapEndpoint.
/// use adapter_discovery_dht::settings::{DhtBootstrapNode, DhtDiscoverySettingsRefusal};
///
/// // Arrange
/// let dns_raw = "router.bittorrent.com:6881";
/// let ipv6_raw = "[2001:db8::1]:6881";
/// let zero_port_raw = "router.bittorrent.com:0";
///
/// // Act
/// let dns_node = DhtBootstrapNode::try_from_endpoint(dns_raw, 0)?;
/// let ipv6_node = DhtBootstrapNode::try_from_endpoint(ipv6_raw, 1)?;
/// let zero_port_err = DhtBootstrapNode::try_from_endpoint(zero_port_raw, 2);
///
/// // Assert
/// assert_eq!(dns_node.host(), "router.bittorrent.com");
/// assert_eq!(dns_node.port(), 6881);
/// assert_eq!(dns_node.endpoint(), dns_raw);
/// assert_eq!(ipv6_node.host(), "2001:db8::1");
/// assert_eq!(ipv6_node.port(), 6881);
/// assert_eq!(ipv6_node.endpoint(), ipv6_raw);
/// assert_eq!(
///     zero_port_err,
///     Err(DhtDiscoverySettingsRefusal::InvalidBootstrapEndpoint {
///         index: 2,
///         endpoint: zero_port_raw.to_owned(),
///     })
/// );
/// # Ok::<(), DhtDiscoverySettingsRefusal>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DhtBootstrapNode {
    pub(super) host: String,
    pub(super) port: u16,
}

/// Validated operational settings for `DiscoveryIdentifier::Dht`, constructed exclusively via
/// [`DhtDiscoverySettings::defaults`] or [`super::admit_dht_discovery_settings`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DhtDiscoverySettings {
    pub(super) schema_version: DhtDiscoverySettingsSchemaVersion,
    pub(super) bootstrap_nodes: Vec<DhtBootstrapNode>,
    pub(super) query_fan_out: u8,
    pub(super) max_concurrent_lookups: u8,
    pub(super) max_candidates_per_query: DiscoveryPerSourceCandidateLimit,
    pub(super) udp_bind_scope: DhtUdpBindScope,
    pub(super) udp_bind_port: u16,
    pub(super) max_udp_datagram_bytes: u16,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Fieldless collaborator slot for [`super::admit_dht_discovery_settings`] because pure pre-fold admission calls zero injected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitDhtDiscoverySettingsDeps {}

/// Fieldless caller-parameter slot for [`super::admit_dht_discovery_settings`] because all bounds and defaults are statically declared constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitDhtDiscoverySettingsParams {}

/// Two-arm return alias for [`super::admit_dht_discovery_settings`].
pub type AdmitDhtDiscoverySettingsReturn =
    Result<DhtDiscoverySettings, DhtDiscoverySettingsRefusal>;

/// Standalone four-slot validating function signature implemented by [`super::admit_dht_discovery_settings`].
pub type AdmitDhtDiscoverySettingsFn = fn(
    &AdmitDhtDiscoverySettingsDeps,
    AdmitDhtDiscoverySettingsParams,
    serde_json::Value,
) -> AdmitDhtDiscoverySettingsReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal for [`super`],
/// separate from `DiscoveryError` and `DhtDiscoveryError`, returning `None` from `std::error::Error::source`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-SETTINGS-NOT-OBJECT, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
/// // Contract: DhtDiscoverySettingsRefusal formats non-empty secret-free Display diagnostics and returns None from std::error::Error::source.
/// // Arrange: DocumentNotObject and InvalidFieldType refusals.
/// // Act: format both via Display and inspect std::error::Error::source().
/// // Assert: both Display strings are non-empty and both report no inner error source.
/// use std::error::Error;
/// use adapter_discovery_dht::settings::{DhtDiscoverySettingField, DhtDiscoverySettingsRefusal};
///
/// // Arrange
/// let not_object = DhtDiscoverySettingsRefusal::DocumentNotObject;
/// let invalid_type = DhtDiscoverySettingsRefusal::InvalidFieldType {
///     field: DhtDiscoverySettingField::QueryFanOut,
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
pub enum DhtDiscoverySettingsRefusal {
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
    /// Top-level JSON object contained a key outside `DhtDiscoverySettingField::ALL`.
    UnknownSettingKey {
        /// Unrecognized configuration key spelling.
        key: String,
    },
    /// Present setting key held a JSON value of an invalid JSON type or oversized string length.
    InvalidFieldType {
        /// Closed identifier of the offending setting field.
        field: DhtDiscoverySettingField,
    },
    /// `"schema_version"` held a bounded string outside `DhtDiscoverySettingsSchemaVersion::ALL`.
    UnsupportedSchemaVersion {
        /// Unrecognized schema version string.
        version: String,
    },
    /// `"udp_bind_scope"` held a bounded string outside `DhtUdpBindScope::ALL`.
    UnknownUdpBindScope {
        /// Unrecognized UDP bind-scope string.
        scope: String,
    },
    /// `"bootstrap_nodes"` JSON array was empty.
    EmptyBootstrapNodes,
    /// `"bootstrap_nodes"` JSON array length exceeded [`MAX_BOOTSTRAP_NODES`].
    TooManyBootstrapNodes {
        /// Actual number of bootstrap entries supplied.
        actual_count: usize,
        /// Inclusive maximum allowed bootstrap entry count ([`MAX_BOOTSTRAP_NODES`]).
        max_count: usize,
    },
    /// `"bootstrap_nodes"` element at `index` failed `host:port` / `[ipv6]:port` validation.
    InvalidBootstrapEndpoint {
        /// Zero-based index of the first offending bootstrap entry.
        index: usize,
        /// Rejected endpoint string.
        endpoint: String,
    },
    /// `"query_fan_out"` fell outside `MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT`.
    QueryFanOutOutOfBounds {
        /// Rejected unsigned integer value.
        actual: u64,
        /// Inclusive minimum permitted value ([`MIN_QUERY_FAN_OUT`]).
        min: u8,
        /// Inclusive maximum permitted value ([`MAX_QUERY_FAN_OUT`]).
        max: u8,
    },
    /// `"max_concurrent_lookups"` fell outside `MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS`.
    MaxConcurrentLookupsOutOfBounds {
        /// Rejected unsigned integer value.
        actual: u64,
        /// Inclusive minimum permitted value ([`MIN_MAX_CONCURRENT_LOOKUPS`]).
        min: u8,
        /// Inclusive maximum permitted value ([`MAX_MAX_CONCURRENT_LOOKUPS`]).
        max: u8,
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
    /// `"udp_bind_port"` was nonzero and fell outside `MIN_EXPLICIT_UDP_BIND_PORT..=MAX_UDP_BIND_PORT`.
    UdpBindPortOutOfBounds {
        /// Rejected unsigned integer port value.
        actual: u64,
        /// Inclusive minimum permitted explicit port ([`MIN_EXPLICIT_UDP_BIND_PORT`]).
        min_explicit: u16,
        /// Inclusive maximum permitted port ([`MAX_UDP_BIND_PORT`]).
        max: u16,
    },
    /// `"max_udp_datagram_bytes"` fell outside `MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES`.
    MaxUdpDatagramBytesOutOfBounds {
        /// Rejected unsigned integer datagram size value.
        actual: u64,
        /// Inclusive minimum permitted datagram size ([`MIN_UDP_DATAGRAM_BYTES`]).
        min: u16,
        /// Inclusive maximum permitted datagram size ([`MAX_UDP_DATAGRAM_BYTES`]).
        max: u16,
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
