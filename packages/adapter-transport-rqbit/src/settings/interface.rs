//! Public constants, closed identifiers, listen-port policy, validated settings product,
//! admission return aliases, and secret-free configuration-refusal error surface for [`super`].

use protocol_products::swarm_locators::{SwarmLocatorKind, SwarmLocatorsError};
use transport_port::declaration::{TransportDeclarationError, TransportHolderScope};

/// Maximum raw UTF-8 JSON byte length admitted ahead of `serde_json::from_slice` (`8_192`, `8 KiB`).
pub const MAX_SETTINGS_RAW_JSON_BYTES: usize = 8_192;

/// Maximum nesting depth across JSON objects and arrays in an untrusted settings document (`8`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 8;

/// Maximum total JSON values visited across an untrusted settings document (`128`).
pub const MAX_SETTINGS_JSON_NODE_COUNT: usize = 128;

/// Maximum UTF-8 byte length of any single JSON object key or string value (`128`).
pub const MAX_SETTINGS_JSON_STRING_BYTES: usize = 128;

/// Maximum element count of any JSON array in an untrusted settings document (`16`).
pub const MAX_SETTINGS_JSON_ARRAY_LEN: usize = 16;

/// Declared default schema version applied when `"schema_version"` is omitted (`RqbitSettingsSchemaVersion::V1`).
pub const DEFAULT_SETTINGS_SCHEMA_VERSION: RqbitSettingsSchemaVersion =
    RqbitSettingsSchemaVersion::V1;

/// Minimum admitted non-privileged fixed listen port (`1_024`, excluding wildcard `0` and privileged `1..=1_023`).
pub const MIN_FIXED_LISTEN_PORT: u16 = 1_024;

/// Maximum admitted fixed listen port (`65_535`).
pub const MAX_FIXED_LISTEN_PORT: u16 = 65_535;

/// Declared default UPnP/NAT port-mapping toggle applied when `"enable_upnp_port_mapping"` is omitted (`true`).
pub const DEFAULT_ENABLE_UPNP_PORT_MAPPING: bool = true;

/// Minimum admitted peer connections per swarm object (`1`).
pub const MIN_PEER_CONNECTIONS_PER_OBJECT: u16 = 1;

/// Maximum admitted peer connections per swarm object (`256`, matching `MAX_TRANSPORT_CANDIDATE_PEERS`).
pub const MAX_PEER_CONNECTIONS_PER_OBJECT: u16 = 256;

/// Declared default peer connections per swarm object (`32`).
pub const DEFAULT_PEER_CONNECTIONS_PER_OBJECT: u16 = 32;

/// Minimum admitted total peer connections across the transport adapter (`1`).
pub const MIN_TOTAL_PEER_CONNECTIONS: u16 = 1;

/// Maximum admitted total peer connections across the transport adapter (`1_024`).
pub const MAX_TOTAL_PEER_CONNECTIONS: u16 = 1_024;

/// Declared default total peer connections across the transport adapter (`128`).
pub const DEFAULT_TOTAL_PEER_CONNECTIONS: u16 = 128;

/// Declared default peer transport encryption policy (`PeerEncryptionPolicy::Required`).
pub const DEFAULT_PEER_ENCRYPTION_POLICY: PeerEncryptionPolicy = PeerEncryptionPolicy::Required;

/// Minimum admitted process-boundary call deadline in milliseconds (`1_000`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 1_000;

/// Maximum admitted process-boundary call deadline in milliseconds (`300_000`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 300_000;

/// Declared default process-boundary call deadline in milliseconds (`30_000`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Minimum admitted initial exponential-backoff delay in milliseconds (`50`).
pub const MIN_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 50;

/// Maximum admitted initial exponential-backoff delay in milliseconds (`30_000`).
pub const MAX_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 30_000;

/// Declared default initial exponential-backoff delay in milliseconds (`250`).
pub const DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 250;

/// Minimum admitted exponential-backoff ceiling in milliseconds (`100`).
pub const MIN_RETRY_BACKOFF_CEILING_MILLIS: u64 = 100;

/// Maximum admitted exponential-backoff ceiling in milliseconds (`60_000`).
pub const MAX_RETRY_BACKOFF_CEILING_MILLIS: u64 = 60_000;

/// Declared default exponential-backoff ceiling in milliseconds (`10_000`).
pub const DEFAULT_RETRY_BACKOFF_CEILING_MILLIS: u64 = 10_000;

/// Minimum admitted bounded retry attempt count (`0`).
pub const MIN_RETRY_ATTEMPTS: u8 = 0;

/// Maximum admitted bounded retry attempt count (`16`).
pub const MAX_RETRY_ATTEMPTS: u8 = 16;

/// Declared default bounded retry attempt count (`4`).
pub const DEFAULT_RETRY_ATTEMPTS: u8 = 4;

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-spelling and unknown-wire-code refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-WIRE-CODE, BRANCH-SETTINGS-IDENTIFIER-ADMIT-NAME, BRANCH-SETTINGS-IDENTIFIER-ADMIT-WIRE-CODE, BRANCH-SETTINGS-CLOSED-SET-ORDER
/// // Contract: RqbitSettingsDomain projects distinct canonical spellings and nonzero wire codes in strictly ascending ALL order that round-trip admission.
/// // Arrange: RqbitSettingsDomain::ALL variants.
/// // Act: project name and wire_code and admit back through try_from_name and try_from_wire_code.
/// // Assert: every variant round-trips cleanly and wire codes ascend strictly from 1..=5.
/// use adapter_transport_rqbit::settings::{RqbitSettingsDomain, RqbitTransportSettingsError};
///
/// // Arrange
/// let all = RqbitSettingsDomain::ALL;
///
/// // Act
/// let admitted_first = RqbitSettingsDomain::try_from_name(all[0].name())?;
/// let admitted_last = RqbitSettingsDomain::try_from_wire_code(all[4].wire_code())?;
///
/// // Assert
/// assert_eq!(all.len(), 5);
/// assert_eq!(admitted_first, RqbitSettingsDomain::Domain);
/// assert_eq!(admitted_last, RqbitSettingsDomain::PeerEncryptionPolicy);
/// assert!(all[0] < all[4]);
/// assert_eq!(all[0].wire_code(), 1_u8);
/// assert_eq!(all[4].wire_code(), 5_u8);
/// # Ok::<(), RqbitTransportSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitSettingsDomain {
    /// Closed [`RqbitSettingsDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`RqbitSettingsSchemaVersion`] domain (`"schema_version"`, wire code `2`).
    SchemaVersion,
    /// Closed [`RqbitSettingField`] domain (`"setting_field"`, wire code `3`).
    SettingField,
    /// Closed [`ListenInterfaceScope`] domain (`"listen_interface_scope"`, wire code `4`).
    ListenInterfaceScope,
    /// Closed [`PeerEncryptionPolicy`] domain (`"peer_encryption_policy"`, wire code `5`).
    PeerEncryptionPolicy,
}

/// Two-arm boundary admission return type for [`RqbitSettingsDomain`].
pub type RqbitSettingsDomainAdmissionReturn =
    Result<RqbitSettingsDomain, RqbitTransportSettingsError>;

/// Closed additive JSON configuration document schema version admitted by [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitSettingsSchemaVersion {
    /// Version-1 `adapter-transport-rqbit` settings JSON schema (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`RqbitSettingsSchemaVersion`].
pub type RqbitSettingsSchemaVersionAdmissionReturn =
    Result<RqbitSettingsSchemaVersion, RqbitTransportSettingsError>;

/// Closed identifier naming every recognized JSON settings key in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RqbitSettingField {
    /// Root `"schema_version"` key (wire code `1`).
    SchemaVersion,
    /// Root `"holder_scope"` key (wire code `2`).
    HolderScope,
    /// Nested `holder_scope."allowed_operations"` key (wire code `3`).
    AllowedOperations,
    /// Nested `holder_scope."allowed_object_kinds"` key (wire code `4`).
    AllowedObjectKinds,
    /// Nested `holder_scope."allowed_locator_kinds"` key (wire code `5`).
    AllowedLocatorKinds,
    /// Nested `holder_scope."allowed_peer_dial_policies"` key (wire code `6`).
    AllowedPeerDialPolicies,
    /// Root `"listen_interface"` key (wire code `7`).
    ListenInterface,
    /// Root `"listen_port"` key (wire code `8`).
    ListenPort,
    /// Root `"enable_upnp_port_mapping"` key (wire code `9`).
    EnableUpnpPortMapping,
    /// Root `"max_peer_connections_per_object"` key (wire code `10`).
    MaxPeerConnectionsPerObject,
    /// Root `"max_total_peer_connections"` key (wire code `11`).
    MaxTotalPeerConnections,
    /// Root `"peer_encryption_policy"` key (wire code `12`).
    PeerEncryptionPolicy,
    /// Root `"call_deadline_millis"` key (wire code `13`).
    CallDeadlineMillis,
    /// Root `"retry_initial_backoff_millis"` key (wire code `14`).
    RetryInitialBackoffMillis,
    /// Root `"retry_backoff_ceiling_millis"` key (wire code `15`).
    RetryBackoffCeilingMillis,
    /// Root `"max_retry_attempts"` key (wire code `16`).
    MaxRetryAttempts,
}

/// Two-arm boundary admission return type for [`RqbitSettingField`].
pub type RqbitSettingFieldAdmissionReturn = Result<RqbitSettingField, RqbitTransportSettingsError>;

/// Closed transport socket bind-interface scope selecting listen reachability without raw IP strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListenInterfaceScope {
    /// Bind all local network interfaces (`"all_interfaces"`, wire code `1`).
    AllInterfaces,
    /// Bind loopback interfaces exclusively (`"loopback_only"`, wire code `2`).
    LoopbackOnly,
    /// Bind unspecified IPv4 wildcard (`0.0.0.0`, `"unspecified_v4"`, wire code `3`).
    UnspecifiedV4,
    /// Bind unspecified IPv6 wildcard (`[::]`, `"unspecified_v6"`, wire code `4`).
    UnspecifiedV6,
}

/// Two-arm boundary admission return type for [`ListenInterfaceScope`].
pub type ListenInterfaceScopeAdmissionReturn =
    Result<ListenInterfaceScope, RqbitTransportSettingsError>;

/// Closed compatibility peer transport encryption policy with no unencrypted-only variant representable.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-REFUSE-NAME, BRANCH-SETTINGS-IDENTIFIER-REFUSE-WIRE-CODE
/// // Contract: PeerEncryptionPolicy refuses unrecognized spellings and zero/out-of-range wire codes fail-closed.
/// // Arrange: unrecognized spelling "disabled" and reserved wire code 0.
/// // Act: call PeerEncryptionPolicy::try_from_name and PeerEncryptionPolicy::try_from_wire_code.
/// // Assert: returns UnknownIdentifierName and UnknownWireCode under RqbitSettingsDomain::PeerEncryptionPolicy.
/// use adapter_transport_rqbit::settings::{
///     PeerEncryptionPolicy, RqbitSettingsDomain, RqbitTransportSettingsError,
/// };
///
/// // Arrange
/// let bad_name = "disabled";
/// let bad_code = 0_u8;
///
/// // Act
/// let name_result = PeerEncryptionPolicy::try_from_name(bad_name);
/// let code_result = PeerEncryptionPolicy::try_from_wire_code(bad_code);
///
/// // Assert
/// assert_eq!(
///     name_result,
///     Err(RqbitTransportSettingsError::UnknownIdentifierName {
///         domain: RqbitSettingsDomain::PeerEncryptionPolicy,
///         unrecognized_name: String::from("disabled"),
///     })
/// );
/// assert_eq!(
///     code_result,
///     Err(RqbitTransportSettingsError::UnknownWireCode {
///         domain: RqbitSettingsDomain::PeerEncryptionPolicy,
///         wire_code: 0_u8,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerEncryptionPolicy {
    /// Require encrypted peer transport connections (`"required"`, wire code `1`).
    Required,
    /// Prefer encrypted peer transport connections with compatibility negotiation (`"preferred"`, wire code `2`).
    Preferred,
}

/// Two-arm boundary admission return type for [`PeerEncryptionPolicy`].
pub type PeerEncryptionPolicyAdmissionReturn =
    Result<PeerEncryptionPolicy, RqbitTransportSettingsError>;

/// Closed listen-port binding policy distinguishing OS-assigned ephemeral ports from validated fixed ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListenPortPolicy {
    /// Request an OS-assigned ephemeral listen port (admitted when `"listen_port"` is omitted or `null`).
    RandomEphemeral,
    /// Bind a specific validated non-privileged port in `MIN_FIXED_LISTEN_PORT..=MAX_FIXED_LISTEN_PORT`.
    FixedPort {
        /// Validated non-privileged TCP/UDP listen port (`1_024..=65_535`).
        port: u16,
    },
}

/// Constructor parameters for [`RqbitTransportSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RqbitTransportSettingsConstructorParams {
    /// Admitted JSON configuration schema version.
    pub schema_version: RqbitSettingsSchemaVersion,
    /// Holder-scoped least-authority capability envelope restricted to `SwarmLocatorKind::BitTorrentV1`.
    pub holder_scope: TransportHolderScope,
    /// Listen socket bind-interface scope.
    pub listen_interface: ListenInterfaceScope,
    /// Listen socket port binding policy.
    pub listen_port: ListenPortPolicy,
    /// Whether UPnP/NAT port mapping is requested (forbidden when `listen_interface == LoopbackOnly`).
    pub enable_upnp_port_mapping: bool,
    /// Maximum peer connections per swarm object (`1..=256`).
    pub max_peer_connections_per_object: u16,
    /// Maximum total peer connections across the transport adapter (`1..=1_024`, `>= max_peer_connections_per_object`).
    pub max_total_peer_connections: u16,
    /// Peer transport encryption policy (`Required` or `Preferred`).
    pub peer_encryption_policy: PeerEncryptionPolicy,
    /// Process-boundary call deadline in milliseconds (`1_000..=300_000`).
    pub call_deadline_millis: u64,
    /// Initial exponential-backoff delay in milliseconds (`50..=30_000`).
    pub retry_initial_backoff_millis: u64,
    /// Exponential-backoff ceiling in milliseconds (`100..=60_000`, `>= initial`, `<= call_deadline_millis`).
    pub retry_backoff_ceiling_millis: u64,
    /// Maximum bounded retry attempts (`0..=16`).
    pub max_retry_attempts: u8,
}

/// Two-arm outcome returned by [`RqbitTransportSettings::try_new`].
pub type RqbitTransportSettingsTryNewReturn =
    Result<RqbitTransportSettings, RqbitTransportSettingsError>;

/// Two-arm outcome returned by [`super::admit_rqbit_transport_settings`] and [`super::admit_rqbit_transport_settings_json_bytes`].
pub type AdmitRqbitTransportSettingsReturn =
    Result<RqbitTransportSettings, RqbitTransportSettingsError>;

/// Immutable, pre-fold validated operational settings product for `adapter-transport-rqbit`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SW-01@v3, XA-10@v3, BRANCH-SETTINGS-RAW-BYTES-DELEGATE, BRANCH-SETTINGS-JSON-ADMIT-AND-DELEGATE, BRANCH-SETTINGS-TRY-NEW-VALID
/// // Contract: admitting an empty JSON object applies declared defaults and constructs a valid RqbitTransportSettings restricted to BitTorrentV1.
/// // Arrange: raw UTF-8 JSON bytes "{}" with all optional fields omitted.
/// // Act: call admit_rqbit_transport_settings_json_bytes.
/// // Assert: admitted settings carry V1 schema, RandomEphemeral port, AllInterfaces, UPnP enabled, default peer/deadline/backoff bounds, and BitTorrentV1-only holder scope.
/// use adapter_transport_rqbit::settings::{
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_ENABLE_UPNP_PORT_MAPPING,
///     DEFAULT_PEER_CONNECTIONS_PER_OBJECT, DEFAULT_PEER_ENCRYPTION_POLICY,
///     DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF_CEILING_MILLIS,
///     DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_SETTINGS_SCHEMA_VERSION,
///     DEFAULT_TOTAL_PEER_CONNECTIONS, ListenInterfaceScope, ListenPortPolicy,
///     RqbitTransportSettingsError, admit_rqbit_transport_settings_json_bytes,
/// };
/// use protocol_products::swarm_locators::SwarmLocatorKind;
///
/// // Arrange
/// let raw_json = b"{}";
///
/// // Act
/// let settings = admit_rqbit_transport_settings_json_bytes(raw_json)?;
///
/// // Assert
/// assert_eq!(settings.schema_version(), DEFAULT_SETTINGS_SCHEMA_VERSION);
/// assert_eq!(settings.listen_interface(), ListenInterfaceScope::AllInterfaces);
/// assert_eq!(settings.listen_port(), ListenPortPolicy::RandomEphemeral);
/// assert_eq!(settings.enable_upnp_port_mapping(), DEFAULT_ENABLE_UPNP_PORT_MAPPING);
/// assert_eq!(settings.max_peer_connections_per_object(), DEFAULT_PEER_CONNECTIONS_PER_OBJECT);
/// assert_eq!(settings.max_total_peer_connections(), DEFAULT_TOTAL_PEER_CONNECTIONS);
/// assert_eq!(settings.peer_encryption_policy(), DEFAULT_PEER_ENCRYPTION_POLICY);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.retry_initial_backoff_millis(), DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS);
/// assert_eq!(settings.retry_backoff_ceiling_millis(), DEFAULT_RETRY_BACKOFF_CEILING_MILLIS);
/// assert_eq!(settings.max_retry_attempts(), DEFAULT_RETRY_ATTEMPTS);
/// assert_eq!(settings.holder_scope().allowed_locator_kinds().len(), 1);
/// assert!(settings.holder_scope().allowed_locator_kinds().contains(&SwarmLocatorKind::BitTorrentV1));
/// # Ok::<(), RqbitTransportSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RqbitTransportSettings {
    pub(super) schema_version: RqbitSettingsSchemaVersion,
    pub(super) holder_scope: TransportHolderScope,
    pub(super) listen_interface: ListenInterfaceScope,
    pub(super) listen_port: ListenPortPolicy,
    pub(super) enable_upnp_port_mapping: bool,
    pub(super) max_peer_connections_per_object: u16,
    pub(super) max_total_peer_connections: u16,
    pub(super) peer_encryption_policy: PeerEncryptionPolicy,
    pub(super) call_deadline_millis: u64,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
}

/// Distinct pre-fold configuration-refusal error surface for [`super`] (uniquely owned, thread-safe, secret-free).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RqbitTransportSettingsError {
    /// Raw UTF-8 JSON buffer exceeded [`MAX_SETTINGS_RAW_JSON_BYTES`] ahead of parsing.
    RawJsonExceedsMaximum {
        /// Observed raw input byte count.
        actual_bytes: usize,
        /// Maximum permitted raw input byte count.
        max_bytes: usize,
    },
    /// Raw UTF-8 JSON buffer failed syntax or UTF-8 parsing without echoing untrusted text.
    InvalidJsonSyntax {
        /// Approximate byte offset where syntax parsing failed.
        byte_offset: usize,
    },
    /// JSON container nesting depth exceeded [`MAX_SETTINGS_JSON_DEPTH`].
    JsonDepthExceedsMaximum {
        /// Maximum permitted container nesting depth.
        max_depth: usize,
    },
    /// Total JSON values visited exceeded [`MAX_SETTINGS_JSON_NODE_COUNT`].
    JsonNodeCountExceedsMaximum {
        /// Maximum permitted total JSON node count.
        max_nodes: usize,
    },
    /// A JSON object key or string value exceeded [`MAX_SETTINGS_JSON_STRING_BYTES`].
    JsonStringExceedsMaximum {
        /// Observed UTF-8 byte length of the oversized key or string.
        actual_bytes: usize,
        /// Maximum permitted UTF-8 byte length.
        max_bytes: usize,
    },
    /// A JSON array exceeded [`MAX_SETTINGS_JSON_ARRAY_LEN`].
    JsonArrayExceedsMaximum {
        /// Observed element count of the oversized array.
        actual_len: usize,
        /// Maximum permitted element count.
        max_len: usize,
    },
    /// Expected a JSON object at the document root (`None`) or under `field`.
    ExpectedJsonObject {
        /// Enclosing field expecting a JSON object, or `None` for the document root.
        field: Option<RqbitSettingField>,
    },
    /// Encountered an unrecognized JSON object key at the root (`None`) or under `parent_field`.
    UnknownSettingKey {
        /// Enclosing object field, or `None` for the document root.
        parent_field: Option<RqbitSettingField>,
        /// Byte length of the unrecognized key (raw untrusted key text is never echoed).
        key_byte_length: usize,
    },
    /// Recognized settings field carried an incompatible JSON value type.
    InvalidFieldType {
        /// Closed identifier naming the field with the invalid JSON type.
        field: RqbitSettingField,
    },
    /// Boundary identifier spelling matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: RqbitSettingsDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: RqbitSettingsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// `"schema_version"` string matched no admitted [`RqbitSettingsSchemaVersion`].
    UnsupportedSchemaVersion {
        /// Rejected schema version string.
        version: String,
    },
    /// `holder_scope` permitted a [`SwarmLocatorKind`] unsupported by `adapter-transport-rqbit` MVP.
    UnsupportedLocatorKindForRqbit {
        /// Unsupported swarm locator kind (e.g., `SwarmLocatorKind::MerkleStreamNative`).
        locator_kind: SwarmLocatorKind,
    },
    /// A `holder_scope` capability array contained duplicate entries.
    DuplicateCapabilityEntry {
        /// Closed identifier naming the capability array containing a duplicate entry.
        field: RqbitSettingField,
    },
    /// Underlying [`TransportDeclarationError`] surfaced unchanged via `std::error::Error::source`.
    TransportDeclaration(TransportDeclarationError),
    /// Underlying [`SwarmLocatorsError`] surfaced unchanged via `std::error::Error::source`.
    SwarmLocators(SwarmLocatorsError),
    /// Fixed listen port fell outside `MIN_FIXED_LISTEN_PORT..=MAX_FIXED_LISTEN_PORT`.
    FixedListenPortOutOfRange {
        /// Rejected unsigned port value.
        actual_port: u64,
        /// Minimum permitted fixed listen port.
        min_port: u16,
        /// Maximum permitted fixed listen port.
        max_port: u16,
    },
    /// UPnP/NAT port mapping was enabled alongside `ListenInterfaceScope::LoopbackOnly`.
    UpnpForbiddenOnLoopbackInterface,
    /// `max_peer_connections_per_object` fell outside `MIN_PEER_CONNECTIONS_PER_OBJECT..=MAX_PEER_CONNECTIONS_PER_OBJECT`.
    PeerConnectionsPerObjectOutOfRange {
        /// Rejected per-object peer connection limit.
        actual: u64,
        /// Minimum permitted per-object peer connection limit.
        min: u16,
        /// Maximum permitted per-object peer connection limit.
        max: u16,
    },
    /// `max_total_peer_connections` fell outside `MIN_TOTAL_PEER_CONNECTIONS..=MAX_TOTAL_PEER_CONNECTIONS`.
    TotalPeerConnectionsOutOfRange {
        /// Rejected total peer connection limit.
        actual: u64,
        /// Minimum permitted total peer connection limit.
        min: u16,
        /// Maximum permitted total peer connection limit.
        max: u16,
    },
    /// `max_total_peer_connections` was strictly smaller than `max_peer_connections_per_object`.
    TotalPeerConnectionsBelowPerObject {
        /// Configured per-object peer connection limit.
        per_object: u16,
        /// Configured total peer connection limit (`< per_object`).
        total: u16,
    },
    /// `call_deadline_millis` fell outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfRange {
        /// Rejected call deadline in milliseconds.
        actual_millis: u64,
        /// Minimum permitted call deadline in milliseconds.
        min_millis: u64,
        /// Maximum permitted call deadline in milliseconds.
        max_millis: u64,
    },
    /// `retry_initial_backoff_millis` fell outside `MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS`.
    RetryInitialBackoffOutOfRange {
        /// Rejected initial backoff delay in milliseconds.
        actual_millis: u64,
        /// Minimum permitted initial backoff delay in milliseconds.
        min_millis: u64,
        /// Maximum permitted initial backoff delay in milliseconds.
        max_millis: u64,
    },
    /// `retry_backoff_ceiling_millis` fell outside `MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS`.
    RetryBackoffCeilingOutOfRange {
        /// Rejected backoff ceiling in milliseconds.
        actual_millis: u64,
        /// Minimum permitted backoff ceiling in milliseconds.
        min_millis: u64,
        /// Maximum permitted backoff ceiling in milliseconds.
        max_millis: u64,
    },
    /// `retry_backoff_ceiling_millis` was strictly smaller than `retry_initial_backoff_millis`.
    RetryBackoffCeilingBelowInitial {
        /// Configured initial backoff delay in milliseconds.
        initial_millis: u64,
        /// Configured backoff ceiling in milliseconds (`< initial_millis`).
        ceiling_millis: u64,
    },
    /// `retry_backoff_ceiling_millis` exceeded `call_deadline_millis`.
    RetryBackoffCeilingExceedsCallDeadline {
        /// Configured backoff ceiling in milliseconds.
        ceiling_millis: u64,
        /// Configured call deadline in milliseconds (`< ceiling_millis`).
        deadline_millis: u64,
    },
    /// `max_retry_attempts` exceeded `MAX_RETRY_ATTEMPTS`.
    RetryAttemptsOutOfRange {
        /// Rejected retry attempt count.
        actual: u64,
        /// Minimum permitted retry attempt count.
        min: u8,
        /// Maximum permitted retry attempt count.
        max: u8,
    },
    /// Checked integer arithmetic overflowed during pre-admission structural traversal.
    CheckedArithmeticOverflow,
}

pub(super) type InternalUnitReturn = Result<(), RqbitTransportSettingsError>;
pub(super) type InternalHolderScopeReturn =
    Result<TransportHolderScope, RqbitTransportSettingsError>;
pub(super) type InternalListenPortReturn = Result<ListenPortPolicy, RqbitTransportSettingsError>;
pub(super) type InternalU16Return = Result<u16, RqbitTransportSettingsError>;
pub(super) type InternalU64Return = Result<u64, RqbitTransportSettingsError>;
pub(super) type InternalU8Return = Result<u8, RqbitTransportSettingsError>;
pub(super) type InternalBoolReturn = Result<bool, RqbitTransportSettingsError>;
#[cfg(test)]
pub(super) type InternalProptestRunReturn<T> = Result<(), proptest::test_runner::TestError<T>>;
