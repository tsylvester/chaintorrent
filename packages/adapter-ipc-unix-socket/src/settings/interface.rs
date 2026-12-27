//! Public constants, closed-set identifiers, validated settings product, four-slot admission signature types, and secret-free pre-fold configuration refusal for [`super`].

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcIdentifier, IpcOperationIdentifier,
    IpcPlanParameters, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
};

/// Closed admitted configuration document schema version (`"v1"`).
pub const UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION: &str = "v1";

/// Fixed `ipc-port` family member identifier bound by every admitted [`UnixSocketIpcSettings`] instance.
pub const UNIX_SOCKET_IPC_MEMBER_IDENTIFIER: IpcIdentifier = IpcIdentifier::UnixSocket;

/// Pre-parse raw JSON document byte ceiling enforced strictly before `serde_json::from_slice` (`16_384`, 16 KiB).
pub const MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES: usize = 16_384;

/// Default validated logical [`ipc_port::declaration::IpcEndpointLabel`] (`"chaintorrent-daemon"`).
pub const DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL: &str = "chaintorrent-daemon";

/// Default pre-parse inbound frame size ceiling in bytes (`262_144`, 256 KiB).
pub const DEFAULT_MAX_INBOUND_FRAME_BYTES: u32 = 262_144;

/// Default pre-parse outbound frame size ceiling in bytes (`262_144`, 256 KiB).
pub const DEFAULT_MAX_OUTBOUND_FRAME_BYTES: u32 = 262_144;

/// Default bounded outside-fed inbound IPC frame queue depth (`64`).
pub const DEFAULT_MAX_INBOUND_QUEUE_DEPTH: u16 = 64;

/// Default single-use `XA-02` presence confirmation nonce byte length (`32`, 256-bit floor).
pub const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;

/// Default interactive `XA-02` presence confirmation lifetime in milliseconds (`60_000`, 60 s).
pub const DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS: u64 = 60_000;

/// Default `VerificationSecret` control token byte length when `UserOnlyTokenFile` auth is selected (`32`, 256-bit floor).
pub const DEFAULT_CONTROL_AUTH_TOKEN_BYTES: usize = 32;

/// Default bounded per-call process-boundary socket deadline in milliseconds (`5_000`, 5 s).
pub const DEFAULT_REQUEST_DEADLINE_MILLIS: u64 = 5_000;

/// Inclusive minimum bounded local client connection ceiling (`1`).
pub const MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS: u16 = 1;

/// Inclusive maximum bounded local client connection ceiling (`64`).
pub const MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS: u16 = 64;

/// Default bounded local client connection ceiling (`16`).
pub const DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS: u16 = 16;

/// Inclusive minimum bounded count of simultaneously pending daemon-owned `XA-02` presence nonces (`1`).
pub const MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES: u16 = 1;

/// Inclusive maximum bounded count of simultaneously pending daemon-owned `XA-02` presence nonces (`64`).
pub const MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES: u16 = 64;

/// Default bounded count of simultaneously pending daemon-owned `XA-02` presence nonces (`8`).
pub const DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES: u16 = 8;

/// Mandatory non-widening owner-only POSIX permission mask for the Unix domain socket inode (`0o600`).
pub const UNIX_SOCKET_OWNER_ONLY_FILE_MODE: u32 = 0o600;

/// Mandatory non-widening owner-only POSIX permission mask for the private socket runtime directory (`0o700`).
pub const UNIX_SOCKET_OWNER_ONLY_DIR_MODE: u32 = 0o700;

/// Closed admitted configuration document schema version identifier.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME, BRANCH-SCHEMA-VERSION-ADMIT-VALID, BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED
/// // Contract: UnixSocketSettingsSchemaVersion admits "v1" and refuses unknown schema versions fail-closed.
/// // Arrange: "v1" and "v2" candidate schema strings.
/// // Act: call try_from_name on both strings and inspect ALL and name().
/// // Assert: "v1" admits V1 with name "v1" and "v2" returns UnsupportedSchemaVersion.
/// use adapter_ipc_unix_socket::settings::{
///     UnixSocketIpcSettingsError, UnixSocketSettingsSchemaVersion,
/// };
///
/// // Arrange
/// let all = UnixSocketSettingsSchemaVersion::ALL;
///
/// // Act
/// let admitted = UnixSocketSettingsSchemaVersion::try_from_name("v1")?;
/// let refused = UnixSocketSettingsSchemaVersion::try_from_name("v2");
///
/// // Assert
/// assert_eq!(all, [UnixSocketSettingsSchemaVersion::V1]);
/// assert_eq!(admitted, UnixSocketSettingsSchemaVersion::V1);
/// assert_eq!(admitted.name(), "v1");
/// assert_eq!(
///     refused,
///     Err(UnixSocketIpcSettingsError::UnsupportedSchemaVersion)
/// );
/// Ok::<(), UnixSocketIpcSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketSettingsSchemaVersion {
    /// Initial admitted settings schema version (`"v1"`).
    V1,
}

/// Two-arm boundary admission return type for [`UnixSocketSettingsSchemaVersion`].
pub type UnixSocketSettingsSchemaVersionAdmissionReturn =
    Result<UnixSocketSettingsSchemaVersion, UnixSocketIpcSettingsError>;

/// Closed identifier typing every admitted JSON key in Unix domain socket IPC settings (`15` fields).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME, BRANCH-SETTINGS-FIELD-ADMIT-VALID, BRANCH-SETTINGS-FIELD-ADMIT-UNKNOWN
/// // Contract: UnixSocketSettingsField admits canonical field keys and refuses unknown keys fail-closed.
/// // Arrange: "endpoint_label" and "extra_key" candidate keys.
/// // Act: call try_from_name on both keys.
/// // Assert: "endpoint_label" admits EndpointLabel and "extra_key" returns UnknownSettingsField.
/// use adapter_ipc_unix_socket::settings::{UnixSocketIpcSettingsError, UnixSocketSettingsField};
///
/// // Arrange & Act
/// let admitted = UnixSocketSettingsField::try_from_name("endpoint_label")?;
/// let refused = UnixSocketSettingsField::try_from_name("extra_key");
///
/// // Assert
/// assert_eq!(admitted, UnixSocketSettingsField::EndpointLabel);
/// assert_eq!(admitted.name(), "endpoint_label");
/// assert_eq!(refused, Err(UnixSocketIpcSettingsError::UnknownSettingsField));
/// Ok::<(), UnixSocketIpcSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketSettingsField {
    /// Schema version key (`"schema_version"`).
    SchemaVersion,
    /// Logical endpoint label key (`"endpoint_label"`).
    EndpointLabel,
    /// Inbound pre-parse frame size ceiling key (`"max_inbound_frame_bytes"`).
    MaxInboundFrameBytes,
    /// Outbound pre-parse frame size ceiling key (`"max_outbound_frame_bytes"`).
    MaxOutboundFrameBytes,
    /// Bounded inbound queue depth key (`"max_inbound_queue_depth"`).
    MaxInboundQueueDepth,
    /// Maximum caller authority tier key (`"max_caller_authority_tier"`).
    MaxCallerAuthorityTier,
    /// Control-principal authentication mechanism key (`"control_auth_mechanism"`).
    ControlAuthMechanism,
    /// User-only token file control token byte length key (`"control_auth_token_bytes"`).
    ControlAuthTokenBytes,
    /// Allowed operation identifier list key (`"allowed_operations"`).
    AllowedOperations,
    /// Required daemon-owned presence surface list key (`"required_presence_surfaces"`).
    RequiredPresenceSurfaces,
    /// Presence confirmation nonce byte length key (`"presence_nonce_bytes"`).
    PresenceNonceBytes,
    /// Interactive presence confirmation TTL key (`"presence_ttl_millis"`).
    PresenceTtlMillis,
    /// Maximum simultaneously pending presence nonces key (`"max_pending_presence_nonces"`).
    MaxPendingPresenceNonces,
    /// Per-call process-boundary deadline key (`"request_deadline_millis"`).
    RequestDeadlineMillis,
    /// Bounded local client connection ceiling key (`"max_concurrent_connections"`).
    MaxConcurrentConnections,
}

/// Two-arm boundary admission return type for [`UnixSocketSettingsField`].
pub type UnixSocketSettingsFieldAdmissionReturn =
    Result<UnixSocketSettingsField, UnixSocketIpcSettingsError>;

/// Closed identifier typing expected JSON value kinds in [`UnixSocketIpcSettingsError::InvalidFieldType`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketSettingsValueKind {
    /// JSON object (`"object"`).
    Object,
    /// JSON string (`"string"`).
    String,
    /// JSON unsigned integer (`"unsigned_integer"`).
    UnsignedInteger,
    /// JSON array of strings (`"string_array"`).
    StringArray,
}

/// Constructor parameters for [`UnixSocketIpcSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketIpcSettingsConstructorParams {
    /// Closed admitted configuration schema version.
    pub schema_version: UnixSocketSettingsSchemaVersion,
    /// Candidate logical ASCII endpoint label validated via [`ipc_port::declaration::IpcEndpointLabel::try_new`].
    pub endpoint_label: String,
    /// Inbound pre-parse frame size ceiling in bytes (`256..=1_048_576`).
    pub max_inbound_frame_bytes: u32,
    /// Outbound pre-parse frame size ceiling in bytes (`256..=1_048_576`).
    pub max_outbound_frame_bytes: u32,
    /// Bounded outside-fed inbound IPC frame queue depth (`1..=1_024`).
    pub max_inbound_queue_depth: u16,
    /// Maximum caller authority tier granted on this Unix socket handle.
    pub max_caller_authority_tier: IpcCallerAuthorityTier,
    /// Control-principal authentication mechanism required on this handle.
    pub control_auth_mechanism: IpcPrincipalAuthMechanism,
    /// Control token byte length (`Some(32..=64)` iff `UserOnlyTokenFile`).
    pub control_auth_token_bytes: Option<usize>,
    /// Non-empty set of permitted operations within `max_caller_authority_tier`.
    pub allowed_operations: BTreeSet<IpcOperationIdentifier>,
    /// Required daemon-owned presence confirmation surfaces (non-empty iff `ControlPrincipalWithLocalPresence`).
    pub required_presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>,
    /// Presence confirmation nonce byte length (`Some(32..=64)` iff `ControlPrincipalWithLocalPresence`).
    pub presence_nonce_bytes: Option<usize>,
    /// Interactive presence confirmation TTL in milliseconds (`Some(5_000..=300_000)` iff `ControlPrincipalWithLocalPresence`).
    pub presence_ttl_millis: Option<u64>,
    /// Maximum simultaneously pending daemon-owned presence nonces (`Some(1..=64)` iff `ControlPrincipalWithLocalPresence`).
    pub max_pending_presence_nonces: Option<u16>,
    /// Bounded per-call process-boundary deadline in milliseconds (`100..=60_000`).
    pub request_deadline_millis: u64,
    /// Bounded local client connection ceiling (`1..=64`).
    pub max_concurrent_connections: u16,
}

/// Validated, immutable Unix domain socket IPC adapter settings binding `IpcIdentifier::UnixSocket` and owner-only POSIX masks (`0o600` / `0o700`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADMIT-BYTES-DELEGATED, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE, BRANCH-TRY-NEW-VALID
/// // Contract: admitting a minimal v1 JSON byte document populates safe defaults and seals owner-only POSIX modes.
/// // Arrange: minimal {"schema_version":"v1"} UTF-8 JSON bytes and fieldless admission deps/params.
/// // Act: call admit_unix_socket_ipc_settings_bytes and inspect accessors.
/// // Assert: returns Ok binding UnixSocket, default endpoint label, 0o600 file mode, and 0o700 dir mode.
/// use adapter_ipc_unix_socket::settings::{
///     AdmitUnixSocketIpcSettingsBytesDeps, AdmitUnixSocketIpcSettingsBytesParams,
///     DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL, UNIX_SOCKET_IPC_MEMBER_IDENTIFIER,
///     UNIX_SOCKET_OWNER_ONLY_DIR_MODE, UNIX_SOCKET_OWNER_ONLY_FILE_MODE,
///     UnixSocketIpcSettingsError, admit_unix_socket_ipc_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitUnixSocketIpcSettingsBytesDeps {};
/// let params = AdmitUnixSocketIpcSettingsBytesParams {};
/// let raw = br#"{"schema_version":"v1"}"#;
///
/// // Act
/// let settings = admit_unix_socket_ipc_settings_bytes(&deps, params, raw)?;
///
/// // Assert
/// assert_eq!(settings.member_id(), UNIX_SOCKET_IPC_MEMBER_IDENTIFIER);
/// assert_eq!(settings.endpoint_label().as_str(), DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL);
/// assert_eq!(settings.socket_file_mode(), UNIX_SOCKET_OWNER_ONLY_FILE_MODE);
/// assert_eq!(settings.socket_dir_mode(), UNIX_SOCKET_OWNER_ONLY_DIR_MODE);
/// Ok::<(), UnixSocketIpcSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSocketIpcSettings {
    pub(super) schema_version: UnixSocketSettingsSchemaVersion,
    pub(super) plan_parameters: IpcPlanParameters,
    pub(super) control_auth_mechanism: IpcPrincipalAuthMechanism,
    pub(super) control_auth_token_bytes: Option<usize>,
    pub(super) presence_nonce_bytes: Option<usize>,
    pub(super) max_pending_presence_nonces: Option<u16>,
    pub(super) max_concurrent_connections: u16,
}

/// Two-arm settings admission and construction return type for [`UnixSocketIpcSettings`].
pub type UnixSocketIpcSettingsReturn = Result<UnixSocketIpcSettings, UnixSocketIpcSettingsError>;

/// Fieldless collaborator slot for [`super::admit_unix_socket_ipc_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsDeps {}

/// Fieldless parameter slot for [`super::admit_unix_socket_ipc_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsParams {}

/// Production-typed function pointer alias for [`super::admit_unix_socket_ipc_settings`].
pub type AdmitUnixSocketIpcSettingsFn = fn(
    &AdmitUnixSocketIpcSettingsDeps,
    AdmitUnixSocketIpcSettingsParams,
    &serde_json::Value,
) -> UnixSocketIpcSettingsReturn;

/// Fieldless collaborator slot for [`super::admit_unix_socket_ipc_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsBytesDeps {}

/// Fieldless parameter slot for [`super::admit_unix_socket_ipc_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitUnixSocketIpcSettingsBytesParams {}

/// Production-typed function pointer alias for [`super::admit_unix_socket_ipc_settings_bytes`].
pub type AdmitUnixSocketIpcSettingsBytesFn = fn(
    &AdmitUnixSocketIpcSettingsBytesDeps,
    AdmitUnixSocketIpcSettingsBytesParams,
    &[u8],
) -> UnixSocketIpcSettingsReturn;

/// Distinct pre-fold configuration refusal error for [`super`], separate from `IpcError` and runtime `ValueRefusal`.
///
/// Uniquely owned, `Send + Sync + 'static`, secret-free, and never echoes untrusted JSON keys or raw input bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnixSocketIpcSettingsError {
    /// Raw settings byte slice was empty.
    EmptySettingsDocument,
    /// Raw settings byte slice exceeded [`MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES`] before JSON parsing.
    SettingsDocumentExceedsMaximum {
        /// Actual byte length of the untrusted raw document.
        actual_bytes: usize,
        /// Inclusive maximum allowed raw document byte length.
        max_bytes: usize,
    },
    /// Raw settings bytes failed UTF-8 or JSON syntax parsing.
    MalformedJsonDocument,
    /// Top-level JSON value was not a JSON object.
    RootMustBeJsonObject,
    /// JSON object contained an unrecognized or extra key.
    UnknownSettingsField,
    /// Required JSON key was omitted from the settings object.
    MissingRequiredField {
        /// Canonical settings field that was missing.
        field: UnixSocketSettingsField,
    },
    /// Declared `schema_version` string was not an admitted schema version.
    UnsupportedSchemaVersion,
    /// Present JSON field did not match its declared value kind.
    InvalidFieldType {
        /// Canonical settings field whose value had the wrong JSON kind.
        field: UnixSocketSettingsField,
        /// Expected closed JSON value kind for `field`.
        expected: UnixSocketSettingsValueKind,
    },
    /// Numeric JSON field was negative, fractional, or out of exact target unsigned integer range.
    IntegerOutOfTypeRange {
        /// Canonical settings field whose numeric value failed exact narrowing.
        field: UnixSocketSettingsField,
    },
    /// Closed-set identifier list contained a duplicate canonical entry.
    DuplicateListEntry {
        /// Canonical list field containing the duplicate identifier.
        field: UnixSocketSettingsField,
    },
    /// Selected authentication mechanism does not admit the requested caller authority tier.
    AuthMechanismRefusesAuthorityTier {
        /// Selected control-principal authentication mechanism.
        mechanism: IpcPrincipalAuthMechanism,
        /// Requested maximum caller authority tier.
        tier: IpcCallerAuthorityTier,
    },
    /// `UserOnlyTokenFile` authentication was selected without `control_auth_token_bytes`.
    MissingControlAuthTokenLengthForTokenFile,
    /// `control_auth_token_bytes` was provided for a mechanism that does not use a secret token file.
    UnexpectedControlAuthTokenLengthForMechanism {
        /// Authentication mechanism that refuses `control_auth_token_bytes`.
        mechanism: IpcPrincipalAuthMechanism,
    },
    /// `control_auth_token_bytes` fell outside `MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES`.
    ControlAuthTokenLengthOutOfRange {
        /// Caller-supplied control token byte length.
        declared_bytes: usize,
        /// Inclusive minimum control token byte length.
        min_bytes: usize,
        /// Inclusive maximum control token byte length.
        max_bytes: usize,
    },
    /// Local-presence escalation was enabled without `presence_nonce_bytes`.
    MissingPresenceNonceLengthForEscalation,
    /// `presence_nonce_bytes` was supplied without local-presence escalation enabled.
    UnexpectedPresenceNonceLengthWithoutEscalation,
    /// `presence_nonce_bytes` fell outside `MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES`.
    PresenceNonceLengthOutOfRange {
        /// Caller-supplied presence nonce byte length.
        declared_bytes: usize,
        /// Inclusive minimum presence nonce byte length.
        min_bytes: usize,
        /// Inclusive maximum presence nonce byte length.
        max_bytes: usize,
    },
    /// Local-presence escalation was enabled without `max_pending_presence_nonces`.
    MissingPendingPresenceNoncesForEscalation,
    /// `max_pending_presence_nonces` was supplied without local-presence escalation enabled.
    UnexpectedPendingPresenceNoncesWithoutEscalation,
    /// `max_pending_presence_nonces` fell outside `MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES..=MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES`.
    PendingPresenceNoncesOutOfRange {
        /// Caller-supplied pending presence nonce cap.
        count: u16,
        /// Inclusive minimum pending presence nonce cap.
        min_count: u16,
        /// Inclusive maximum pending presence nonce cap.
        max_count: u16,
    },
    /// `max_concurrent_connections` fell outside `MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS..=MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS`.
    ConcurrentConnectionsOutOfRange {
        /// Caller-supplied concurrent local client connection cap.
        count: u16,
        /// Inclusive minimum concurrent local client connection cap.
        min_count: u16,
        /// Inclusive maximum concurrent local client connection cap.
        max_count: u16,
    },
    /// Upstream `ipc-port/declaration` validation refused the endpoint label, identifier, or plan parameters.
    Declaration(IpcDeclarationError),
}
