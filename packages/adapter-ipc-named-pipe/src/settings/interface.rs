//! Public constants, closed-set identifiers, validated settings product, four-slot admission signatures, return aliases, and configuration refusal error for [`super`].

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcIdentifier, IpcOperationIdentifier,
    IpcPlanParameters, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
};

/// Closed admitted configuration document schema version (`"v1"`).
pub const NAMED_PIPE_IPC_SETTINGS_SCHEMA_VERSION: &str = "v1";

/// Fixed `ipc-port` family member identifier bound by every admitted [`NamedPipeIpcSettings`] instance.
pub const NAMED_PIPE_IPC_MEMBER_IDENTIFIER: IpcIdentifier = IpcIdentifier::NamedPipe;

/// Pre-parse raw JSON document byte ceiling (`16_384`, `16 KiB`) enforced strictly before `serde_json::from_slice` (`XA-01@v2`).
pub const MAX_NAMED_PIPE_SETTINGS_JSON_BYTES: usize = 16_384;

/// Default validated canonical ASCII logical endpoint label (`"chaintorrent-daemon"`).
pub const DEFAULT_NAMED_PIPE_ENDPOINT_LABEL: &str = "chaintorrent-daemon";

/// Default inbound pre-parse frame size ceiling (`262_144`, `256 KiB`) strictly inside `256..=1_048_576`.
pub const DEFAULT_MAX_INBOUND_FRAME_BYTES: u32 = 262_144;

/// Default outbound pre-parse frame size ceiling (`262_144`, `256 KiB`) strictly inside `256..=1_048_576`.
pub const DEFAULT_MAX_OUTBOUND_FRAME_BYTES: u32 = 262_144;

/// Default bounded outside-fed inbound IPC frame queue depth (`64`) strictly inside `1..=1_024`.
pub const DEFAULT_MAX_INBOUND_QUEUE_DEPTH: u16 = 64;

/// Default single-use `XA-02` presence confirmation nonce byte width (`32`, `256`-bit floor inside `32..=64`).
pub const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;

/// Default interactive `XA-02` presence confirmation TTL in milliseconds (`60_000`, `60 s` inside `5_000..=300_000`).
pub const DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS: u64 = 60_000;

/// Default memory-only `VerificationSecret` control token byte length (`32`, `256`-bit floor inside `32..=64`).
pub const DEFAULT_CONTROL_AUTH_TOKEN_BYTES: usize = 32;

/// Default bounded per-call process-boundary named-pipe deadline in milliseconds (`5_000`, `5 s` inside `100..=60_000`).
pub const DEFAULT_REQUEST_DEADLINE_MILLIS: u64 = 5_000;

/// Inclusive minimum concurrent named-pipe server instance ceiling (`1`).
pub const MIN_NAMED_PIPE_CONCURRENT_CONNECTIONS: u16 = 1;

/// Inclusive maximum concurrent named-pipe server instance ceiling (`64`).
pub const MAX_NAMED_PIPE_CONCURRENT_CONNECTIONS: u16 = 64;

/// Default bounded concurrent named-pipe server instance ceiling (`16`).
pub const DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS: u16 = 16;

/// Inclusive minimum count of simultaneously pending daemon-owned `XA-02` presence nonces (`1`).
pub const MIN_NAMED_PIPE_PENDING_PRESENCE_NONCES: u16 = 1;

/// Inclusive maximum count of simultaneously pending daemon-owned `XA-02` presence nonces (`64`).
pub const MAX_NAMED_PIPE_PENDING_PRESENCE_NONCES: u16 = 64;

/// Default bounded count of simultaneously pending daemon-owned `XA-02` presence nonces (`8`).
pub const DEFAULT_NAMED_PIPE_PENDING_PRESENCE_NONCES: u16 = 8;

/// Mandatory non-widening local Windows named-pipe namespace prefix (`\\.\pipe\`).
pub const NAMED_PIPE_PATH_PREFIX: &str = r"\\.\pipe\";

/// Mandatory non-widening protected owner-only Windows SDDL security descriptor (`D:P(A;;GA;;;OW)`).
pub const NAMED_PIPE_OWNER_ONLY_SDDL: &str = "D:P(A;;GA;;;OW)";

/// Mandatory non-widening remote-client rejection flag (`PIPE_REJECT_REMOTE_CLIENTS == true`).
pub const NAMED_PIPE_REJECT_REMOTE_CLIENTS: bool = true;

/// Mandatory non-widening first-instance anti-squatting flag (`FILE_FLAG_FIRST_PIPE_INSTANCE == true`).
pub const NAMED_PIPE_FIRST_INSTANCE_EXCLUSIVE: bool = true;

/// Closed admitted schema version identifier for `adapter-ipc-named-pipe` JSON settings documents.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME, BRANCH-SCHEMA-VERSION-ADMIT-VALID, BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED
/// // Contract: NamedPipeSettingsSchemaVersion admits "v1" and refuses unknown schema versions fail-closed.
/// // Arrange: canonical "v1" and unrecognized "v2" schema version strings.
/// // Act: invoke try_from_name on both inputs and inspect name().
/// // Assert: "v1" resolves to V1 with name "v1" and "v2" fails with UnsupportedSchemaVersion.
/// use adapter_ipc_named_pipe::settings::{
///     NamedPipeIpcSettingsError, NamedPipeSettingsSchemaVersion,
/// };
///
/// // Arrange
/// let valid_input = "v1";
/// let invalid_input = "v2";
///
/// // Act
/// let admitted = NamedPipeSettingsSchemaVersion::try_from_name(valid_input)?;
/// let refused = NamedPipeSettingsSchemaVersion::try_from_name(invalid_input);
///
/// // Assert
/// assert_eq!(admitted, NamedPipeSettingsSchemaVersion::V1);
/// assert_eq!(admitted.name(), "v1");
/// assert_eq!(refused, Err(NamedPipeIpcSettingsError::UnsupportedSchemaVersion));
/// Ok::<(), NamedPipeIpcSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeSettingsSchemaVersion {
    /// Initial admitted settings schema version (`"v1"`).
    V1,
}

/// Two-arm boundary admission return type for [`NamedPipeSettingsSchemaVersion`].
pub type NamedPipeSettingsSchemaVersionAdmissionReturn =
    Result<NamedPipeSettingsSchemaVersion, NamedPipeIpcSettingsError>;

/// Closed JSON object field key identifier for `adapter-ipc-named-pipe` settings documents (`ALL: [Self; 15]`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME, BRANCH-SETTINGS-FIELD-ADMIT-VALID, BRANCH-SETTINGS-FIELD-ADMIT-UNKNOWN
/// // Contract: NamedPipeSettingsField admits canonical keys and refuses unrecognized keys fail-closed.
/// // Arrange: canonical "endpoint_label" and unrecognized "acl_override" key names.
/// // Act: invoke try_from_name on both names.
/// // Assert: "endpoint_label" resolves to EndpointLabel and "acl_override" fails with UnknownSettingsField.
/// use adapter_ipc_named_pipe::settings::{NamedPipeIpcSettingsError, NamedPipeSettingsField};
///
/// // Arrange
/// let valid_key = "endpoint_label";
/// let invalid_key = "acl_override";
///
/// // Act
/// let admitted = NamedPipeSettingsField::try_from_name(valid_key)?;
/// let refused = NamedPipeSettingsField::try_from_name(invalid_key);
///
/// // Assert
/// assert_eq!(admitted, NamedPipeSettingsField::EndpointLabel);
/// assert_eq!(admitted.name(), "endpoint_label");
/// assert_eq!(refused, Err(NamedPipeIpcSettingsError::UnknownSettingsField));
/// Ok::<(), NamedPipeIpcSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeSettingsField {
    /// Closed settings document schema version key (`"schema_version"`).
    SchemaVersion,
    /// Canonical ASCII logical endpoint label key (`"endpoint_label"`).
    EndpointLabel,
    /// Inbound pre-parse frame byte ceiling key (`"max_inbound_frame_bytes"`).
    MaxInboundFrameBytes,
    /// Outbound pre-parse frame byte ceiling key (`"max_outbound_frame_bytes"`).
    MaxOutboundFrameBytes,
    /// Bounded outside-fed inbound queue depth key (`"max_inbound_queue_depth"`).
    MaxInboundQueueDepth,
    /// Maximum caller authority tier key (`"max_caller_authority_tier"`).
    MaxCallerAuthorityTier,
    /// Control-principal authentication mechanism key (`"control_auth_mechanism"`).
    ControlAuthMechanism,
    /// User-only token-file secret byte length key (`"control_auth_token_bytes"`).
    ControlAuthTokenBytes,
    /// Allowed local IPC operations list key (`"allowed_operations"`).
    AllowedOperations,
    /// Required daemon-owned `XA-02` presence confirmation surfaces list key (`"required_presence_surfaces"`).
    RequiredPresenceSurfaces,
    /// Single-use `XA-02` presence nonce byte length key (`"presence_nonce_bytes"`).
    PresenceNonceBytes,
    /// Interactive `XA-02` presence confirmation TTL key (`"presence_ttl_millis"`).
    PresenceTtlMillis,
    /// Maximum simultaneously pending `XA-02` presence nonces key (`"max_pending_presence_nonces"`).
    MaxPendingPresenceNonces,
    /// Per-call process-boundary deadline key (`"request_deadline_millis"`).
    RequestDeadlineMillis,
    /// Maximum concurrent named-pipe server instances key (`"max_concurrent_connections"`).
    MaxConcurrentConnections,
}

/// Two-arm boundary admission return type for [`NamedPipeSettingsField`].
pub type NamedPipeSettingsFieldAdmissionReturn =
    Result<NamedPipeSettingsField, NamedPipeIpcSettingsError>;

/// Closed expected JSON value kind identifier typing field-type mismatch refusals (`ALL: [Self; 4]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeSettingsValueKind {
    /// JSON object (`"object"`).
    Object,
    /// JSON string (`"string"`).
    String,
    /// JSON non-negative integer (`"unsigned_integer"`).
    UnsignedInteger,
    /// JSON array of strings (`"string_array"`).
    StringArray,
}

/// Constructor parameters for [`NamedPipeIpcSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedPipeIpcSettingsConstructorParams {
    /// Admitted settings schema version.
    pub schema_version: NamedPipeSettingsSchemaVersion,
    /// Candidate canonical ASCII logical endpoint label validated by `IpcEndpointLabel::try_new`.
    pub endpoint_label: String,
    /// Inbound pre-parse frame size ceiling in bytes (`256..=1_048_576`).
    pub max_inbound_frame_bytes: u32,
    /// Outbound pre-parse frame size ceiling in bytes (`256..=1_048_576`).
    pub max_outbound_frame_bytes: u32,
    /// Bounded outside-fed inbound IPC frame queue depth (`1..=1_024`).
    pub max_inbound_queue_depth: u16,
    /// Maximum caller authority tier granted to this named-pipe handle.
    pub max_caller_authority_tier: IpcCallerAuthorityTier,
    /// Control-principal authentication mechanism bound to this handle.
    pub control_auth_mechanism: IpcPrincipalAuthMechanism,
    /// Control token byte width (`Some(32..=64)` iff `UserOnlyTokenFile`, `None` otherwise).
    pub control_auth_token_bytes: Option<usize>,
    /// Non-empty set of local IPC operations permitted on this handle.
    pub allowed_operations: BTreeSet<IpcOperationIdentifier>,
    /// Required daemon-owned `XA-02` presence confirmation surfaces (non-empty iff escalation enabled).
    pub required_presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>,
    /// Single-use `XA-02` presence nonce byte width (`Some(32..=64)` iff escalation enabled).
    pub presence_nonce_bytes: Option<usize>,
    /// Interactive `XA-02` presence confirmation TTL in milliseconds (`Some(5_000..=300_000)` iff escalation enabled).
    pub presence_ttl_millis: Option<u64>,
    /// Maximum simultaneously pending `XA-02` presence nonces (`Some(1..=64)` iff escalation enabled).
    pub max_pending_presence_nonces: Option<u16>,
    /// Per-call process-boundary deadline in milliseconds (`100..=60_000`).
    pub request_deadline_millis: u64,
    /// Maximum concurrent named-pipe server instances (`1..=64`).
    pub max_concurrent_connections: u16,
}

/// Validated `adapter-ipc-named-pipe` settings product sealed with fixed non-widening Windows named-pipe security posture (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-ADMIT-BYTES-DELEGATED, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE, BRANCH-TRY-NEW-VALID
/// // Contract: admit_named_pipe_ipc_settings_bytes admits a minimal v1 JSON object with fixed non-widening named-pipe security posture.
/// // Arrange: a minimal valid v1 settings JSON byte slice and fieldless deps/params.
/// // Act: admit settings via admit_named_pipe_ipc_settings_bytes.
/// // Assert: returns Ok with NamedPipe member id, local \\.\pipe\ prefix, owner-only SDDL, and remote-client rejection enabled.
/// use adapter_ipc_named_pipe::settings::{
///     AdmitNamedPipeIpcSettingsBytesDeps, AdmitNamedPipeIpcSettingsBytesParams,
///     DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS, DEFAULT_NAMED_PIPE_ENDPOINT_LABEL,
///     NAMED_PIPE_OWNER_ONLY_SDDL, NAMED_PIPE_PATH_PREFIX, NamedPipeIpcSettingsError,
///     admit_named_pipe_ipc_settings_bytes,
/// };
/// use ipc_port::declaration::IpcIdentifier;
///
/// // Arrange
/// let deps = AdmitNamedPipeIpcSettingsBytesDeps {};
/// let params = AdmitNamedPipeIpcSettingsBytesParams {};
/// let raw_json = br#"{"schema_version":"v1"}"#;
///
/// // Act
/// let settings = admit_named_pipe_ipc_settings_bytes(&deps, params, raw_json)?;
///
/// // Assert
/// assert_eq!(settings.member_id(), IpcIdentifier::NamedPipe);
/// assert_eq!(settings.endpoint_label().as_str(), DEFAULT_NAMED_PIPE_ENDPOINT_LABEL);
/// assert_eq!(settings.max_concurrent_connections(), DEFAULT_NAMED_PIPE_CONCURRENT_CONNECTIONS);
/// assert_eq!(settings.pipe_path_prefix(), NAMED_PIPE_PATH_PREFIX);
/// assert_eq!(settings.owner_only_sddl(), NAMED_PIPE_OWNER_ONLY_SDDL);
/// assert!(settings.reject_remote_clients());
/// assert!(settings.first_instance_exclusive());
/// Ok::<(), NamedPipeIpcSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamedPipeIpcSettings {
    pub(super) schema_version: NamedPipeSettingsSchemaVersion,
    pub(super) plan_parameters: IpcPlanParameters,
    pub(super) control_auth_mechanism: IpcPrincipalAuthMechanism,
    pub(super) control_auth_token_bytes: Option<usize>,
    pub(super) presence_nonce_bytes: Option<usize>,
    pub(super) max_pending_presence_nonces: Option<u16>,
    pub(super) max_concurrent_connections: u16,
}

/// Two-arm validation and admission return type for [`NamedPipeIpcSettings`].
pub type NamedPipeIpcSettingsReturn = Result<NamedPipeIpcSettings, NamedPipeIpcSettingsError>;

/// Fieldless collaborators struct for [`super::admit_named_pipe_ipc_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsDeps {}

/// Fieldless parameters struct for [`super::admit_named_pipe_ipc_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsParams {}

/// Function-pointer type for [`super::admit_named_pipe_ipc_settings`].
pub type AdmitNamedPipeIpcSettingsFn = fn(
    &AdmitNamedPipeIpcSettingsDeps,
    AdmitNamedPipeIpcSettingsParams,
    &serde_json::Value,
) -> NamedPipeIpcSettingsReturn;

/// Fieldless collaborators struct for [`super::admit_named_pipe_ipc_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsBytesDeps {}

/// Fieldless parameters struct for [`super::admit_named_pipe_ipc_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitNamedPipeIpcSettingsBytesParams {}

/// Function-pointer type for [`super::admit_named_pipe_ipc_settings_bytes`].
pub type AdmitNamedPipeIpcSettingsBytesFn = fn(
    &AdmitNamedPipeIpcSettingsBytesDeps,
    AdmitNamedPipeIpcSettingsBytesParams,
    &[u8],
) -> NamedPipeIpcSettingsReturn;

/// Distinct pre-fold configuration refusal error for `adapter-ipc-named-pipe/settings` (separate from `IpcError` and runtime `ValueRefusal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamedPipeIpcSettingsError {
    /// Raw byte settings intake was empty.
    EmptySettingsDocument,
    /// Raw byte settings intake exceeded [`MAX_NAMED_PIPE_SETTINGS_JSON_BYTES`] strictly before JSON parsing.
    SettingsDocumentExceedsMaximum {
        /// Actual byte length of the untrusted raw document.
        actual_bytes: usize,
        /// Inclusive maximum permitted byte length (`16_384`).
        max_bytes: usize,
    },
    /// Bounded raw byte intake was not valid UTF-8 or valid JSON syntax.
    MalformedJsonDocument,
    /// Parsed JSON root value was not a JSON object.
    RootMustBeJsonObject,
    /// JSON object contained an unrecognized or extra key (untrusted key text is never echoed).
    UnknownSettingsField,
    /// Required JSON object key was missing.
    MissingRequiredField {
        /// Canonical missing settings field identifier.
        field: NamedPipeSettingsField,
    },
    /// Declared `"schema_version"` string did not match `"v1"`.
    UnsupportedSchemaVersion,
    /// Present JSON field did not match its expected JSON value kind.
    InvalidFieldType {
        /// Canonical offending settings field identifier.
        field: NamedPipeSettingsField,
        /// Expected closed JSON value kind.
        expected: NamedPipeSettingsValueKind,
    },
    /// Present JSON number was negative, fractional, or overflowed its target Rust unsigned integer type.
    IntegerOutOfTypeRange {
        /// Canonical offending settings field identifier.
        field: NamedPipeSettingsField,
    },
    /// Present string-array settings field contained a duplicate canonical identifier.
    DuplicateListEntry {
        /// Canonical offending settings field identifier.
        field: NamedPipeSettingsField,
    },
    /// Selected control-principal authentication mechanism refuses the requested authority tier.
    AuthMechanismRefusesAuthorityTier {
        /// Selected authentication mechanism.
        mechanism: IpcPrincipalAuthMechanism,
        /// Requested maximum caller authority tier.
        tier: IpcCallerAuthorityTier,
    },
    /// `UserOnlyTokenFile` authentication was selected without a declared `control_auth_token_bytes` length.
    MissingControlAuthTokenLengthForTokenFile,
    /// `control_auth_token_bytes` was supplied for an authentication mechanism that does not use a secret token.
    UnexpectedControlAuthTokenLengthForMechanism {
        /// Selected authentication mechanism that forbids a token length.
        mechanism: IpcPrincipalAuthMechanism,
    },
    /// Declared `control_auth_token_bytes` fell outside `32..=64`.
    ControlAuthTokenLengthOutOfRange {
        /// Declared byte length.
        declared_bytes: usize,
        /// Inclusive minimum byte length (`32`).
        min_bytes: usize,
        /// Inclusive maximum byte length (`64`).
        max_bytes: usize,
    },
    /// Local-presence escalation was enabled without a declared `presence_nonce_bytes` width.
    MissingPresenceNonceLengthForEscalation,
    /// `presence_nonce_bytes` was supplied when local-presence escalation is not enabled.
    UnexpectedPresenceNonceLengthWithoutEscalation,
    /// Declared `presence_nonce_bytes` fell outside `32..=64`.
    PresenceNonceLengthOutOfRange {
        /// Declared byte length.
        declared_bytes: usize,
        /// Inclusive minimum byte length (`32`).
        min_bytes: usize,
        /// Inclusive maximum byte length (`64`).
        max_bytes: usize,
    },
    /// Local-presence escalation was enabled without a declared `max_pending_presence_nonces` cap.
    MissingPendingPresenceNoncesForEscalation,
    /// `max_pending_presence_nonces` was supplied when local-presence escalation is not enabled.
    UnexpectedPendingPresenceNoncesWithoutEscalation,
    /// Declared `max_pending_presence_nonces` fell outside `1..=64`.
    PendingPresenceNoncesOutOfRange {
        /// Declared pending-nonce count.
        count: u16,
        /// Inclusive minimum count (`1`).
        min_count: u16,
        /// Inclusive maximum count (`64`).
        max_count: u16,
    },
    /// Declared `max_concurrent_connections` fell outside `1..=64`.
    ConcurrentConnectionsOutOfRange {
        /// Declared concurrent connection cap.
        count: u16,
        /// Inclusive minimum count (`1`).
        min_count: u16,
        /// Inclusive maximum count (`64`).
        max_count: u16,
    },
    /// Upstream [`ipc_port::declaration`] validation refusal preserved unchanged via `std::error::Error::source`.
    Declaration(IpcDeclarationError),
}
