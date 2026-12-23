//! Public settings constants, closed-set identifiers, validated endpoint and settings value types, standalone four-slot admission signature types, and secret-free pre-fold configuration refusal for [`super`] (`XA-04`, `RO-05`).

#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;

/// Shared pre-parse alert payload encoding ceiling referenced from [`operator_escalation_port::declaration`] (`8_192`).
pub const MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES: usize =
    operator_escalation_port::declaration::MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES;

/// Shared exact `V1` canonical acknowledgement-receipt width referenced from [`operator_escalation_port::declaration`] (`193`).
pub const OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES: usize =
    operator_escalation_port::declaration::OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES;

/// Shared pre-parse acknowledgement-receipt ceiling referenced from [`operator_escalation_port::declaration`] (`256`).
pub const MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES: usize =
    operator_escalation_port::declaration::MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES;

/// Mandatory local-machine Windows named-pipe namespace prefix refusing remote UNC host endpoints (`"\\\\.\\pipe\\"`).
pub const WINDOWS_NAMED_PIPE_LOCAL_PREFIX: &str = r"\\.\pipe\";

/// Minimum UTF-8 byte length of a local absolute Unix domain socket endpoint (`2`, such as `"/a"`).
pub const MIN_UNIX_SOCKET_ENDPOINT_BYTES: usize = 2;

/// Maximum UTF-8 byte length of a local Unix domain socket endpoint (`103`, strictest POSIX `sun_path` minus NUL).
pub const MAX_UNIX_SOCKET_ENDPOINT_BYTES: usize = 103;

/// Minimum UTF-8 byte length of a local Windows named-pipe endpoint (`10`, `9`-byte prefix plus at least one byte).
pub const MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES: usize = 10;

/// Maximum UTF-8 byte length of a local Windows named-pipe endpoint (`256`).
pub const MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES: usize = 256;

/// Little-endian `u32` length-prefix width prepended to each local IPC frame (`4`).
pub const ESCALATION_IPC_FRAME_PREFIX_BYTES: usize = 4;

/// Minimum admitted pre-parse alert frame ceiling (`8_196`, `MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES` plus `4`-byte prefix).
pub const MIN_ESCALATION_ALERT_FRAME_BYTES: usize = 8_196;

/// Shipped default pre-parse alert frame ceiling (`8_256`, `8_192` plus `64` bytes framing headroom).
pub const DEFAULT_ESCALATION_ALERT_FRAME_BYTES: usize = 8_256;

/// Hard pre-parse alert frame ceiling (`16_384`, `16 KiB`).
pub const MAX_ESCALATION_ALERT_FRAME_BYTES: usize = 16_384;

/// Minimum admitted pre-parse receipt frame ceiling (`197`, `OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES` plus `4`-byte prefix).
pub const MIN_ESCALATION_RECEIPT_FRAME_BYTES: usize = 197;

/// Shipped default pre-parse receipt frame ceiling (`260`, `MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES` plus `4`-byte prefix).
pub const DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES: usize = 260;

/// Hard pre-parse receipt frame ceiling (`1_024`, `1 KiB`).
pub const MAX_ESCALATION_RECEIPT_FRAME_BYTES: usize = 1_024;

/// Minimum admitted operational call deadline in milliseconds (`100`).
pub const MIN_ESCALATION_CALL_DEADLINE_MILLIS: u64 = 100;

/// Shipped default operational call deadline in milliseconds (`5_000`, `5 s`).
pub const DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS: u64 = 5_000;

/// Maximum admitted operational call deadline in milliseconds (`60_000`, `60 s`).
pub const MAX_ESCALATION_CALL_DEADLINE_MILLIS: u64 = 60_000;

/// Closed identifier naming every settings closed-set domain in [`super`] for typed boundary refusals (`1_u8..=5_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, RO-05, BRANCH-CLOSED-ENUM-NAME-SPELLING, BRANCH-CLOSED-ENUM-WIRE-CODE, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-ADMITTED, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-REFUSED, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-ADMITTED, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-REFUSED, BRANCH-CLOSED-SET-ORDER
/// // Contract: closed settings enums order strictly ascending in ALL, round-trip canonical spellings and nonzero wire codes, and refuse unknown names and zero/out-of-range wire codes.
/// // Arrange: IpcOperatorEscalationSettingsDomain::ALL, known spelling "transport", known wire code 3_u8, unknown spelling "remote", and reserved wire code 0_u8.
/// // Act: inspect ALL order, call name, wire_code, try_from_name, and try_from_wire_code on admitted and refused inputs.
/// // Assert: ALL is strictly ascending, "transport" and 3_u8 admit Transport with exact name() and wire_code(), and unknown name / 0_u8 return typed UnknownIdentifierName / UnknownWireCode refusals.
/// use adapter_operator_escalation_ipc::settings::{
///     IpcOperatorEscalationSettingsDomain, IpcOperatorEscalationSettingsError,
/// };
///
/// // Arrange
/// let all = IpcOperatorEscalationSettingsDomain::ALL;
///
/// // Act
/// let by_name = IpcOperatorEscalationSettingsDomain::try_from_name("transport")?;
/// let by_code = IpcOperatorEscalationSettingsDomain::try_from_wire_code(3_u8)?;
/// let bad_name = IpcOperatorEscalationSettingsDomain::try_from_name("remote");
/// let bad_code = IpcOperatorEscalationSettingsDomain::try_from_wire_code(0_u8);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()));
/// assert_eq!(by_name, IpcOperatorEscalationSettingsDomain::Transport);
/// assert_eq!(by_name.name(), "transport");
/// assert_eq!(by_name.wire_code(), 3_u8);
/// assert_eq!(by_code, IpcOperatorEscalationSettingsDomain::Transport);
/// assert_eq!(
///     bad_name,
///     Err(IpcOperatorEscalationSettingsError::UnknownIdentifierName {
///         domain: IpcOperatorEscalationSettingsDomain::Domain,
///         unrecognized_name: "remote".to_owned(),
///     }),
/// );
/// assert_eq!(
///     bad_code,
///     Err(IpcOperatorEscalationSettingsError::UnknownWireCode {
///         domain: IpcOperatorEscalationSettingsDomain::Domain,
///         wire_code: 0_u8,
///     }),
/// );
/// # Ok::<(), IpcOperatorEscalationSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcOperatorEscalationSettingsDomain {
    /// Domain of [`IpcOperatorEscalationSettingsDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`IpcOperatorEscalationSettingsSchemaVersion`] (`"schema"`, wire code `2_u8`).
    Schema,
    /// Domain of [`EscalationSinkTransportKind`] (`"transport"`, wire code `3_u8`).
    Transport,
    /// Domain of [`IpcOperatorEscalationSettingsField`] (`"field"`, wire code `4_u8`).
    Field,
    /// Domain of [`SettingsJsonValueKind`] (`"value_kind"`, wire code `5_u8`).
    ValueKind,
}

/// Two-arm boundary admission return type for [`IpcOperatorEscalationSettingsDomain`].
pub type IpcOperatorEscalationSettingsDomainAdmissionReturn =
    Result<IpcOperatorEscalationSettingsDomain, IpcOperatorEscalationSettingsError>;

/// Closed additive configuration-document schema version identifier (`1_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcOperatorEscalationSettingsSchemaVersion {
    /// Initial configuration document schema (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`IpcOperatorEscalationSettingsSchemaVersion`].
pub type IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn =
    Result<IpcOperatorEscalationSettingsSchemaVersion, IpcOperatorEscalationSettingsError>;

/// Closed local-only IPC sink transport identifier (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationSinkTransportKind {
    /// Local POSIX Unix domain socket path (`"unix_domain_socket"`, wire code `1_u8`).
    UnixDomainSocket,
    /// Local Windows named pipe under `\\.\pipe\` (`"windows_named_pipe"`, wire code `2_u8`).
    WindowsNamedPipe,
}

/// Two-arm boundary admission return type for [`EscalationSinkTransportKind`].
pub type EscalationSinkTransportKindAdmissionReturn =
    Result<EscalationSinkTransportKind, IpcOperatorEscalationSettingsError>;

/// Closed identifier typing every declared JSON key in IPC operator-escalation settings (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcOperatorEscalationSettingsField {
    /// Required schema version key (`"schema_version"`, wire code `1_u8`).
    SchemaVersion,
    /// Required local IPC sink transport key (`"sink_transport"`, wire code `2_u8`).
    SinkTransport,
    /// Required local IPC sink endpoint address key (`"sink_endpoint"`, wire code `3_u8`).
    SinkEndpoint,
    /// Optional pre-parse alert frame byte ceiling key (`"max_alert_frame_bytes"`, wire code `4_u8`).
    MaxAlertFrameBytes,
    /// Optional pre-parse receipt frame byte ceiling key (`"max_receipt_frame_bytes"`, wire code `5_u8`).
    MaxReceiptFrameBytes,
    /// Optional operational call deadline key in milliseconds (`"call_deadline_millis"`, wire code `6_u8`).
    CallDeadlineMillis,
}

/// Two-arm boundary admission return type for [`IpcOperatorEscalationSettingsField`].
pub type IpcOperatorEscalationSettingsFieldAdmissionReturn =
    Result<IpcOperatorEscalationSettingsField, IpcOperatorEscalationSettingsError>;

/// Closed identifier typing expected JSON value kinds in `InvalidFieldType` refusals (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsJsonValueKind {
    /// JSON string scalar (`"text"`, wire code `1_u8`).
    Text,
    /// Non-negative JSON integer scalar (`"unsigned_integer"`, wire code `2_u8`).
    UnsignedInteger,
}

/// Two-arm boundary admission return type for [`SettingsJsonValueKind`].
pub type SettingsJsonValueKindAdmissionReturn =
    Result<SettingsJsonValueKind, IpcOperatorEscalationSettingsError>;

/// Boundary constructor parameters for [`EscalationSinkEndpoint::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationSinkEndpointParams {
    /// Declared local IPC sink transport governing endpoint syntax and length bounds.
    pub transport: EscalationSinkTransportKind,
    /// Untrusted local IPC sink address narrowed at the boundary.
    pub address: String,
}

/// Validated local-only IPC operator-escalation sink endpoint (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, RO-05, BRANCH-SINK-ENDPOINT-VALID, BRANCH-SINK-ENDPOINT-INSPECT, BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX
/// // Contract: EscalationSinkEndpoint::try_new admits canonical local Unix socket endpoints, exposes transport and address without mutation, and refuses remote UNC named-pipe paths.
/// // Arrange: a valid local Unix socket path and a remote UNC Windows named-pipe path.
/// // Act: construct both through EscalationSinkEndpoint::try_new and inspect the valid endpoint.
/// // Assert: the local Unix socket admits and exposes exact transport/address; the remote UNC path returns SinkEndpointForbiddenSyntax.
/// use adapter_operator_escalation_ipc::settings::{
///     EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
///     IpcOperatorEscalationSettingsError,
/// };
///
/// // Arrange
/// let valid_params = EscalationSinkEndpointParams {
///     transport: EscalationSinkTransportKind::UnixDomainSocket,
///     address: "/run/chaintorrent/escalation.sock".to_owned(),
/// };
/// let remote_unc = EscalationSinkEndpointParams {
///     transport: EscalationSinkTransportKind::WindowsNamedPipe,
///     address: r"\\remote-host\pipe\escalation".to_owned(),
/// };
///
/// // Act
/// let endpoint = EscalationSinkEndpoint::try_new(valid_params)?;
/// let refused = EscalationSinkEndpoint::try_new(remote_unc);
///
/// // Assert
/// assert_eq!(endpoint.transport(), EscalationSinkTransportKind::UnixDomainSocket);
/// assert_eq!(endpoint.address(), "/run/chaintorrent/escalation.sock");
/// assert_eq!(
///     refused,
///     Err(IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
///         transport: EscalationSinkTransportKind::WindowsNamedPipe,
///     }),
/// );
/// # Ok::<(), IpcOperatorEscalationSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationSinkEndpoint {
    pub(super) transport: EscalationSinkTransportKind,
    pub(super) address: String,
}

/// Two-arm boundary construction return type for [`EscalationSinkEndpoint::try_new`].
pub type EscalationSinkEndpointReturn =
    Result<EscalationSinkEndpoint, IpcOperatorEscalationSettingsError>;

/// Boundary constructor parameters for [`IpcOperatorEscalationSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcOperatorEscalationSettingsParams {
    /// Admitted additive configuration document schema version.
    pub schema_version: IpcOperatorEscalationSettingsSchemaVersion,
    /// Validated local-only IPC sink endpoint.
    pub sink_endpoint: EscalationSinkEndpoint,
    /// Requested pre-parse alert frame byte ceiling.
    pub max_alert_frame_bytes: usize,
    /// Requested pre-parse acknowledgement-receipt frame byte ceiling.
    pub max_receipt_frame_bytes: usize,
    /// Requested operational call deadline in milliseconds.
    pub call_deadline_millis: u64,
}

/// Infallible constructor parameters for [`IpcOperatorEscalationSettings::new_with_defaults`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcOperatorEscalationDefaultSettingsParams {
    /// Admitted additive configuration document schema version.
    pub schema_version: IpcOperatorEscalationSettingsSchemaVersion,
    /// Validated local-only IPC sink endpoint.
    pub sink_endpoint: EscalationSinkEndpoint,
}

/// Validated operational settings value for `OperatorEscalationIdentifier::Ipc` (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, RO-05, BRANCH-SETTINGS-NEW-WITH-DEFAULTS, BRANCH-SETTINGS-TRY-NEW-VALID, BRANCH-SETTINGS-INSPECT-PROPERTIES
/// // Contract: IpcOperatorEscalationSettings::new_with_defaults seals shipped defaults infallibly, try_new admits explicit in-bounds settings, and accessors expose OperatorEscalationIdentifier::Ipc and Duration.
/// // Arrange: a validated Unix socket EscalationSinkEndpoint and default vs explicit parameter structs.
/// // Act: construct via new_with_defaults and try_new and inspect all accessors.
/// // Assert: default settings seal shipped defaults; explicit settings preserve exact bounds and member_identifier() == OperatorEscalationIdentifier::Ipc.
/// use std::time::Duration;
///
/// use adapter_operator_escalation_ipc::settings::{
///     DEFAULT_ESCALATION_ALERT_FRAME_BYTES, DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS,
///     DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES, EscalationSinkEndpoint, EscalationSinkEndpointParams,
///     EscalationSinkTransportKind, IpcOperatorEscalationDefaultSettingsParams,
///     IpcOperatorEscalationSettings, IpcOperatorEscalationSettingsError,
///     IpcOperatorEscalationSettingsParams, IpcOperatorEscalationSettingsSchemaVersion,
///     MIN_ESCALATION_ALERT_FRAME_BYTES, MIN_ESCALATION_CALL_DEADLINE_MILLIS,
///     MIN_ESCALATION_RECEIPT_FRAME_BYTES,
/// };
/// use operator_escalation_port::declaration::OperatorEscalationIdentifier;
///
/// // Arrange
/// let endpoint = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
///     transport: EscalationSinkTransportKind::UnixDomainSocket,
///     address: "/run/chaintorrent/escalation.sock".to_owned(),
/// })?;
///
/// // Act
/// let defaults = IpcOperatorEscalationSettings::new_with_defaults(
///     IpcOperatorEscalationDefaultSettingsParams {
///         schema_version: IpcOperatorEscalationSettingsSchemaVersion::V1,
///         sink_endpoint: endpoint.clone(),
///     },
/// );
/// let explicit = IpcOperatorEscalationSettings::try_new(IpcOperatorEscalationSettingsParams {
///     schema_version: IpcOperatorEscalationSettingsSchemaVersion::V1,
///     sink_endpoint: endpoint.clone(),
///     max_alert_frame_bytes: MIN_ESCALATION_ALERT_FRAME_BYTES,
///     max_receipt_frame_bytes: MIN_ESCALATION_RECEIPT_FRAME_BYTES,
///     call_deadline_millis: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
/// })?;
///
/// // Assert
/// assert_eq!(defaults.member_identifier(), OperatorEscalationIdentifier::Ipc);
/// assert_eq!(defaults.schema_version(), IpcOperatorEscalationSettingsSchemaVersion::V1);
/// assert_eq!(defaults.sink_endpoint(), &endpoint);
/// assert_eq!(defaults.max_alert_frame_bytes(), DEFAULT_ESCALATION_ALERT_FRAME_BYTES);
/// assert_eq!(defaults.max_receipt_frame_bytes(), DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES);
/// assert_eq!(defaults.call_deadline_millis(), DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS);
/// assert_eq!(defaults.call_deadline(), Duration::from_millis(DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS));
/// assert_eq!(explicit.member_identifier(), OperatorEscalationIdentifier::Ipc);
/// assert_eq!(explicit.schema_version(), IpcOperatorEscalationSettingsSchemaVersion::V1);
/// assert_eq!(explicit.sink_endpoint(), &endpoint);
/// assert_eq!(explicit.max_alert_frame_bytes(), MIN_ESCALATION_ALERT_FRAME_BYTES);
/// assert_eq!(explicit.max_receipt_frame_bytes(), MIN_ESCALATION_RECEIPT_FRAME_BYTES);
/// assert_eq!(explicit.call_deadline_millis(), MIN_ESCALATION_CALL_DEADLINE_MILLIS);
/// assert_eq!(explicit.call_deadline(), Duration::from_millis(MIN_ESCALATION_CALL_DEADLINE_MILLIS));
/// # Ok::<(), IpcOperatorEscalationSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcOperatorEscalationSettings {
    pub(super) schema_version: IpcOperatorEscalationSettingsSchemaVersion,
    pub(super) sink_endpoint: EscalationSinkEndpoint,
    pub(super) max_alert_frame_bytes: usize,
    pub(super) max_receipt_frame_bytes: usize,
    pub(super) call_deadline_millis: u64,
}

/// Two-arm boundary construction return type for [`IpcOperatorEscalationSettings::try_new`].
pub type IpcOperatorEscalationSettingsReturn =
    Result<IpcOperatorEscalationSettings, IpcOperatorEscalationSettingsError>;

/// Fieldless collaborator dependencies slot for [`super::admit_ipc_operator_escalation_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitIpcOperatorEscalationSettingsDeps {}

/// Fieldless trusted caller parameters slot for [`super::admit_ipc_operator_escalation_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitIpcOperatorEscalationSettingsParams {}

/// Success arm returned by [`super::admit_ipc_operator_escalation_settings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitIpcOperatorEscalationSettingsSuccessReturn {
    /// Sealed operational settings value for `OperatorEscalationIdentifier::Ipc`.
    pub settings: IpcOperatorEscalationSettings,
}

/// Two-arm outcome returned by [`super::admit_ipc_operator_escalation_settings`].
pub type AdmitIpcOperatorEscalationSettingsReturn =
    Result<AdmitIpcOperatorEscalationSettingsSuccessReturn, IpcOperatorEscalationSettingsError>;

/// Standalone four-slot validating function signature for [`super::admit_ipc_operator_escalation_settings`].
pub type AdmitIpcOperatorEscalationSettingsFn = fn(
    &AdmitIpcOperatorEscalationSettingsDeps,
    AdmitIpcOperatorEscalationSettingsParams,
    serde_json::Value,
) -> AdmitIpcOperatorEscalationSettingsReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal for `OperatorEscalationIdentifier::Ipc` settings admission (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, RO-05, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-NONE
/// // Contract: IpcOperatorEscalationSettingsError renders secret-free diagnostics naming operator_escalation_ipc and closed-set spellings and returns None from std::error::Error::source().
/// // Arrange: a SinkEndpointForbiddenSyntax refusal and a SettingOutOfBounds refusal.
/// // Act: format both through Display and query std::error::Error::source().
/// // Assert: Display identifies operator_escalation_ipc and canonical field/transport names without secrets, and source() is None.
/// use std::error::Error;
///
/// use adapter_operator_escalation_ipc::settings::{
///     EscalationSinkTransportKind, IpcOperatorEscalationSettingsError,
///     IpcOperatorEscalationSettingsField, MAX_ESCALATION_CALL_DEADLINE_MILLIS,
///     MIN_ESCALATION_CALL_DEADLINE_MILLIS,
/// };
///
/// // Arrange
/// let syntax_err = IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax {
///     transport: EscalationSinkTransportKind::WindowsNamedPipe,
/// };
/// let bounds_err = IpcOperatorEscalationSettingsError::SettingOutOfBounds {
///     field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
///     actual_value: 10,
///     min_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
///     max_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS,
/// };
///
/// // Act
/// let syntax_text = syntax_err.to_string();
/// let bounds_text = bounds_err.to_string();
///
/// // Assert
/// assert!(syntax_text.contains("operator_escalation_ipc"));
/// assert!(syntax_text.contains("windows_named_pipe"));
/// assert!(bounds_text.contains("call_deadline_millis"));
/// assert!(syntax_err.source().is_none());
/// assert!(bounds_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcOperatorEscalationSettingsError {
    /// Boundary identifier text matched no variant in `domain`.
    UnknownIdentifierName {
        /// Closed settings domain whose spelling table rejected `unrecognized_name`.
        domain: IpcOperatorEscalationSettingsDomain,
        /// Rejected identifier spelling text.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Closed settings domain whose wire-code table rejected `wire_code`.
        domain: IpcOperatorEscalationSettingsDomain,
        /// Rejected `u8` wire code.
        wire_code: u8,
    },
    /// Untrusted settings JSON root was not a JSON object.
    DocumentNotJsonObject,
    /// Untrusted settings JSON object contained an unrecognized key.
    UnknownSettingsField {
        /// Earliest sorted unrecognized JSON key name.
        field_name: String,
    },
    /// Required settings field was absent from the JSON object.
    MissingRequiredField {
        /// Missing required settings field.
        field: IpcOperatorEscalationSettingsField,
    },
    /// Present settings field carried an incompatible JSON value type.
    InvalidFieldType {
        /// Settings field whose JSON value had an incompatible type.
        field: IpcOperatorEscalationSettingsField,
        /// Required JSON value kind for `field`.
        expected_kind: SettingsJsonValueKind,
    },
    /// Numeric setting lay outside its declared inclusive operational bounds.
    SettingOutOfBounds {
        /// Out-of-bounds numeric settings field.
        field: IpcOperatorEscalationSettingsField,
        /// Observed numeric value.
        actual_value: u64,
        /// Inclusive minimum admitted value.
        min_value: u64,
        /// Inclusive maximum admitted value.
        max_value: u64,
    },
    /// Local IPC sink endpoint string was empty.
    EmptySinkEndpoint {
        /// Declared local IPC sink transport.
        transport: EscalationSinkTransportKind,
    },
    /// Local IPC sink endpoint had leading/trailing whitespace or contained an ASCII control character.
    SinkEndpointWhitespaceOrControl {
        /// Declared local IPC sink transport.
        transport: EscalationSinkTransportKind,
    },
    /// Local IPC sink endpoint UTF-8 byte length lay outside the transport's inclusive bounds.
    SinkEndpointLengthOutOfBounds {
        /// Declared local IPC sink transport.
        transport: EscalationSinkTransportKind,
        /// Observed endpoint byte length.
        actual_bytes: usize,
        /// Inclusive minimum byte length for `transport`.
        min_bytes: usize,
        /// Inclusive maximum byte length for `transport`.
        max_bytes: usize,
    },
    /// Local IPC sink endpoint violated local-only canonical syntax (network URL, credential delimiter, remote UNC host, traversal, or forbidden pipe character).
    SinkEndpointForbiddenSyntax {
        /// Declared local IPC sink transport.
        transport: EscalationSinkTransportKind,
    },
}

/// Boxed `proptest` strategy producing valid or malformed `serde_json::Value` settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type IpcOperatorEscalationSettingsJsonStrategy = BoxedStrategy<serde_json::Value>;

/// Persisted reduced regression fixture replayed ahead of seeded `proptest` samples (`XA-04`, `RO-05`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcOperatorEscalationSettingsRegressionCase {
    /// Unique descriptive name identifying this persisted regression case.
    pub case_name: String,
    /// Reduced raw UTF-8 JSON bytes replayed against [`super::admit_ipc_operator_escalation_settings`].
    pub raw_json_bytes: Vec<u8>,
}
