//! Public constants, closed-set identifiers, validated settings types, four-slot admission signatures, and refusal error surface for [`super`].

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallIdentifier, FirewallInterfaceScope,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortSelectionMode,
    FirewallPrivilegeScope, FirewallRuleLabel, FirewallTransportProtocol,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_PORT, MIN_FIREWALL_RULE_LABEL_BYTES,
    MIN_UNPRIVILEGED_FIREWALL_PORT,
};

/// Compile-time target platform fixed to [`FirewallIdentifier::Windows`] so configuration cannot rebind this adapter to another host OS.
pub const WINDOWS_FIREWALL_TARGET_PLATFORM: FirewallIdentifier = FirewallIdentifier::Windows;

/// Sole admitted additive configuration schema version (`1_u16`).
pub const WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION: u16 = 1_u16;

/// Pre-admission serialized JSON byte ceiling (`4_096` bytes) bounding untrusted `serde_json::Value` documents (`XA-01`).
pub const MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES: usize = 4_096;

/// Maximum JSON nesting depth (`4`) bounding untrusted `serde_json::Value` traversal ahead of field decoding (`XA-01`).
pub const MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH: usize = 4;

/// Minimum byte length for a Windows Defender Firewall rule-label prefix (`1` byte).
pub const MIN_WINDOWS_FIREWALL_RULE_PREFIX_BYTES: usize = MIN_FIREWALL_RULE_LABEL_BYTES;

/// Maximum byte length for a Windows Defender Firewall rule-label prefix (`64` bytes), reserving at least `64` bytes within `MAX_FIREWALL_RULE_LABEL_BYTES` (`128`) for separator and per-rule identifier suffixes.
pub const MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES: usize = 64;

/// Default Windows Defender Firewall rule-label prefix (`"chaintorrent.winfw"`).
pub const DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX: &str = "chaintorrent.winfw";

/// Default lower bound of the admitted listening port-range envelope (`1_024_u16`).
pub const DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START: u16 = MIN_UNPRIVILEGED_FIREWALL_PORT;

/// Default upper bound of the admitted listening port-range envelope (`65_535_u16`).
pub const DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END: u16 = MAX_FIREWALL_PORT;

/// Minimum explicit multi-port rule span (`1_u16`).
pub const MIN_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS: u16 = 1_u16;

/// Maximum explicit multi-port rule span (`64_u16`).
pub const MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS: u16 = MAX_EXPLICIT_FIREWALL_PORT_SPAN;

/// Default explicit multi-port rule span cap (`16_u16`).
pub const DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS: u16 = 16_u16;

/// Fail-closed default operator consent policy (`FirewallConsentPolicy::Prompt`, `SI-19`, `ST-06`).
pub const DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY: FirewallConsentPolicy =
    FirewallConsentPolicy::Prompt;

/// Fail-closed default privilege-boundary scope (`FirewallPrivilegeScope::UnprivilegedApplicationPrompt`, `SI-19`).
pub const DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE: FirewallPrivilegeScope =
    FirewallPrivilegeScope::UnprivilegedApplicationPrompt;

/// Default transport protocol scope (`FirewallTransportProtocol::TcpAndUdp`, `ST-06`).
pub const DEFAULT_WINDOWS_FIREWALL_PROTOCOL: FirewallTransportProtocol =
    FirewallTransportProtocol::TcpAndUdp;

/// Default listening-port selection posture (`FirewallPortSelectionMode::Random`, `ST-06`).
pub const DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE: FirewallPortSelectionMode =
    FirewallPortSelectionMode::Random;

/// Default host network interface binding scope (`FirewallInterfaceScope::All`, `ST-06`).
pub const DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE: FirewallInterfaceScope =
    FirewallInterfaceScope::All;

/// Default automatic port-mapping policy (`FirewallPortMappingPolicy::On`, `ST-06`).
pub const DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY: FirewallPortMappingPolicy =
    FirewallPortMappingPolicy::On;

/// Fail-closed default Windows Defender Firewall network profile mask (`WindowsFirewallProfileScope::PrivateOnly`), preventing exposure on untrusted `Public` networks unless explicitly configured.
pub const DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE: WindowsFirewallProfileScope =
    WindowsFirewallProfileScope::PrivateOnly;

/// Minimum Windows Defender Firewall COM/API call deadline (`500` ms).
pub const MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS: u64 = 500_u64;

/// Maximum Windows Defender Firewall COM/API call deadline (`60_000` ms).
pub const MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS: u64 = 60_000_u64;

/// Default Windows Defender Firewall COM/API call deadline (`10_000` ms).
pub const DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS: u64 = 10_000_u64;

/// Closed identifier classifying the Windows Defender Firewall network profile mask bound by admitted rules.
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-CLOSED-SET-ORDER-AND-WIRE-CODE, BRANCH-CLOSED-SET-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ADMIT-KNOWN-NAME, BRANCH-CLOSED-SET-REFUSE-UNKNOWN-NAME
/// // Contract: WindowsFirewallProfileScope round-trips canonical spellings and wire codes and fails closed on unknown inputs with WindowsFirewallSettingsDomain::ProfileScope.
/// // Arrange: PrivateOnly, known wire code 1_u8, unknown wire code 99_u8, and unknown name "public_only".
/// // Act: read name() and wire_code(), admit known wire code and name, and attempt unknown wire code and name.
/// // Assert: known inputs admit PrivateOnly; unknown inputs return UnknownWireCode and UnknownName tagged with ProfileScope.
/// use adapter_firewall_windows::settings::{
///     WindowsFirewallProfileScope, WindowsFirewallSettingsDomain, WindowsFirewallSettingsError,
/// };
///
/// // Arrange
/// let scope = WindowsFirewallProfileScope::PrivateOnly;
///
/// // Act
/// let code = scope.wire_code();
/// let name = scope.name();
/// let by_code = WindowsFirewallProfileScope::try_from_wire_code(code)?;
/// let by_name = WindowsFirewallProfileScope::try_from_name(name)?;
/// let bad_code = WindowsFirewallProfileScope::try_from_wire_code(99_u8);
/// let bad_name = WindowsFirewallProfileScope::try_from_name("public_only");
///
/// // Assert
/// assert_eq!(code, 1_u8);
/// assert_eq!(name, "private_only");
/// assert_eq!(by_code, WindowsFirewallProfileScope::PrivateOnly);
/// assert_eq!(by_name, WindowsFirewallProfileScope::PrivateOnly);
/// assert_eq!(
///     bad_code,
///     Err(WindowsFirewallSettingsError::UnknownWireCode {
///         domain: WindowsFirewallSettingsDomain::ProfileScope,
///         unrecognized_code: 99_u8,
///     })
/// );
/// assert_eq!(
///     bad_name,
///     Err(WindowsFirewallSettingsError::UnknownName {
///         domain: WindowsFirewallSettingsDomain::ProfileScope,
///         unrecognized_name: "public_only".to_owned(),
///     })
/// );
/// # Ok::<(), WindowsFirewallSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsFirewallProfileScope {
    PrivateOnly,
    PrivateAndDomain,
    AllProfiles,
}

/// Two-arm boundary admission return type for [`WindowsFirewallProfileScope`].
pub type WindowsFirewallProfileScopeAdmissionReturn =
    Result<WindowsFirewallProfileScope, WindowsFirewallSettingsError>;

/// Closed identifier enumerating every admitted JSON object key in a Windows Defender Firewall settings document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsFirewallSettingsField {
    SchemaVersion,
    RuleLabelPrefix,
    PortEnvelopeStart,
    PortEnvelopeEnd,
    MaxExplicitRangePorts,
    ConsentPolicy,
    PrivilegeScope,
    DefaultProtocol,
    DefaultPortSelectionMode,
    DefaultInterfaceScope,
    DefaultPortMappingPolicy,
    ProfileScope,
    CallDeadlineMillis,
}

/// Two-arm boundary admission return type for [`WindowsFirewallSettingsField`].
pub type WindowsFirewallSettingsFieldAdmissionReturn =
    Result<WindowsFirewallSettingsField, WindowsFirewallSettingsError>;

/// Closed identifier typing local closed-set name and wire-code refusals without holding domain names as raw text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsFirewallSettingsDomain {
    ProfileScope,
    SettingsField,
    Domain,
}

/// Two-arm boundary admission return type for [`WindowsFirewallSettingsDomain`].
pub type WindowsFirewallSettingsDomainAdmissionReturn =
    Result<WindowsFirewallSettingsDomain, WindowsFirewallSettingsError>;

/// Constructor input parameters for [`WindowsFirewallSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallSettingsConstructorParams {
    /// Validated rule-label prefix further bounded to `1..=64` bytes.
    pub rule_label_prefix: FirewallRuleLabel,
    /// Validated inclusive listening port-range envelope.
    pub port_envelope: FirewallPortRange,
    /// Maximum contiguous port count permitted on one explicit multi-port firewall rule.
    pub max_explicit_range_ports: u16,
    /// Operator consent policy governing host firewall rule mutations.
    pub consent_policy: FirewallConsentPolicy,
    /// Privilege-boundary scope governing unprivileged prompts vs elevated rules.
    pub privilege_scope: FirewallPrivilegeScope,
    /// Default transport protocol scope for listening-port rules.
    pub default_protocol: FirewallTransportProtocol,
    /// Default listening-port selection posture.
    pub default_port_selection_mode: FirewallPortSelectionMode,
    /// Default host network interface binding scope.
    pub default_interface_scope: FirewallInterfaceScope,
    /// Default automatic port-mapping policy.
    pub default_port_mapping_policy: FirewallPortMappingPolicy,
    /// Windows Defender Firewall network profile mask bound by admitted rules.
    pub profile_scope: WindowsFirewallProfileScope,
    /// Bounded Windows Defender Firewall COM/API call deadline in milliseconds.
    pub call_deadline_millis: u64,
}

/// Validated owned Windows Defender Firewall adapter settings bound to [`FirewallIdentifier::Windows`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-19, ST-06, BRANCH-SETTINGS-TRY-NEW-VALID, BRANCH-ADMIT-VALID-DEFAULTS-AND-OVERRIDES
/// // Contract: admit_windows_firewall_settings narrows a versioned JSON object into validated WindowsFirewallSettings bound to FirewallIdentifier::Windows.
/// // Arrange: fieldless deps, fieldless params, and minimal JSON object {"schema_version": 1}.
/// // Act: call admit_windows_firewall_settings with the JSON object.
/// // Assert: returns Ok with Windows target platform, schema version 1, PrivateOnly profile scope, Prompt consent, and 10_000 ms deadline.
/// use adapter_firewall_windows::settings::{
///     AdmitWindowsFirewallSettingsDeps, AdmitWindowsFirewallSettingsParams,
///     DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS, DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX,
///     WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION, WINDOWS_FIREWALL_TARGET_PLATFORM,
///     WindowsFirewallProfileScope, WindowsFirewallSettingsError, admit_windows_firewall_settings,
/// };
/// use firewall_port::declaration::FirewallConsentPolicy;
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitWindowsFirewallSettingsDeps {};
/// let params = AdmitWindowsFirewallSettingsParams {};
/// let payload = json!({ "schema_version": 1 });
///
/// // Act
/// let settings = admit_windows_firewall_settings(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(settings.target_platform(), WINDOWS_FIREWALL_TARGET_PLATFORM);
/// assert_eq!(settings.schema_version(), WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION);
/// assert_eq!(settings.rule_label_prefix().as_str(), DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX);
/// assert_eq!(settings.consent_policy(), FirewallConsentPolicy::Prompt);
/// assert_eq!(settings.profile_scope(), WindowsFirewallProfileScope::PrivateOnly);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS);
/// # Ok::<(), WindowsFirewallSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsFirewallSettings {
    pub(super) rule_label_prefix: FirewallRuleLabel,
    pub(super) port_envelope: FirewallPortRange,
    pub(super) max_explicit_range_ports: u16,
    pub(super) consent_policy: FirewallConsentPolicy,
    pub(super) privilege_scope: FirewallPrivilegeScope,
    pub(super) default_protocol: FirewallTransportProtocol,
    pub(super) default_port_selection_mode: FirewallPortSelectionMode,
    pub(super) default_interface_scope: FirewallInterfaceScope,
    pub(super) default_port_mapping_policy: FirewallPortMappingPolicy,
    pub(super) profile_scope: WindowsFirewallProfileScope,
    pub(super) call_deadline_millis: u64,
}

/// Two-arm construction return type for [`WindowsFirewallSettings::try_new`].
pub type WindowsFirewallSettingsReturn =
    Result<WindowsFirewallSettings, WindowsFirewallSettingsError>;

/// Collaborator container for [`super::admit_windows_firewall_settings`] (fieldless; pure pre-fold admission calls zero collaborators).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitWindowsFirewallSettingsDeps {}

/// Static parameter container for [`super::admit_windows_firewall_settings`] (fieldless).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitWindowsFirewallSettingsParams {}

/// Two-arm boundary admission return type for [`super::admit_windows_firewall_settings`].
pub type AdmitWindowsFirewallSettingsReturn =
    Result<WindowsFirewallSettings, WindowsFirewallSettingsError>;

/// Standalone function pointer type for [`super::admit_windows_firewall_settings`].
pub type AdmitWindowsFirewallSettingsFn = fn(
    &AdmitWindowsFirewallSettingsDeps,
    AdmitWindowsFirewallSettingsParams,
    serde_json::Value,
) -> AdmitWindowsFirewallSettingsReturn;

/// Distinct pre-fold configuration refusal error for Windows Defender Firewall settings admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsFirewallSettingsError {
    /// Upstream [`FirewallDeclarationError`] from [`firewall_port::declaration`] preserved unchanged and exposed via [`std::error::Error::source`].
    FirewallDeclaration(FirewallDeclarationError),
    /// Untrusted JSON document nesting depth exceeded [`MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH`].
    DocumentDepthExceedsMaximum {
        actual_depth: usize,
        max_depth: usize,
    },
    /// Untrusted JSON document serialized byte size exceeded [`MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES`].
    DocumentSizeExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Untrusted JSON document root was not a JSON object.
    DocumentNotJsonObject,
    /// JSON object contained an unrecognized configuration key.
    UnknownSettingsField { field_name: String },
    /// JSON object omitted mandatory `schema_version`.
    MissingSchemaVersion,
    /// Decoded `schema_version` differed from [`WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        actual_version: u16,
        expected_version: u16,
    },
    /// JSON field value had an unexpected JSON type.
    FieldTypeMismatch { field: WindowsFirewallSettingsField },
    /// JSON integer field exceeded its target Rust unsigned integer bounds.
    FieldIntegerOutOfRange { field: WindowsFirewallSettingsField },
    /// Closed-set spelling admission received an unrecognized name in `domain`.
    UnknownName {
        domain: WindowsFirewallSettingsDomain,
        unrecognized_name: String,
    },
    /// Closed-set wire-code admission received an unrecognized code in `domain`.
    UnknownWireCode {
        domain: WindowsFirewallSettingsDomain,
        unrecognized_code: u8,
    },
    /// Rule-label prefix exceeded [`MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES`].
    RuleLabelPrefixExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Privileged system port `1..=1_023` was requested under [`FirewallPrivilegeScope::UnprivilegedApplicationPrompt`].
    PrivilegedPortEnvelopeRequiresElevation {
        start_port: u16,
        min_unprivileged_port: u16,
    },
    /// Explicit multi-port range cap was zero, exceeded [`MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS`], or exceeded the port envelope size.
    InvalidMaxExplicitRangePorts {
        max_explicit_range_ports: u16,
        max_allowed_span: u16,
        envelope_port_count: u16,
    },
    /// Call deadline fell outside `MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS..=MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        actual_millis: u64,
        min_millis: u64,
        max_millis: u64,
    },
}
