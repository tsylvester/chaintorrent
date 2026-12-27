//! Public constants, closed-set identifiers, validated value objects, constructor parameter structs, return aliases, and error surface for [`super`].

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPrivilegeScope, FirewallRuleLabel, MAX_FIREWALL_PORT,
};

/// Maximum raw UTF-8 JSON byte length and serialized `serde_json::Value` byte ceiling admitted for Linux firewall settings (`4_096` bytes; `XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Maximum key count permitted in the root settings object or nested `admitted_port_envelope` object (`16` keys; `XA-01`).
pub const MAX_SETTINGS_OBJECT_KEYS: usize = 16;

/// Maximum JSON container nesting depth admitted for Linux firewall settings (`2` levels: root object plus nested `admitted_port_envelope`; `XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 2;

/// Minimum byte length of a validated [`LinuxFirewallChainName`] (`1`).
pub const MIN_LINUX_CHAIN_NAME_BYTES: usize = 1;

/// Maximum byte length of a validated [`LinuxFirewallChainName`] (`64`).
pub const MAX_LINUX_CHAIN_NAME_BYTES: usize = 64;

/// Default Linux `nftables`/`ufw` chain name (`"chaintorrent_ingress"`).
pub const DEFAULT_LINUX_CHAIN_NAME: &str = "chaintorrent_ingress";

/// Minimum byte length of a validated [`LinuxFirewallRulePrefix`] (`1`).
pub const MIN_RULE_LABEL_PREFIX_BYTES: usize = 1;

/// Maximum byte length of a validated [`LinuxFirewallRulePrefix`] (`64`, strictly below `MAX_FIREWALL_RULE_LABEL_BYTES` `128`).
pub const MAX_RULE_LABEL_PREFIX_BYTES: usize = 64;

/// Default Linux host firewall rule-label prefix (`"chaintorrent.linux"`).
pub const DEFAULT_RULE_LABEL_PREFIX: &str = "chaintorrent.linux";

/// Default inclusive lower bound of the Linux listening port-range envelope (`49_152_u16`, IANA dynamic unprivileged range start).
pub const DEFAULT_ENVELOPE_START_PORT: u16 = 49_152_u16;

/// Default inclusive upper bound of the Linux listening port-range envelope (`65_535_u16`).
pub const DEFAULT_ENVELOPE_END_PORT: u16 = MAX_FIREWALL_PORT;

/// Minimum explicit multi-port rule span ceiling (`1_u16`).
pub const MIN_MAX_EXPLICIT_RANGE_PORTS: u16 = 1_u16;

/// Default explicit multi-port rule span ceiling (`16_u16`, within `1..=64`).
pub const DEFAULT_MAX_EXPLICIT_RANGE_PORTS: u16 = 16_u16;

/// Default operator consent policy (`FirewallConsentPolicy::Prompt`, canonical `"prompt"` under `SI-19`/`ST-06`).
pub const DEFAULT_CONSENT_POLICY: FirewallConsentPolicy = FirewallConsentPolicy::Prompt;

/// Default privilege-boundary scope matching Linux `nftables`/`ufw` rule mutation posture (`FirewallPrivilegeScope::ElevatedSystemRule`).
pub const DEFAULT_PRIVILEGE_SCOPE: FirewallPrivilegeScope =
    FirewallPrivilegeScope::ElevatedSystemRule;

/// Default automatic port-mapping policy (`FirewallPortMappingPolicy::On`, canonical `"on"` under `ST-06`).
pub const DEFAULT_PORT_MAPPING_POLICY: FirewallPortMappingPolicy = FirewallPortMappingPolicy::On;

/// Default privileged system port (`1..=1_023`) admission posture (`false`).
pub const DEFAULT_ALLOW_PRIVILEGED_PORTS: bool = false;

/// Minimum OS firewall call deadline in milliseconds (`100_u64`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100_u64;

/// Default OS firewall call deadline in milliseconds (`10_000_u64`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 10_000_u64;

/// Maximum OS firewall call deadline in milliseconds (`120_000_u64`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 120_000_u64;

/// Closed Linux host firewall backend identifier (`"nftables"` default, `"ufw"` desktop host option).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-BACKEND-SPELLING, BRANCH-BACKEND-ADMIT-KNOWN, BRANCH-BACKEND-REFUSE-UNKNOWN
/// // Contract: LinuxFirewallBackend round-trips canonical spellings via try_from_name and refuses unknown backend names.
/// // Arrange: LinuxFirewallBackend::Nftables and unknown name "iptables".
/// // Act: read name(), admit "nftables", and attempt admission of "iptables".
/// // Assert: "nftables" admits Nftables and "iptables" fails with UnknownBackendName.
/// use adapter_firewall_linux::settings::{LinuxFirewallBackend, LinuxFirewallSettingsError};
///
/// // Arrange
/// let backend = LinuxFirewallBackend::Nftables;
///
/// // Act
/// let spelling = backend.name();
/// let admitted = LinuxFirewallBackend::try_from_name(spelling)?;
/// let rejected = LinuxFirewallBackend::try_from_name("iptables");
///
/// // Assert
/// assert_eq!(spelling, "nftables");
/// assert_eq!(admitted, LinuxFirewallBackend::Nftables);
/// assert_eq!(
///     rejected,
///     Err(LinuxFirewallSettingsError::UnknownBackendName {
///         unrecognized_name: "iptables".to_owned(),
///     })
/// );
/// # Ok::<(), LinuxFirewallSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallBackend {
    #[default]
    Nftables,
    Ufw,
}

/// Two-arm boundary admission return type for [`LinuxFirewallBackend`].
pub type LinuxFirewallBackendAdmissionReturn =
    Result<LinuxFirewallBackend, LinuxFirewallSettingsError>;

/// Closed top-level JSON configuration key identifier for Linux firewall settings (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallSettingsField {
    Backend,
    ChainName,
    RuleLabelPrefix,
    AdmittedPortEnvelope,
    MaxExplicitRangePorts,
    AllowPrivilegedPorts,
    ConsentPolicy,
    PrivilegeScope,
    PortMappingPolicy,
    CallDeadlineMillis,
}

/// Two-arm boundary admission return type for [`LinuxFirewallSettingsField`].
pub type LinuxFirewallSettingsFieldAdmissionReturn =
    Result<LinuxFirewallSettingsField, LinuxFirewallSettingsError>;

/// Closed nested `admitted_port_envelope` JSON key identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxFirewallPortEnvelopeField {
    StartPort,
    EndPort,
}

/// Two-arm boundary admission return type for [`LinuxFirewallPortEnvelopeField`].
pub type LinuxFirewallPortEnvelopeFieldAdmissionReturn =
    Result<LinuxFirewallPortEnvelopeField, LinuxFirewallSettingsError>;

/// Constructor input parameters for [`LinuxFirewallChainName::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallChainNameConstructorParams {
    /// Candidate Linux `nftables`/`ufw` chain name (`1..=64` bytes, `[A-Za-z0-9][A-Za-z0-9._-]*`).
    pub name: String,
}

/// Validated non-empty OS-safe Linux firewall chain name bounded to `1..=64` ASCII identifier bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallChainName {
    pub(super) name: String,
}

/// Two-arm return type for [`LinuxFirewallChainName::try_new`].
pub type LinuxFirewallChainNameReturn = Result<LinuxFirewallChainName, LinuxFirewallSettingsError>;

/// Constructor input parameters for [`LinuxFirewallRulePrefix::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallRulePrefixConstructorParams {
    /// Candidate rule-label prefix (`1..=64` bytes, valid [`FirewallRuleLabel`] syntax).
    pub prefix: String,
}

/// Validated Linux host firewall rule-label prefix bounded to `1..=64` bytes over [`FirewallRuleLabel`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallRulePrefix {
    pub(super) label: FirewallRuleLabel,
}

/// Two-arm return type for [`LinuxFirewallRulePrefix::try_new`].
pub type LinuxFirewallRulePrefixReturn =
    Result<LinuxFirewallRulePrefix, LinuxFirewallSettingsError>;

/// Constructor input parameters for [`LinuxFirewallCallDeadline::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallCallDeadlineConstructorParams {
    /// Candidate OS firewall call deadline in milliseconds (`100..=120_000`).
    pub millis: u64,
}

/// Validated bounded Linux OS firewall call deadline (`100..=120_000` ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallCallDeadline {
    pub(super) millis: u64,
}

/// Two-arm return type for [`LinuxFirewallCallDeadline::try_new`].
pub type LinuxFirewallCallDeadlineReturn =
    Result<LinuxFirewallCallDeadline, LinuxFirewallSettingsError>;

/// Constructor input parameters for [`LinuxFirewallSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallSettingsConstructorParams {
    /// Linux host firewall backend (`nftables` or `ufw`).
    pub backend: LinuxFirewallBackend,
    /// Validated Linux firewall chain name.
    pub chain_name: LinuxFirewallChainName,
    /// Validated rule-label prefix.
    pub rule_label_prefix: LinuxFirewallRulePrefix,
    /// Validated inclusive listening port-range envelope.
    pub admitted_port_envelope: FirewallPortRange,
    /// Maximum contiguous ports permitted on an explicit multi-port rule.
    pub max_explicit_range_ports: u16,
    /// Whether privileged system ports (`1..=1_023`) are permitted under elevated scope.
    pub allow_privileged_ports: bool,
    /// Operator consent policy (`SI-19`/`ST-06`).
    pub consent_policy: FirewallConsentPolicy,
    /// Privilege-boundary scope (`SI-19`).
    pub privilege_scope: FirewallPrivilegeScope,
    /// Automatic port-mapping policy (`ST-06`).
    pub port_mapping_policy: FirewallPortMappingPolicy,
    /// Bounded OS firewall call deadline.
    pub call_deadline: LinuxFirewallCallDeadline,
}

/// Validated holder-scoped Linux host firewall adapter settings for `FirewallIdentifier::Linux` (`XA-01`, `SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-19, ST-06, BRANCH-SETTINGS-VALID-AND-DEFAULT, BRANCH-ADMIT-VALUE-VALID
/// // Contract: default_settings and admit_linux_firewall_settings on an empty JSON object both yield canonical fail-closed Linux defaults.
/// // Arrange: an empty JSON object document `{}`.
/// // Act: call LinuxFirewallSettings::default_settings() and admit_linux_firewall_settings(&document).
/// // Assert: admitted settings equal default_settings() and report FirewallIdentifier::Linux.
/// use adapter_firewall_linux::settings::{
///     LinuxFirewallBackend, LinuxFirewallSettings, LinuxFirewallSettingsError,
///     admit_linux_firewall_settings,
/// };
/// use firewall_port::declaration::{
///     FirewallConsentPolicy, FirewallIdentifier, FirewallPortMappingPolicy,
///     FirewallPrivilegeScope,
/// };
///
/// // Arrange
/// let document = serde_json::json!({});
///
/// // Act
/// let defaults = LinuxFirewallSettings::default_settings();
/// let admitted = admit_linux_firewall_settings(&document)?;
///
/// // Assert
/// assert_eq!(admitted, defaults);
/// assert_eq!(admitted.member_identifier(), FirewallIdentifier::Linux);
/// assert_eq!(admitted.backend(), LinuxFirewallBackend::Nftables);
/// assert_eq!(admitted.consent_policy(), FirewallConsentPolicy::Prompt);
/// assert_eq!(
///     admitted.privilege_scope(),
///     FirewallPrivilegeScope::ElevatedSystemRule
/// );
/// assert_eq!(
///     admitted.port_mapping_policy(),
///     FirewallPortMappingPolicy::On
/// );
/// # Ok::<(), LinuxFirewallSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxFirewallSettings {
    pub(super) backend: LinuxFirewallBackend,
    pub(super) chain_name: LinuxFirewallChainName,
    pub(super) rule_label_prefix: LinuxFirewallRulePrefix,
    pub(super) admitted_port_envelope: FirewallPortRange,
    pub(super) max_explicit_range_ports: u16,
    pub(super) allow_privileged_ports: bool,
    pub(super) consent_policy: FirewallConsentPolicy,
    pub(super) privilege_scope: FirewallPrivilegeScope,
    pub(super) port_mapping_policy: FirewallPortMappingPolicy,
    pub(super) call_deadline: LinuxFirewallCallDeadline,
}

/// Two-arm return type for [`LinuxFirewallSettings::try_new`], [`super::admit_linux_firewall_settings`], and [`super::admit_linux_firewall_settings_bytes`].
pub type LinuxFirewallSettingsReturn = Result<LinuxFirewallSettings, LinuxFirewallSettingsError>;

/// Distinct pre-fold configuration refusal surface for Linux host firewall settings (`XA-01`, `SI-19`, `ST-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxFirewallSettingsError {
    /// Upstream [`FirewallDeclarationError`] surfaced unchanged with `source()` delegation.
    FirewallDeclaration(FirewallDeclarationError),
    /// Raw or serialized JSON settings document exceeded [`MAX_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsMaximumBytes {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Raw input bytes were not valid UTF-8 JSON syntax.
    InvalidJsonEncoding,
    /// JSON settings document exceeded [`MAX_SETTINGS_JSON_DEPTH`].
    DocumentExceedsMaximumDepth { max_depth: usize },
    /// Root JSON settings document was not a JSON object.
    DocumentNotJsonObject,
    /// Root or nested `admitted_port_envelope` object exceeded [`MAX_SETTINGS_OBJECT_KEYS`].
    TooManyObjectKeys { actual_keys: usize, max_keys: usize },
    /// Unrecognized top-level JSON configuration key.
    UnknownSettingKey { key: String },
    /// Unrecognized nested `admitted_port_envelope` JSON key.
    UnknownPortEnvelopeKey { key: String },
    /// Known top-level field carried a mismatched JSON value type.
    InvalidFieldType { field: LinuxFirewallSettingsField },
    /// Known nested `admitted_port_envelope` field carried a non-integer JSON value type.
    InvalidPortEnvelopeFieldType {
        field: LinuxFirewallPortEnvelopeField,
    },
    /// Required nested `admitted_port_envelope` key was omitted.
    MissingPortEnvelopeField {
        field: LinuxFirewallPortEnvelopeField,
    },
    /// Non-negative top-level integer exceeded `u16::MAX`.
    IntegerOutOfU16Range { field: LinuxFirewallSettingsField },
    /// Non-negative nested port integer exceeded `u16::MAX`.
    PortOutOfU16Range {
        field: LinuxFirewallPortEnvelopeField,
    },
    /// Unrecognized Linux firewall backend spelling.
    UnknownBackendName { unrecognized_name: String },
    /// Candidate chain name was empty below [`MIN_LINUX_CHAIN_NAME_BYTES`].
    EmptyChainName,
    /// Candidate chain name exceeded [`MAX_LINUX_CHAIN_NAME_BYTES`].
    ChainNameExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Candidate chain name violated `[A-Za-z0-9][A-Za-z0-9._-]*` syntax at `byte_offset`.
    InvalidChainNameSyntax {
        offending_byte: u8,
        byte_offset: usize,
    },
    /// Candidate rule-label prefix exceeded [`MAX_RULE_LABEL_PREFIX_BYTES`].
    RulePrefixExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Port envelope overlapped privileged system ports `1..=1_023` while `allow_privileged_ports` was `false`.
    PrivilegedPortEnvelopeRefused {
        start_port: u16,
        min_unprivileged_port: u16,
    },
    /// `allow_privileged_ports` was `true` without [`FirewallPrivilegeScope::ElevatedSystemRule`].
    PrivilegedPortsRequireElevatedScope,
    /// `max_explicit_range_ports` was zero, exceeded `MAX_EXPLICIT_FIREWALL_PORT_SPAN`, or exceeded `envelope_port_count`.
    InvalidMaxExplicitRangePorts {
        max_explicit_range_ports: u16,
        envelope_port_count: u16,
        max_allowed_span: u16,
    },
    /// Call deadline lay outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        actual_millis: u64,
        min_millis: u64,
        max_millis: u64,
    },
}
