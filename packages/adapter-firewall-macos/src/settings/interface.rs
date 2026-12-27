//! Public constants, closed-set identifiers, validated settings value object, four-slot admission types, and pre-fold refusal error for [`super`].

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallDeclarationError, FirewallIdentifier, FirewallInterfaceScope,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortSelectionMode,
    FirewallPrivilegeScope, FirewallRuleLabel, MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_PORT,
    MIN_FIREWALL_RULE_LABEL_BYTES, MIN_UNPRIVILEGED_FIREWALL_PORT,
};

/// Fixed host firewall platform identifier owned by this macOS adapter (`FirewallIdentifier::Macos`).
pub const MACOS_FIREWALL_PLATFORM: FirewallIdentifier = FirewallIdentifier::Macos;

/// Sole admitted additive settings schema version (`1_u16`).
pub const MACOS_SETTINGS_SCHEMA_VERSION: u16 = 1_u16;

/// Pre-extraction structural byte ceiling for untrusted macOS firewall settings JSON documents (`8_192` bytes).
pub const MAX_MACOS_SETTINGS_DOCUMENT_BYTES: usize = 8_192_usize;

/// Maximum JSON nesting depth admitted during bounded iterative traversal (`4`).
pub const MAX_MACOS_SETTINGS_JSON_DEPTH: usize = 4_usize;

/// Maximum top-level JSON object key count admitted ahead of traversal (`16`).
pub const MAX_MACOS_SETTINGS_OBJECT_KEYS: usize = 16_usize;

/// Maximum byte length of a macOS `pf` anchor identifier (`63` bytes, strictly inside `MAX_FIREWALL_RULE_LABEL_BYTES`).
pub const MACOS_PF_ANCHOR_MAX_BYTES: usize = 63_usize;

/// Minimum byte length of a macOS firewall rule-label prefix (`1` byte).
pub const MIN_MACOS_RULE_PREFIX_BYTES: usize = MIN_FIREWALL_RULE_LABEL_BYTES;

/// Maximum byte length of a macOS firewall rule-label prefix (`48` bytes, reserving suffix headroom inside `MACOS_PF_ANCHOR_MAX_BYTES`).
pub const MAX_MACOS_RULE_PREFIX_BYTES: usize = 48_usize;

/// Default holder-scoped macOS `pf` anchor namespace (`"com.chaintorrent.pf"`).
pub const DEFAULT_MACOS_PF_ANCHOR_NAMESPACE: &str = "com.chaintorrent.pf";

/// Default macOS Application Firewall and `pf` rule-label prefix (`"chaintorrent.macos"`).
pub const DEFAULT_MACOS_RULE_LABEL_PREFIX: &str = "chaintorrent.macos";

/// Minimum unprivileged listening port admitted in macOS firewall envelopes (`1_024_u16`, excluding privileged ports `1..=1_023`).
pub const MIN_MACOS_ENVELOPE_PORT: u16 = MIN_UNPRIVILEGED_FIREWALL_PORT;

/// Default inclusive lower bound of the macOS listening-port envelope (`49_152_u16`).
pub const DEFAULT_MACOS_ENVELOPE_START_PORT: u16 = 49_152_u16;

/// Default inclusive upper bound of the macOS listening-port envelope (`65_535_u16`).
pub const DEFAULT_MACOS_ENVELOPE_END_PORT: u16 = MAX_FIREWALL_PORT;

/// Minimum explicit multi-port rule span (`1_u16`).
pub const MIN_MACOS_EXPLICIT_PORT_SPAN: u16 = 1_u16;

/// Maximum explicit multi-port rule span (`64_u16`).
pub const MAX_MACOS_EXPLICIT_PORT_SPAN: u16 = MAX_EXPLICIT_FIREWALL_PORT_SPAN;

/// Default maximum explicit multi-port rule span (`16_u16`).
pub const DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN: u16 = 16_u16;

/// Default listening-port selection posture (`FirewallPortSelectionMode::Random`, `ST-06`).
pub const DEFAULT_MACOS_PORT_SELECTION_MODE: FirewallPortSelectionMode =
    FirewallPortSelectionMode::Random;

/// Default host network interface binding scope (`FirewallInterfaceScope::All`, `ST-06`).
pub const DEFAULT_MACOS_INTERFACE_SCOPE: FirewallInterfaceScope = FirewallInterfaceScope::All;

/// Default automatic port-mapping posture (`FirewallPortMappingPolicy::On`, `ST-06`).
pub const DEFAULT_MACOS_PORT_MAPPING_POLICY: FirewallPortMappingPolicy =
    FirewallPortMappingPolicy::On;

/// Fail-closed default interactive operator consent policy (`FirewallConsentPolicy::Prompt`, `SI-19`, `ST-06`).
pub const DEFAULT_MACOS_CONSENT_POLICY: FirewallConsentPolicy = FirewallConsentPolicy::Prompt;

/// Least-privilege non-elevated default privilege posture (`FirewallPrivilegeScope::UnprivilegedApplicationPrompt`, `SI-19`).
pub const DEFAULT_MACOS_PRIVILEGE_SCOPE: FirewallPrivilegeScope =
    FirewallPrivilegeScope::UnprivilegedApplicationPrompt;

/// Minimum per-call deadline in milliseconds (`500` ms).
pub const MIN_MACOS_CALL_DEADLINE_MILLIS: u64 = 500_u64;

/// Maximum per-call deadline in milliseconds (`60_000` ms).
pub const MAX_MACOS_CALL_DEADLINE_MILLIS: u64 = 60_000_u64;

/// Default per-call deadline in milliseconds (`10_000` ms).
pub const DEFAULT_MACOS_CALL_DEADLINE_MILLIS: u64 = 10_000_u64;

/// Maximum bounded retry attempts (`5`).
pub const MAX_MACOS_RETRY_ATTEMPTS: u8 = 5_u8;

/// Default bounded retry attempts (`2`).
pub const DEFAULT_MACOS_RETRY_ATTEMPTS: u8 = 2_u8;

/// Minimum retry backoff delay in milliseconds (`100` ms).
pub const MIN_MACOS_RETRY_BACKOFF_MILLIS: u64 = 100_u64;

/// Maximum retry backoff delay in milliseconds (`5_000` ms).
pub const MAX_MACOS_RETRY_BACKOFF_MILLIS: u64 = 5_000_u64;

/// Default retry backoff delay in milliseconds (`250` ms).
pub const DEFAULT_MACOS_RETRY_BACKOFF_MILLIS: u64 = 250_u64;

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-identifier refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallSettingsDomain {
    /// Domain of [`MacosFirewallSettingsDomain`] itself (`1_u8`, `"domain"`).
    Domain,
    /// Domain of [`MacosFirewallSettingsField`] (`2_u8`, `"settings_field"`).
    SettingsField,
    /// Domain of [`MacosFirewallBackendMode`] (`3_u8`, `"backend_mode"`).
    BackendMode,
}

/// Two-arm boundary admission return type for [`MacosFirewallSettingsDomain`].
pub type MacosFirewallSettingsDomainAdmissionReturn =
    Result<MacosFirewallSettingsDomain, MacosFirewallSettingsError>;

/// Closed identifier covering every admitted JSON key in macOS firewall settings documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallSettingsField {
    /// Required schema version key (`1_u8`, `"schema_version"`).
    SchemaVersion,
    /// Optional `pf` anchor namespace key (`2_u8`, `"pf_anchor_name"`).
    PfAnchorName,
    /// Optional rule-label prefix key (`3_u8`, `"rule_label_prefix"`).
    RuleLabelPrefix,
    /// Optional macOS firewall backend mode key (`4_u8`, `"backend_mode"`).
    BackendMode,
    /// Optional lower listening-port envelope bound key (`5_u8`, `"admitted_port_range_start"`).
    AdmittedPortRangeStart,
    /// Optional upper listening-port envelope bound key (`6_u8`, `"admitted_port_range_end"`).
    AdmittedPortRangeEnd,
    /// Optional explicit multi-port span ceiling key (`7_u8`, `"max_explicit_port_span"`).
    MaxExplicitPortSpan,
    /// Optional default listening-port selection posture key (`8_u8`, `"default_port_selection_mode"`).
    DefaultPortSelectionMode,
    /// Optional default interface scope key (`9_u8`, `"default_interface_scope"`).
    DefaultInterfaceScope,
    /// Optional default port-mapping policy key (`10_u8`, `"default_port_mapping_policy"`).
    DefaultPortMappingPolicy,
    /// Optional default consent policy key (`11_u8`, `"default_consent_policy"`).
    DefaultConsentPolicy,
    /// Optional default privilege scope key (`12_u8`, `"default_privilege_scope"`).
    DefaultPrivilegeScope,
    /// Optional per-call deadline key in milliseconds (`13_u8`, `"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Optional bounded retry attempt ceiling key (`14_u8`, `"max_retry_attempts"`).
    MaxRetryAttempts,
    /// Optional retry backoff delay key in milliseconds (`15_u8`, `"retry_backoff_millis"`).
    RetryBackoffMillis,
}

/// Two-arm boundary admission return type for [`MacosFirewallSettingsField`].
pub type MacosFirewallSettingsFieldAdmissionReturn =
    Result<MacosFirewallSettingsField, MacosFirewallSettingsError>;

/// Closed macOS firewall backend posture governing Application Firewall and `pf` anchor privilege compatibility (`SI-19`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-BACKEND-MODE-PRIVILEGE-SCOPE-ADMITTED, BRANCH-BACKEND-MODE-PRIVILEGE-SCOPE-REFUSED
/// // Contract: MacosFirewallBackendMode round-trips canonical spelling and enforces privilege-scope compatibility.
/// // Arrange: MacosFirewallBackendMode::ApplicationFirewallOnly and both FirewallPrivilegeScope variants.
/// // Act: read name(), admit via try_from_name, and query admits_privilege_scope.
/// // Assert: "application_firewall_only" admits ApplicationFirewallOnly, unprivileged scope is admitted, and elevated scope is refused.
/// use adapter_firewall_macos::settings::{MacosFirewallBackendMode, MacosFirewallSettingsError};
/// use firewall_port::declaration::FirewallPrivilegeScope;
///
/// // Arrange
/// let mode = MacosFirewallBackendMode::ApplicationFirewallOnly;
///
/// // Act
/// let admitted = MacosFirewallBackendMode::try_from_name(mode.name())?;
/// let allows_unprivileged = admitted.admits_privilege_scope(
///     FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
/// );
/// let allows_elevated = admitted.admits_privilege_scope(
///     FirewallPrivilegeScope::ElevatedSystemRule,
/// );
///
/// // Assert
/// assert_eq!(admitted, MacosFirewallBackendMode::ApplicationFirewallOnly);
/// assert!(allows_unprivileged);
/// assert!(!allows_elevated);
/// # Ok::<(), MacosFirewallSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallBackendMode {
    /// Non-elevated macOS Application Firewall prompt posture only (`1_u8`, `"application_firewall_only"`).
    ApplicationFirewallOnly,
    /// `pf` anchor rules with Application Firewall fallback (`2_u8`, `"pf_anchor_with_app_fallback"`).
    PfAnchorWithAppFallback,
    /// Elevated `pf` anchor rules only (`3_u8`, `"pf_anchor_only"`).
    PfAnchorOnly,
}

/// Two-arm boundary admission return type for [`MacosFirewallBackendMode`].
pub type MacosFirewallBackendModeAdmissionReturn =
    Result<MacosFirewallBackendMode, MacosFirewallSettingsError>;

/// Constructor input parameters for [`MacosFirewallSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosFirewallSettingsConstructorParams {
    /// Candidate settings schema version (`1_u16`).
    pub schema_version: u16,
    /// Candidate `pf` anchor name (`1..=63` bytes).
    pub pf_anchor_name: FirewallRuleLabel,
    /// Candidate rule-label prefix (`1..=48` bytes).
    pub rule_label_prefix: FirewallRuleLabel,
    /// Candidate macOS firewall backend mode.
    pub backend_mode: MacosFirewallBackendMode,
    /// Candidate unprivileged listening-port envelope (`start_port >= 1_024`).
    pub admitted_port_envelope: FirewallPortRange,
    /// Candidate explicit multi-port span ceiling (`1..=64.min(envelope.port_count())`).
    pub max_explicit_port_span: u16,
    /// Default listening-port selection mode.
    pub default_port_selection_mode: FirewallPortSelectionMode,
    /// Default host network interface scope.
    pub default_interface_scope: FirewallInterfaceScope,
    /// Default automatic port-mapping policy.
    pub default_port_mapping_policy: FirewallPortMappingPolicy,
    /// Default operator consent policy.
    pub default_consent_policy: FirewallConsentPolicy,
    /// Default privilege scope compatible with `backend_mode`.
    pub default_privilege_scope: FirewallPrivilegeScope,
    /// Per-call deadline in milliseconds (`500..=60_000`).
    pub call_deadline_millis: u64,
    /// Maximum retry attempts (`0..=5`).
    pub max_retry_attempts: u8,
    /// Retry backoff delay in milliseconds (`100..=5_000.min(call_deadline_millis)`).
    pub retry_backoff_millis: u64,
}

/// Validated immutable macOS firewall adapter settings value object (`XA-01`, `SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-19, ST-06, BRANCH-ADMIT-DEFAULTS-AND-INVARIANT-CHECK, BRANCH-SETTINGS-VALID
/// // Contract: admit_macos_firewall_settings populates fail-closed macOS defaults from minimal schema_version 1 JSON and binds platform to FirewallIdentifier::Macos.
/// // Arrange: fieldless deps, fieldless params, and a minimal JSON object with schema_version 1.
/// // Act: call admit_macos_firewall_settings.
/// // Assert: admission succeeds with Macos platform, Prompt consent, UnprivilegedApplicationPrompt privilege, Random/All/On seeding defaults, and unprivileged port envelope 49152..=65535.
/// use adapter_firewall_macos::settings::{
///     AdmitMacosFirewallSettingsDeps, AdmitMacosFirewallSettingsParams,
///     DEFAULT_MACOS_ENVELOPE_END_PORT, DEFAULT_MACOS_ENVELOPE_START_PORT,
///     MACOS_FIREWALL_PLATFORM, MacosFirewallBackendMode, MacosFirewallSettingsError,
///     admit_macos_firewall_settings,
/// };
/// use firewall_port::declaration::{
///     FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
///     FirewallPortSelectionMode, FirewallPrivilegeScope,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitMacosFirewallSettingsDeps {};
/// let params = AdmitMacosFirewallSettingsParams {};
/// let payload = json!({ "schema_version": 1 });
///
/// // Act
/// let settings = admit_macos_firewall_settings(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(settings.platform(), MACOS_FIREWALL_PLATFORM);
/// assert_eq!(settings.backend_mode(), MacosFirewallBackendMode::ApplicationFirewallOnly);
/// assert_eq!(settings.default_consent_policy(), FirewallConsentPolicy::Prompt);
/// assert_eq!(
///     settings.default_privilege_scope(),
///     FirewallPrivilegeScope::UnprivilegedApplicationPrompt
/// );
/// assert_eq!(settings.default_port_selection_mode(), FirewallPortSelectionMode::Random);
/// assert_eq!(settings.default_interface_scope(), FirewallInterfaceScope::All);
/// assert_eq!(settings.default_port_mapping_policy(), FirewallPortMappingPolicy::On);
/// assert_eq!(settings.admitted_port_envelope().start_port(), DEFAULT_MACOS_ENVELOPE_START_PORT);
/// assert_eq!(settings.admitted_port_envelope().end_port(), DEFAULT_MACOS_ENVELOPE_END_PORT);
/// # Ok::<(), MacosFirewallSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosFirewallSettings {
    pub(super) schema_version: u16,
    pub(super) pf_anchor_name: FirewallRuleLabel,
    pub(super) rule_label_prefix: FirewallRuleLabel,
    pub(super) backend_mode: MacosFirewallBackendMode,
    pub(super) admitted_port_envelope: FirewallPortRange,
    pub(super) max_explicit_port_span: u16,
    pub(super) default_port_selection_mode: FirewallPortSelectionMode,
    pub(super) default_interface_scope: FirewallInterfaceScope,
    pub(super) default_port_mapping_policy: FirewallPortMappingPolicy,
    pub(super) default_consent_policy: FirewallConsentPolicy,
    pub(super) default_privilege_scope: FirewallPrivilegeScope,
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_backoff_millis: u64,
}

/// Fieldless collaborator slot for [`super::admit_macos_firewall_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitMacosFirewallSettingsDeps {}

/// Fieldless parameter slot for [`super::admit_macos_firewall_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitMacosFirewallSettingsParams {}

/// Two-arm return type for [`MacosFirewallSettings::try_new`] and [`super::admit_macos_firewall_settings`].
pub type AdmitMacosFirewallSettingsReturn =
    Result<MacosFirewallSettings, MacosFirewallSettingsError>;

/// Standalone function-pointer alias for [`super::admit_macos_firewall_settings`].
pub type AdmitMacosFirewallSettingsFn = fn(
    &AdmitMacosFirewallSettingsDeps,
    AdmitMacosFirewallSettingsParams,
    serde_json::Value,
) -> AdmitMacosFirewallSettingsReturn;

/// Distinct pre-fold configuration refusal for macOS firewall settings admission (`XA-01`, `SI-19`, `ST-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacosFirewallSettingsError {
    /// Upstream `firewall-port` declaration validation failure (`Error::source` returns `Some(inner)`).
    FirewallDeclaration(FirewallDeclarationError),
    /// Unrecognized text spelling for a closed-set identifier domain.
    UnknownIdentifierName {
        /// Target closed-set domain.
        domain: MacosFirewallSettingsDomain,
        /// Unrecognized candidate spelling.
        unrecognized_name: String,
    },
    /// Unrecognized numeric wire code for a closed-set identifier domain.
    UnknownWireCode {
        /// Target closed-set domain.
        domain: MacosFirewallSettingsDomain,
        /// Unrecognized candidate wire code.
        unrecognized_code: u8,
    },
    /// Top-level JSON document was not an object.
    NonObjectDocument,
    /// Structural JSON document size exceeded [`MAX_MACOS_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsSizeCeiling {
        /// Observed structural byte count.
        observed_bytes: usize,
        /// Maximum admitted byte ceiling.
        max_bytes: usize,
    },
    /// JSON nesting depth exceeded [`MAX_MACOS_SETTINGS_JSON_DEPTH`].
    DocumentExceedsDepthCeiling {
        /// Observed nesting depth.
        observed_depth: usize,
        /// Maximum admitted nesting depth.
        max_depth: usize,
    },
    /// Top-level JSON object key count exceeded [`MAX_MACOS_SETTINGS_OBJECT_KEYS`].
    DocumentExceedsKeyCeiling {
        /// Observed top-level key count.
        observed_keys: usize,
        /// Maximum admitted key count.
        max_keys: usize,
    },
    /// Unrecognized top-level JSON setting key.
    UnknownSettingKey {
        /// Unrecognized key text.
        unrecognized_key: String,
    },
    /// Required JSON setting field was absent.
    MissingRequiredField {
        /// Missing required field.
        field: MacosFirewallSettingsField,
    },
    /// Present JSON field carried an invalid or out-of-range JSON type.
    InvalidFieldType {
        /// Offending field.
        field: MacosFirewallSettingsField,
    },
    /// Declared schema version did not match [`MACOS_SETTINGS_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Observed schema version.
        found_version: u16,
        /// Sole supported schema version.
        supported_version: u16,
    },
    /// `pf` anchor name exceeded [`MACOS_PF_ANCHOR_MAX_BYTES`].
    PfAnchorNameExceedsMaximum {
        /// Observed byte length.
        actual_bytes: usize,
        /// Maximum admitted byte length.
        max_bytes: usize,
    },
    /// Rule-label prefix exceeded [`MAX_MACOS_RULE_PREFIX_BYTES`].
    RuleLabelPrefixExceedsMaximum {
        /// Observed byte length.
        actual_bytes: usize,
        /// Maximum admitted byte length.
        max_bytes: usize,
    },
    /// Listening-port envelope overlapped privileged ports `1..=1_023`.
    PrivilegedPortEnvelopeRefused {
        /// Offending lower port bound.
        start_port: u16,
        /// Minimum unprivileged port bound.
        min_unprivileged_port: u16,
    },
    /// Explicit multi-port span fell outside `1..=64.min(envelope.port_count())`.
    ExplicitPortSpanOutOfBounds {
        /// Observed span.
        span: u16,
        /// Minimum admitted span.
        min_span: u16,
        /// Maximum admitted span for the envelope.
        max_allowed_span: u16,
    },
    /// Backend mode and default privilege scope are incompatible.
    IncompatibleBackendAndPrivilegeScope {
        /// Selected macOS firewall backend mode.
        backend_mode: MacosFirewallBackendMode,
        /// Selected default privilege scope.
        privilege_scope: FirewallPrivilegeScope,
    },
    /// Call deadline fell outside `500..=60_000` milliseconds.
    CallDeadlineOutOfBounds {
        /// Observed call deadline in milliseconds.
        deadline_millis: u64,
        /// Minimum admitted deadline in milliseconds.
        min_millis: u64,
        /// Maximum admitted deadline in milliseconds.
        max_millis: u64,
    },
    /// Retry attempt count exceeded [`MAX_MACOS_RETRY_ATTEMPTS`].
    RetryAttemptsExceedMaximum {
        /// Observed retry attempts.
        attempts: u8,
        /// Maximum admitted retry attempts.
        max_attempts: u8,
    },
    /// Retry backoff fell outside `100..=5_000.min(call_deadline_millis)` milliseconds.
    RetryBackoffOutOfBounds {
        /// Observed backoff in milliseconds.
        backoff_millis: u64,
        /// Minimum admitted backoff in milliseconds.
        min_millis: u64,
        /// Maximum admitted backoff in milliseconds for the deadline.
        max_allowed_millis: u64,
    },
}
