//! Public constants, closed identifiers, validated value objects, constructor parameters, standalone admission function types, and `test-support` strategy aliases for [`super`].

use std::collections::BTreeSet;

#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptor;
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
};

pub use super::interface_error::PaymasterSettingsConfigurationRefusal;

/// Pre-parse JSON document ceiling (`16 KiB`) bounding untrusted configuration bytes ahead of `serde_json::from_slice` (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 16_384;

/// Inclusive minimum byte length of a data-only HTTPS endpoint URL (`9`, shortest `"https://a"`).
pub const MIN_ENDPOINT_URL_BYTES: usize = 9;

/// Inclusive maximum byte length of a data-only HTTPS endpoint URL (`2_048`).
pub const MAX_ENDPOINT_URL_BYTES: usize = 2_048;

/// Inclusive maximum byte length of an endpoint DNS host or bracketed IPv6 literal (`253`, RFC 1035).
pub const MAX_ENDPOINT_HOST_BYTES: usize = 253;

/// Default HTTPS port (`443`) applied when an endpoint URL omits an explicit port.
pub const DEFAULT_HTTPS_PORT: u16 = 443;

/// Exact lowercase hexadecimal byte length (`128`, `2 * BYTES64_IDENTIFIER_BYTES`) for an optional pinned `ML-DSA-87` server key commitment.
pub const PINNED_KEY_COMMITMENT_HEX_BYTES: usize = 2 * BYTES64_IDENTIFIER_BYTES;

/// Inclusive maximum number of admitted `CAIP-2` chain identifiers per paymaster adapter instance (`16`).
pub const MAX_ADMITTED_CHAIN_IDS: usize = 16;

/// Default maximum call payload byte length (`MAX_INTENT_CALL_PAYLOAD_BYTES`, `1.5 MiB`).
pub const DEFAULT_MAX_CALL_PAYLOAD_BYTES: usize = MAX_INTENT_CALL_PAYLOAD_BYTES;

/// Inclusive minimum remote paymaster/bundler wire-response ceiling (`1_024`, `1 KiB`).
pub const MIN_WIRE_RESPONSE_BYTES: usize = 1_024;

/// Inclusive maximum remote paymaster/bundler wire-response ceiling (`2_097_152`, `2 MiB`, `XA-01`).
pub const MAX_WIRE_RESPONSE_BYTES: usize = 2_097_152;

/// Default remote paymaster/bundler wire-response ceiling (`262_144`, `256 KiB`).
pub const DEFAULT_MAX_WIRE_RESPONSE_BYTES: usize = 262_144;

/// Default `LC-10` maximum sponsor units per intent (`10_000_000`).
pub const DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT: u64 = 10_000_000_u64;

/// Default `LC-10` maximum sponsor units per identity accounting window (`100_000_000`).
pub const DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW: u64 = 100_000_000_u64;

/// Default `LC-10` maximum global sponsor units per accounting window (`10_000_000_000`).
pub const DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW: u64 = 10_000_000_000_u64;

/// Default `LC-10` liability accounting window duration in seconds (`86_400`, 24 hours).
pub const DEFAULT_LIABILITY_WINDOW_SECONDS: u64 = 86_400_u64;

/// Inclusive maximum `LC-10` sponsored intents per identity accounting window (`10_000`).
pub const MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW: u32 = 10_000_u32;

/// Default `LC-10` maximum sponsored intents per identity accounting window (`64`).
pub const DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW: u32 = 64_u32;

/// Default process-boundary call deadline in milliseconds (`15_000`, 15 seconds).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 15_000_u64;

/// Inclusive maximum retry attempts (`8`).
pub const MAX_RETRY_ATTEMPTS: u8 = 8_u8;

/// Default retry attempts (`3`).
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3_u8;

/// Inclusive minimum initial retry backoff in milliseconds (`50`).
pub const MIN_INITIAL_BACKOFF_MILLIS: u64 = 50_u64;

/// Inclusive maximum initial retry backoff in milliseconds (`30_000`).
pub const MAX_INITIAL_BACKOFF_MILLIS: u64 = 30_000_u64;

/// Default initial retry backoff in milliseconds (`250`).
pub const DEFAULT_INITIAL_BACKOFF_MILLIS: u64 = 250_u64;

/// Inclusive maximum exponential retry backoff ceiling in milliseconds (`60_000`).
pub const MAX_BACKOFF_MILLIS: u64 = 60_000_u64;

/// Default maximum exponential retry backoff ceiling in milliseconds (`4_000`).
pub const DEFAULT_MAX_BACKOFF_MILLIS: u64 = 4_000_u64;

/// Closed identifier typing unknown-spelling and unknown-wire-code refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterSettingsDomain {
    /// Domain of [`PaymasterSettingsDomain`] itself (`"domain"`, `1`).
    Domain,
    /// Domain of [`PaymasterSettingsSchemaVersion`] (`"schema_version"`, `2`).
    SchemaVersion,
    /// Domain of [`PaymasterSettingKey`] (`"setting_key"`, `3`).
    SettingKey,
}

/// Two-arm boundary admission return type for [`PaymasterSettingsDomain`].
pub type PaymasterSettingsDomainAdmissionReturn =
    Result<PaymasterSettingsDomain, PaymasterSettingsConfigurationRefusal>;

/// Closed additive JSON configuration document schema version (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterSettingsSchemaVersion {
    /// Initial schema version (`"v1"`, `1`).
    V1,
}

/// Two-arm boundary admission return type for [`PaymasterSettingsSchemaVersion`].
pub type PaymasterSettingsSchemaVersionAdmissionReturn =
    Result<PaymasterSettingsSchemaVersion, PaymasterSettingsConfigurationRefusal>;

/// Closed set of admitted top-level JSON configuration keys, including explicit policy-guard keys (`XA-01`, `XA-11`, `RO-02`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterSettingKey {
    /// `"schema_version"` (`1`).
    SchemaVersion,
    /// `"endpoint_url"` (`2`).
    EndpointUrl,
    /// `"admitted_chain_ids"` (`3`).
    AdmittedChainIds,
    /// `"accepted_quota_allowance_forms"` (`4`).
    AcceptedQuotaAllowanceForms,
    /// `"accepted_actions"` (`5`).
    AcceptedActions,
    /// `"tls_fallback_floor_group"` (`6`).
    TlsFallbackFloorGroup,
    /// `"pinned_mldsa87_key_commitment_hex"` (`7`).
    PinnedMlDsa87KeyCommitmentHex,
    /// `"zero_rtt_early_data_enabled"` (`8`).
    ZeroRttEarlyDataEnabled,
    /// `"allow_nonzero_paid"` (`9`).
    AllowNonzeroPaid,
    /// `"replay_keying_mode"` (`10`).
    ReplayKeyingMode,
    /// `"max_call_payload_bytes"` (`11`).
    MaxCallPayloadBytes,
    /// `"max_wire_response_bytes"` (`12`).
    MaxWireResponseBytes,
    /// `"max_sponsor_units_per_intent"` (`13`).
    MaxSponsorUnitsPerIntent,
    /// `"max_sponsor_units_per_identity_window"` (`14`).
    MaxSponsorUnitsPerIdentityWindow,
    /// `"max_global_sponsor_units_per_window"` (`15`).
    MaxGlobalSponsorUnitsPerWindow,
    /// `"liability_window_seconds"` (`16`).
    LiabilityWindowSeconds,
    /// `"max_sponsored_intents_per_identity_window"` (`17`).
    MaxSponsoredIntentsPerIdentityWindow,
    /// `"call_deadline_millis"` (`18`).
    CallDeadlineMillis,
    /// `"max_retry_attempts"` (`19`).
    MaxRetryAttempts,
    /// `"initial_backoff_millis"` (`20`).
    InitialBackoffMillis,
    /// `"max_backoff_millis"` (`21`).
    MaxBackoffMillis,
}

/// Two-arm boundary admission return type for [`PaymasterSettingKey`].
pub type PaymasterSettingKeyAdmissionReturn =
    Result<PaymasterSettingKey, PaymasterSettingsConfigurationRefusal>;

/// Constructor parameters for [`PaymasterEndpointUrl::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterEndpointUrlConstructorParams {
    /// Untrusted raw endpoint URL string requiring lowercase `"https://"` scheme.
    pub raw_url: String,
}

/// Two-arm boundary admission return type for [`PaymasterEndpointUrl::try_new`].
pub type PaymasterEndpointUrlAdmissionReturn =
    Result<PaymasterEndpointUrl, PaymasterSettingsConfigurationRefusal>;

/// Strictly data-only validated HTTPS paymaster/bundler endpoint URL (`RO-01`, `XA-01`, `XA-11`).
///
/// # Examples
///
/// ```
/// // Covers: RO-01, XA-01, XA-11, BRANCH-ENDPOINT-URL-VALID
/// // Contract: PaymasterEndpointUrl::try_new admits a canonical https:// URL with explicit port and slash-prefixed path and exposes host, port, path, and Display.
/// // Arrange: PaymasterEndpointUrlConstructorParams with "https://paymaster.example.invalid:8443/v1/rpc".
/// // Act: construct PaymasterEndpointUrl via try_new and inspect accessors.
/// // Assert: host is "paymaster.example.invalid", port is 8443, path is "/v1/rpc", and as_str/Display match.
/// use adapter_submission_paymaster::settings::{
///     PaymasterEndpointUrl, PaymasterEndpointUrlConstructorParams,
///     PaymasterSettingsConfigurationRefusal,
/// };
///
/// // Arrange
/// let params = PaymasterEndpointUrlConstructorParams {
///     raw_url: "https://paymaster.example.invalid:8443/v1/rpc".to_owned(),
/// };
///
/// // Act
/// let url = PaymasterEndpointUrl::try_new(params)?;
///
/// // Assert
/// assert_eq!(url.host(), "paymaster.example.invalid");
/// assert_eq!(url.port(), 8443);
/// assert_eq!(url.path(), "/v1/rpc");
/// assert_eq!(url.as_str(), "https://paymaster.example.invalid:8443/v1/rpc");
/// assert_eq!(url.to_string(), "https://paymaster.example.invalid:8443/v1/rpc");
/// # Ok::<(), PaymasterSettingsConfigurationRefusal>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterEndpointUrl {
    pub(super) normalized_url: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path: String,
}

/// Constructor parameters for [`PaymasterLiabilityBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterLiabilityBoundsConstructorParams {
    /// Maximum sponsorship units per single intent (`MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS`).
    pub max_sponsor_units_per_intent: u64,
    /// Maximum sponsorship units per identity accounting window (`>= max_sponsor_units_per_intent`).
    pub max_sponsor_units_per_identity_window: u64,
    /// Maximum global sponsorship units per accounting window (`>= max_sponsor_units_per_identity_window`).
    pub max_global_sponsor_units_per_window: u64,
    /// Accounting window duration in seconds (`MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS`).
    pub liability_window_seconds: u64,
    /// Maximum sponsored intents per identity accounting window (`1..=MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW`).
    pub max_sponsored_intents_per_identity_window: u32,
}

/// Two-arm boundary admission return type for [`PaymasterLiabilityBounds::try_new`].
pub type PaymasterLiabilityBoundsAdmissionReturn =
    Result<PaymasterLiabilityBounds, PaymasterSettingsConfigurationRefusal>;

/// Validated `LC-10` checked-arithmetic sponsorship liability bounds.
///
/// # Examples
///
/// ```
/// // Covers: LC-10, BRANCH-LIABILITY-BOUNDS-VALID
/// // Contract: PaymasterLiabilityBounds::try_new validates the monotonic unit hierarchy and pre-computes checked nominal identity exposure.
/// // Arrange: PaymasterLiabilityBoundsConstructorParams using the declared defaults.
/// // Act: construct PaymasterLiabilityBounds via try_new and query max_nominal_identity_exposure_units.
/// // Assert: every accessor matches its input and nominal exposure equals 64 * 10_000_000.
/// use adapter_submission_paymaster::settings::{
///     DEFAULT_LIABILITY_WINDOW_SECONDS, DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW,
///     DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW, DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
///     DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW, PaymasterLiabilityBounds,
///     PaymasterLiabilityBoundsConstructorParams, PaymasterSettingsConfigurationRefusal,
/// };
///
/// // Arrange
/// let params = PaymasterLiabilityBoundsConstructorParams {
///     max_sponsor_units_per_intent: DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
///     max_sponsor_units_per_identity_window: DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW,
///     max_global_sponsor_units_per_window: DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW,
///     liability_window_seconds: DEFAULT_LIABILITY_WINDOW_SECONDS,
///     max_sponsored_intents_per_identity_window: DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
/// };
///
/// // Act
/// let bounds = PaymasterLiabilityBounds::try_new(params)?;
///
/// // Assert
/// assert_eq!(bounds.max_sponsor_units_per_intent(), DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT);
/// assert_eq!(bounds.max_nominal_identity_exposure_units(), 640_000_000_u64);
/// # Ok::<(), PaymasterSettingsConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterLiabilityBounds {
    pub(super) max_sponsor_units_per_intent: u64,
    pub(super) max_sponsor_units_per_identity_window: u64,
    pub(super) max_global_sponsor_units_per_window: u64,
    pub(super) liability_window_seconds: u64,
    pub(super) max_sponsored_intents_per_identity_window: u32,
    pub(super) max_nominal_identity_exposure_units: u64,
}

/// Constructor parameters for [`PaymasterRetryBackoffPolicy::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterRetryBackoffPolicyConstructorParams {
    /// Bounded call deadline in milliseconds (`MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS`).
    pub call_deadline_millis: u64,
    /// Bounded retry ceiling (`0..=MAX_RETRY_ATTEMPTS`).
    pub max_retry_attempts: u8,
    /// Initial exponential backoff delay in milliseconds (`MIN_INITIAL_BACKOFF_MILLIS..=MAX_INITIAL_BACKOFF_MILLIS`).
    pub initial_backoff_millis: u64,
    /// Maximum exponential backoff delay in milliseconds (`initial_backoff_millis..=min(MAX_BACKOFF_MILLIS, call_deadline_millis)`).
    pub max_backoff_millis: u64,
}

/// Two-arm boundary admission return type for [`PaymasterRetryBackoffPolicy::try_new`].
pub type PaymasterRetryBackoffPolicyAdmissionReturn =
    Result<PaymasterRetryBackoffPolicy, PaymasterSettingsConfigurationRefusal>;

/// Validated bounded call-deadline and exponential retry-backoff policy (`XA-01`, `RO-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, RO-01, BRANCH-RETRY-POLICY-VALID, BRANCH-RETRY-BACKOFF-COMPUTED, BRANCH-RETRY-BACKOFF-EXHAUSTED
/// // Contract: PaymasterRetryBackoffPolicy computes bounded exponential delays capped at max_backoff_millis and returns None once retries are exhausted.
/// // Arrange: PaymasterRetryBackoffPolicyConstructorParams with 15_000 ms deadline, 3 retries, 250 ms initial, and 600 ms max backoff.
/// // Act: construct policy via try_new and query backoff_delay_millis_for_attempt for indices 0..=3.
/// // Assert: delays are Some(250), Some(500), Some(600), and None.
/// use adapter_submission_paymaster::settings::{
///     PaymasterRetryBackoffPolicy, PaymasterRetryBackoffPolicyConstructorParams,
///     PaymasterSettingsConfigurationRefusal,
/// };
///
/// // Arrange
/// let params = PaymasterRetryBackoffPolicyConstructorParams {
///     call_deadline_millis: 15_000,
///     max_retry_attempts: 3,
///     initial_backoff_millis: 250,
///     max_backoff_millis: 600,
/// };
///
/// // Act
/// let policy = PaymasterRetryBackoffPolicy::try_new(params)?;
///
/// // Assert
/// assert_eq!(policy.backoff_delay_millis_for_attempt(0), Some(250));
/// assert_eq!(policy.backoff_delay_millis_for_attempt(1), Some(500));
/// assert_eq!(policy.backoff_delay_millis_for_attempt(2), Some(600));
/// assert_eq!(policy.backoff_delay_millis_for_attempt(3), None);
/// # Ok::<(), PaymasterSettingsConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterRetryBackoffPolicy {
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) initial_backoff_millis: u64,
    pub(super) max_backoff_millis: u64,
}

/// Constructor parameters for [`PaymasterSubmissionSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymasterSubmissionSettingsConstructorParams {
    /// Admitted schema version (`PaymasterSettingsSchemaVersion::V1`).
    pub schema_version: PaymasterSettingsSchemaVersion,
    /// Validated HTTPS paymaster/bundler endpoint URL (`RO-01`, `XA-11`).
    pub endpoint_url: PaymasterEndpointUrl,
    /// Validated `0-RTT`-rejecting `XA-11` TLS 1.3 profile descriptor.
    pub tls_profile: TlsProfileDescriptor,
    /// Non-empty bounded set of admitted `CAIP-2` chain identifiers (`1..=MAX_ADMITTED_CHAIN_IDS`).
    pub admitted_chain_ids: BTreeSet<Caip2ChainId>,
    /// Admitted `LC07` `QuotaAllowance` forms (required iff `ChainPq` is admitted).
    pub accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>,
    /// Non-empty set of free-path sponsorable `IntentActionKind`s (excluding `Lock`, `RO-02`).
    pub accepted_actions: BTreeSet<IntentActionKind>,
    /// Maximum intent call payload bytes (`MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`).
    pub max_call_payload_bytes: usize,
    /// Maximum remote wire-response bytes (`MIN_WIRE_RESPONSE_BYTES..=MAX_WIRE_RESPONSE_BYTES`).
    pub max_wire_response_bytes: usize,
    /// Validated `LC-10` liability bounds.
    pub liability_bounds: PaymasterLiabilityBounds,
    /// Validated deadline and exponential retry-backoff policy.
    pub retry_backoff: PaymasterRetryBackoffPolicy,
}

/// Two-arm boundary admission return type for [`PaymasterSubmissionSettings::try_new`], [`super::admit_paymaster_settings_from_bytes`], and [`super::admit_paymaster_settings_from_value`].
pub type PaymasterSettingsAdmissionReturn =
    Result<PaymasterSubmissionSettings, PaymasterSettingsConfigurationRefusal>;

/// Validated data-only pre-fold configuration for `adapter-submission-paymaster` (`LC-10`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `X33`, `XA-01`, `XA-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymasterSubmissionSettings {
    pub(super) schema_version: PaymasterSettingsSchemaVersion,
    pub(super) endpoint_url: PaymasterEndpointUrl,
    pub(super) tls_profile: TlsProfileDescriptor,
    pub(super) admitted_chain_ids: BTreeSet<Caip2ChainId>,
    pub(super) accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    pub(super) accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    pub(super) accepted_sponsorship_envelope_forms: BTreeSet<SponsorshipEnvelopeFormDescriptor>,
    pub(super) accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>,
    pub(super) accepted_actions: BTreeSet<IntentActionKind>,
    pub(super) max_call_payload_bytes: usize,
    pub(super) max_wire_response_bytes: usize,
    pub(super) liability_bounds: PaymasterLiabilityBounds,
    pub(super) retry_backoff: PaymasterRetryBackoffPolicy,
}

/// Standalone function type for [`super::admit_paymaster_settings_from_bytes`].
pub type AdmitPaymasterSettingsFromBytesFn = fn(&[u8]) -> PaymasterSettingsAdmissionReturn;

/// Standalone function type for [`super::admit_paymaster_settings_from_value`].
pub type AdmitPaymasterSettingsFromValueFn =
    fn(&serde_json::Value) -> PaymasterSettingsAdmissionReturn;

/// Named `proptest` boxed strategy return alias for raw JSON settings bytes.
#[cfg(any(test, feature = "test-support"))]
pub type PaymasterSettingsBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` boxed strategy return alias for validated [`PaymasterSubmissionSettings`].
#[cfg(any(test, feature = "test-support"))]
pub type PaymasterSubmissionSettingsStrategy = BoxedStrategy<PaymasterSubmissionSettings>;

/// Persisted fuzz-reduced regression fixture replayed by unit tests against [`super::admit_paymaster_settings_from_bytes`] (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterSettingsFuzzRegressionCase {
    /// Descriptive label identifying the minimized fuzz finding.
    pub label: &'static str,
    /// Reduced raw untrusted input bytes.
    pub raw_input: Vec<u8>,
}
