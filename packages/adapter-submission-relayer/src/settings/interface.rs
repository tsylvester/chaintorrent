//! Public constants, closed configuration identifiers, strictly data-only validated settings value objects, four-slot pre-fold JSON admission parameter/payload records, and function-type aliases for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
use protocol_products::key_commitment::TlsProfileDescriptor;
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
};

pub use super::interface_error::{
    RelayerEndpointUrlAdmissionReturn, RelayerLiabilityCeilingsAdmissionReturn,
    RelayerRetryBackoffPolicyAdmissionReturn, RelayerSettingsAdmissionReturn,
    RelayerSettingsDomainAdmissionReturn, RelayerSettingsFieldAdmissionReturn,
    RelayerSettingsJsonValueTypeAdmissionReturn, RelayerSettingsSchemaVersionAdmissionReturn,
    RelayerSubmissionSettingsError,
};

/// Maximum pre-parse untrusted JSON settings document byte length (`16 KiB`, `XA-01`).
pub const MAX_RELAYER_SETTINGS_JSON_BYTES: usize = 16_384;

/// Inclusive minimum `https://` relayer endpoint URL byte length (`10`, e.g. `"https://a/"` or `"https://ab"`).
pub const MIN_RELAYER_ENDPOINT_URL_BYTES: usize = 10;

/// Inclusive maximum `https://` relayer endpoint URL byte length (`2_048`).
pub const MAX_RELAYER_ENDPOINT_URL_BYTES: usize = 2_048;

/// Exact lowercase hexadecimal byte length of a pinned `64`-byte `ML-DSA-87` server key commitment (`128`).
pub const PINNED_MLDSA87_COMMITMENT_HEX_BYTES: usize = 128;

/// Inclusive minimum relayer HTTP/JSON-RPC response body byte ceiling (`1 KiB`).
pub const MIN_RELAYER_RESPONSE_BODY_BYTES: usize = 1_024;

/// Inclusive maximum relayer HTTP/JSON-RPC response body byte ceiling (`256 KiB`, `XA-01`).
pub const MAX_RELAYER_RESPONSE_BODY_BYTES: usize = 262_144;

/// Default relayer HTTP/JSON-RPC response body byte ceiling applied explicitly during JSON admission (`64 KiB`).
pub const DEFAULT_RELAYER_RESPONSE_BODY_BYTES: usize = 65_536;

/// Inclusive minimum per-identity sponsored intent count per quota window (`1`, `LC-10`).
pub const MIN_INTENTS_PER_IDENTITY_WINDOW: u32 = 1;

/// Inclusive maximum per-identity sponsored intent count per quota window (`10_000`, `LC-10`).
pub const MAX_INTENTS_PER_IDENTITY_WINDOW: u32 = 10_000;

/// Default per-intent sponsorship unit ceiling applied explicitly during JSON admission (`1_000_000`, `LC-10`).
pub const DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS: u64 = 1_000_000;

/// Default per-identity quota-window sponsorship unit ceiling applied explicitly during JSON admission (`64_000_000`, `LC-10`).
pub const DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS: u64 = 64_000_000;

/// Default global quota-window sponsorship unit ceiling applied explicitly during JSON admission (`10_000_000_000`, `LC-10`).
pub const DEFAULT_MAX_GLOBAL_WINDOW_UNITS: u64 = 10_000_000_000;

/// Default quota-window duration in seconds applied explicitly during JSON admission (`86_400`, 24 hours, `LC07`).
pub const DEFAULT_QUOTA_WINDOW_DURATION_SECONDS: u64 = 86_400;

/// Default per-identity sponsored intent count per quota window applied explicitly during JSON admission (`64`, `LC-10`).
pub const DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW: u32 = 64;

/// Default operational relayer request deadline in milliseconds applied explicitly during JSON admission (`15_000`).
pub const DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS: u64 = 15_000;

/// Inclusive maximum bounded retry attempts (`8`; `4^8 = 65_536` fits cleanly in checked `u64` multiplication).
pub const MAX_RELAYER_RETRY_ATTEMPTS: u8 = 8;

/// Default bounded retry attempts applied explicitly during JSON admission (`3`).
pub const DEFAULT_RELAYER_RETRY_ATTEMPTS: u8 = 3;

/// Inclusive minimum retry backoff delay in milliseconds (`50`).
pub const MIN_RELAYER_BACKOFF_MILLIS: u64 = 50;

/// Inclusive maximum retry backoff delay in milliseconds (`60_000`).
pub const MAX_RELAYER_BACKOFF_MILLIS: u64 = 60_000;

/// Default initial retry backoff delay in milliseconds applied explicitly during JSON admission (`250`).
pub const DEFAULT_INITIAL_BACKOFF_MILLIS: u64 = 250;

/// Default maximum retry backoff delay in milliseconds applied explicitly during JSON admission (`10_000`).
pub const DEFAULT_MAX_BACKOFF_MILLIS: u64 = 10_000;

/// Inclusive minimum exponential retry backoff multiplier (`1`).
pub const MIN_RELAYER_BACKOFF_MULTIPLIER: u8 = 1;

/// Inclusive maximum exponential retry backoff multiplier (`4`).
pub const MAX_RELAYER_BACKOFF_MULTIPLIER: u8 = 4;

/// Default exponential retry backoff multiplier applied explicitly during JSON admission (`2`).
pub const DEFAULT_BACKOFF_MULTIPLIER: u8 = 2;

/// Closed identifier typing unknown-spelling and unknown-wire-code refusals across [`super`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-ORDER-SPELLING-AND-CODE, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// // Contract: RelayerSettingsDomain enumerates its closed set in ascending wire-code order, round-trips names and wire codes, and refuses unknown inputs.
/// // Arrange: all variants in RelayerSettingsDomain::ALL plus invalid name "unknown" and reserved wire code 0_u8.
/// // Act: inspect name and wire_code, round-trip via try_from_name and try_from_wire_code, and attempt invalid admissions.
/// // Assert: names and codes are ascending 1..=4, valid admissions round-trip, and invalid inputs return typed errors.
/// use adapter_submission_relayer::settings::{
///     RelayerSettingsDomain, RelayerSubmissionSettingsError,
/// };
///
/// // Arrange
/// let all = RelayerSettingsDomain::ALL;
///
/// // Act
/// let codes: Vec<u8> = all.iter().map(|d| d.wire_code()).collect();
/// let round_trip = RelayerSettingsDomain::try_from_name("field")?;
/// let bad_name = RelayerSettingsDomain::try_from_name("unknown");
/// let bad_code = RelayerSettingsDomain::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8, 4_u8]);
/// assert_eq!(round_trip, RelayerSettingsDomain::Field);
/// assert_eq!(
///     bad_name,
///     Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
///         domain: RelayerSettingsDomain::Domain,
///         unrecognized_name: "unknown".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(RelayerSubmissionSettingsError::UnknownWireCode {
///         domain: RelayerSettingsDomain::Domain,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), RelayerSubmissionSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerSettingsDomain {
    /// Domain of [`RelayerSettingsDomain`] itself (`"domain"`, `1`).
    Domain,
    /// Domain of [`RelayerSettingsSchemaVersion`] (`"schema_version"`, `2`).
    SchemaVersion,
    /// Domain of [`RelayerSettingsField`] (`"field"`, `3`).
    Field,
    /// Domain of [`RelayerSettingsJsonValueType`] (`"json_value_type"`, `4`).
    JsonValueType,
}

/// Closed additive JSON configuration document schema version admitted ahead of the DAG fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerSettingsSchemaVersion {
    /// Initial pre-fold JSON relayer settings schema (`"v1"`, `1`).
    V1,
}

/// Closed identifier typing every admitted JSON settings key without storing closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerSettingsField {
    /// `"schema_version"` (`1`).
    SchemaVersion,
    /// `"endpoint_url"` (`2`).
    EndpointUrl,
    /// `"pinned_mldsa87_key_commitment_hex"` (`3`).
    PinnedMlDsa87KeyCommitmentHex,
    /// `"tls_fallback_floor_group"` (`4`).
    TlsFallbackFloorGroup,
    /// `"accepted_chain_namespaces"` (`5`).
    AcceptedChainNamespaces,
    /// `"accepted_sponsorship_envelope_forms"` (`6`).
    AcceptedSponsorshipEnvelopeForms,
    /// `"accepted_quota_allowance_forms"` (`7`).
    AcceptedQuotaAllowanceForms,
    /// `"accepted_actions"` (`8`).
    AcceptedActions,
    /// `"supported_confirmation_tiers"` (`9`).
    SupportedConfirmationTiers,
    /// `"max_per_intent_sponsor_units"` (`10`).
    MaxPerIntentSponsorUnits,
    /// `"max_per_identity_window_units"` (`11`).
    MaxPerIdentityWindowUnits,
    /// `"max_global_window_units"` (`12`).
    MaxGlobalWindowUnits,
    /// `"quota_window_duration_seconds"` (`13`).
    QuotaWindowDurationSeconds,
    /// `"max_intents_per_identity_per_window"` (`14`).
    MaxIntentsPerIdentityPerWindow,
    /// `"request_deadline_millis"` (`15`).
    RequestDeadlineMillis,
    /// `"max_retry_attempts"` (`16`).
    MaxRetryAttempts,
    /// `"initial_backoff_millis"` (`17`).
    InitialBackoffMillis,
    /// `"max_backoff_millis"` (`18`).
    MaxBackoffMillis,
    /// `"backoff_multiplier"` (`19`).
    BackoffMultiplier,
    /// `"max_call_payload_bytes"` (`20`).
    MaxCallPayloadBytes,
    /// `"max_response_body_bytes"` (`21`).
    MaxResponseBodyBytes,
}

/// Closed identifier typing expected JSON field value shapes in pre-fold refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerSettingsJsonValueType {
    /// JSON string (`"text"`, `1`).
    Text,
    /// JSON array of strings (`"string_array"`, `2`).
    StringArray,
    /// Non-negative JSON integer (`"unsigned_integer"`, `3`).
    UnsignedInteger,
}

/// Constructor parameters for [`RelayerEndpointUrl::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayerEndpointUrlConstructorParams {
    /// Untrusted endpoint URL string narrowed to normalized `https://` form.
    pub raw_url: String,
}

/// Strictly data-only normalized `https://` relayer endpoint URL enforcing `XA-01` and `XA-11` without external HTTP/URL crates.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-11, BRANCH-ENDPOINT-URL-VALID
/// // Contract: RelayerEndpointUrl::try_new normalizes a valid https:// relayer endpoint URL and exposes host, optional port, and path.
/// // Arrange: RelayerEndpointUrlConstructorParams with "https://Relayer.Example.COM:8443/v1/submit".
/// // Act: construct RelayerEndpointUrl via try_new.
/// // Assert: as_str is lowercased host, host is "relayer.example.com", port is Some(8443), and path is "/v1/submit".
/// use adapter_submission_relayer::settings::{
///     RelayerEndpointUrl, RelayerEndpointUrlConstructorParams, RelayerSubmissionSettingsError,
/// };
///
/// // Arrange
/// let params = RelayerEndpointUrlConstructorParams {
///     raw_url: "https://Relayer.Example.COM:8443/v1/submit".to_owned(),
/// };
///
/// // Act
/// let url = RelayerEndpointUrl::try_new(params)?;
///
/// // Assert
/// assert_eq!(url.as_str(), "https://relayer.example.com:8443/v1/submit");
/// assert_eq!(url.host(), "relayer.example.com");
/// assert_eq!(url.port(), Some(8443));
/// assert_eq!(url.path(), "/v1/submit");
/// # Ok::<(), RelayerSubmissionSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayerEndpointUrl {
    pub(super) url: String,
    pub(super) host: String,
    pub(super) port: Option<u16>,
    pub(super) path: String,
}

/// Constructor parameters for [`RelayerLiabilityCeilings::try_new`] (`LC-10`, `LC07`, `RO-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RelayerLiabilityCeilingsConstructorParams {
    /// Maximum sponsored units per individual intent (`MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS`).
    pub max_per_intent_sponsor_units: u64,
    /// Maximum sponsored units per identity within a quota window (`MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS`).
    pub max_per_identity_window_units: u64,
    /// Maximum global sponsored units within a quota window (`MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS`).
    pub max_global_window_units: u64,
    /// Quota window duration in seconds (`MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS`).
    pub quota_window_duration_seconds: u64,
    /// Maximum sponsored intents per identity within a quota window (`MIN_INTENTS_PER_IDENTITY_WINDOW..=MAX_INTENTS_PER_IDENTITY_WINDOW`).
    pub max_intents_per_identity_per_window: u32,
}

/// Strictly data-only validated `LC-10` / `LC07` sponsorship liability ceilings enforcing monotonic hierarchy and checked worst-case exposure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RelayerLiabilityCeilings {
    pub(super) max_per_intent_sponsor_units: u64,
    pub(super) max_per_identity_window_units: u64,
    pub(super) max_global_window_units: u64,
    pub(super) quota_window_duration_seconds: u64,
    pub(super) max_intents_per_identity_per_window: u32,
}

/// Constructor parameters for [`RelayerRetryBackoffPolicy::try_new`] (`XA-01`, `XA-11`, `RO-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RelayerRetryBackoffPolicyConstructorParams {
    /// Operational request deadline in milliseconds (`MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS`).
    pub request_deadline_millis: u64,
    /// Maximum retry attempts (`0..=MAX_RELAYER_RETRY_ATTEMPTS`).
    pub max_retry_attempts: u8,
    /// Initial retry backoff delay in milliseconds (`MIN_RELAYER_BACKOFF_MILLIS..=MAX_RELAYER_BACKOFF_MILLIS`).
    pub initial_backoff_millis: u64,
    /// Maximum retry backoff delay in milliseconds (`initial_backoff_millis..=request_deadline_millis`).
    pub max_backoff_millis: u64,
    /// Exponential retry backoff multiplier (`MIN_RELAYER_BACKOFF_MULTIPLIER..=MAX_RELAYER_BACKOFF_MULTIPLIER`).
    pub backoff_multiplier: u8,
}

/// Strictly data-only validated operational deadline and bounded exponential retry-backoff policy.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, RO-01, BRANCH-RETRY-BACKOFF-VALID, BRANCH-RETRY-BACKOFF-DELAY-COMPUTED, BRANCH-RETRY-BACKOFF-ATTEMPT-EXHAUSTED
/// // Contract: RelayerRetryBackoffPolicy computes bounded exponential delays via checked multiplication and returns None when attempts are exhausted.
/// // Arrange: valid policy with deadline 15_000 ms, 3 retry attempts, initial 250 ms, max 600 ms, multiplier 2.
/// // Act: construct policy and query backoff_delay_millis_for_attempt for indices 0, 1, 2, and 3.
/// // Assert: delays are Some(250), Some(500), Some(600), and None.
/// use adapter_submission_relayer::settings::{
///     RelayerRetryBackoffPolicy, RelayerRetryBackoffPolicyConstructorParams,
///     RelayerSubmissionSettingsError,
/// };
///
/// // Arrange
/// let params = RelayerRetryBackoffPolicyConstructorParams {
///     request_deadline_millis: 15_000,
///     max_retry_attempts: 3,
///     initial_backoff_millis: 250,
///     max_backoff_millis: 600,
///     backoff_multiplier: 2,
/// };
///
/// // Act
/// let policy = RelayerRetryBackoffPolicy::try_new(params)?;
/// let d0 = policy.backoff_delay_millis_for_attempt(0);
/// let d1 = policy.backoff_delay_millis_for_attempt(1);
/// let d2 = policy.backoff_delay_millis_for_attempt(2);
/// let d3 = policy.backoff_delay_millis_for_attempt(3);
///
/// // Assert
/// assert_eq!(d0, Some(250));
/// assert_eq!(d1, Some(500));
/// assert_eq!(d2, Some(600));
/// assert_eq!(d3, None);
/// # Ok::<(), RelayerSubmissionSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RelayerRetryBackoffPolicy {
    pub(super) request_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) initial_backoff_millis: u64,
    pub(super) max_backoff_millis: u64,
    pub(super) backoff_multiplier: u8,
}

/// Constructor parameters for [`RelayerSubmissionSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerSubmissionSettingsConstructorParams {
    /// Additive JSON settings schema version.
    pub schema_version: RelayerSettingsSchemaVersion,
    /// Validated `https://` relayer endpoint URL.
    pub endpoint_url: RelayerEndpointUrl,
    /// `0-RTT`-rejecting `XA-11` TLS 1.3 profile pinned to pure `ML-DSA-87`.
    pub tls_profile: TlsProfileDescriptor,
    /// Non-empty set of admitted `CAIP-2` chain namespaces (`Eip155` and/or `ChainPq`).
    pub accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    /// Non-empty set of admitted sponsorship envelope forms aligned with `accepted_chain_namespaces`.
    pub accepted_sponsorship_envelope_forms: BTreeSet<SponsorshipEnvelopeFormDescriptor>,
    /// Admitted `LC07` quota allowance forms (non-empty iff `ChainPq` is accepted).
    pub accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>,
    /// Non-empty set of free-path sponsorable actions (excluding `IntentActionKind::Lock`, `RO-02`).
    pub accepted_actions: BTreeSet<IntentActionKind>,
    /// Non-empty set of supported settlement confirmation tiers (`LC-13`).
    pub supported_confirmation_tiers: BTreeSet<SettlementTierIdentifier>,
    /// Validated `LC-10` / `LC07` sponsorship liability ceilings.
    pub liability_ceilings: RelayerLiabilityCeilings,
    /// Validated operational deadline and retry-backoff policy.
    pub retry_backoff: RelayerRetryBackoffPolicy,
    /// Maximum signed-intent call payload byte ceiling (`MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`).
    pub max_call_payload_bytes: usize,
    /// Maximum relayer HTTP/JSON-RPC response body byte ceiling (`MIN_RELAYER_RESPONSE_BODY_BYTES..=MAX_RELAYER_RESPONSE_BODY_BYTES`).
    pub max_response_body_bytes: usize,
}

/// Strictly data-only validated pre-fold settings for `adapter-submission-relayer` (`XA-01`, `LC-10`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerSubmissionSettings {
    pub(super) schema_version: RelayerSettingsSchemaVersion,
    pub(super) endpoint_url: RelayerEndpointUrl,
    pub(super) tls_profile: TlsProfileDescriptor,
    pub(super) accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    pub(super) accepted_sponsorship_envelope_forms: BTreeSet<SponsorshipEnvelopeFormDescriptor>,
    pub(super) accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>,
    pub(super) accepted_actions: BTreeSet<IntentActionKind>,
    pub(super) supported_confirmation_tiers: BTreeSet<SettlementTierIdentifier>,
    pub(super) liability_ceilings: RelayerLiabilityCeilings,
    pub(super) retry_backoff: RelayerRetryBackoffPolicy,
    pub(super) max_call_payload_bytes: usize,
    pub(super) max_response_body_bytes: usize,
}

/// Pure pre-fold dependency record for [`super::admit_relayer_submission_settings`] and [`super::admit_relayer_submission_settings_bytes`] (zero external ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerSettingsAdmissionDeps {}

/// Pre-fold admission ceiling parameters for [`super::admit_relayer_submission_settings`] and [`super::admit_relayer_submission_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RelayerSettingsAdmissionParams {
    /// Maximum admitted raw JSON settings document byte length (`1..=MAX_RELAYER_SETTINGS_JSON_BYTES`).
    pub max_document_bytes: usize,
}

/// Borrowed parsed JSON document payload for [`super::admit_relayer_submission_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerSettingsAdmissionPayload<'a> {
    /// Untrusted `serde_json::Value` configuration document narrowed on entry.
    pub document: &'a serde_json::Value,
}

/// Borrowed raw JSON byte slice payload for [`super::admit_relayer_submission_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerSettingsRawBytesPayload<'a> {
    /// Untrusted raw JSON configuration bytes bounded before UTF-8/JSON parsing (`XA-01`).
    pub raw_json: &'a [u8],
}

/// Standalone four-slot function type for [`super::admit_relayer_submission_settings`].
pub type AdmitRelayerSubmissionSettingsFn = fn(
    &RelayerSettingsAdmissionDeps,
    RelayerSettingsAdmissionParams,
    RelayerSettingsAdmissionPayload<'_>,
) -> RelayerSettingsAdmissionReturn;

/// Standalone four-slot function type for [`super::admit_relayer_submission_settings_bytes`].
pub type AdmitRelayerSubmissionSettingsBytesFn = fn(
    &RelayerSettingsAdmissionDeps,
    RelayerSettingsAdmissionParams,
    RelayerSettingsRawBytesPayload<'_>,
) -> RelayerSettingsAdmissionReturn;
