//! Public constants, closed identifiers, constructor parameter structs, validated [`Settings`] product, and secret-free [`ResolutionSettingsError`] surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentAndVoucherFormsError,
};
use resolution_stage_port::declaration::{
    HealthProbeComponent, MAX_GRANT_REQUEST_BATCH_SIZE, MAX_OUTAGE_PACKUMENT_VERSIONS,
    ResolutionConsentState, ResolutionGrantRequestBatchPolicy, ResolutionHealthProbePolicy,
    ResolutionHedgeDeadlinePolicy, ResolutionOperatingMode, ResolutionPrefetchPolicy,
    ResolutionStageDeclarationError, ResolutionStageIdentifier,
};

/// Single admitted configuration document schema version (`1_u16`).
pub const SETTINGS_SCHEMA_VERSION_V1: u16 = 1_u16;

/// Pre-parse byte ceiling (`16_384` bytes, 16 KiB) refusing oversized external JSON buffers before parsing (`XA-01`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 16_384_usize;

/// Pre-decode JSON nesting depth ceiling (`4`) checked before field extraction (`XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4_usize;

/// Pre-decode top-level JSON object member ceiling (`32`) refusing key-flooded documents (`XA-01`).
pub const MAX_SETTINGS_JSON_FIELDS: usize = 32_usize;

/// Pre-admission string field byte ceiling (`64`) applied ahead of identifier spelling lookup (`XA-01`).
pub const MAX_SETTINGS_STRING_BYTES: usize = 64_usize;

/// Inclusive lower bound on `PR-09` outage packument version expansion (`1_u16`).
pub const MIN_OUTAGE_PACKUMENT_VERSIONS: u16 = 1_u16;

/// Shipped default operating mode when `operating_mode` is omitted in JSON (`SI-20`).
pub const DEFAULT_OPERATING_MODE: ResolutionOperatingMode = ResolutionOperatingMode::DefaultHedged;

/// Shipped default per-source hedge delay in milliseconds when `hedge_delay_millis` is omitted (`PR-03`).
pub const DEFAULT_HEDGE_DELAY_MILLIS: u64 = 150_u64;

/// Shipped default bounded grant-wait budget in milliseconds when `bounded_grant_wait_millis` is omitted (`PR-03`).
pub const DEFAULT_BOUNDED_GRANT_WAIT_MILLIS: u64 = 15_000_u64;

/// Shipped default active health-probe deadline in milliseconds when `health_probe_deadline_millis` is omitted (`SI-13`).
pub const DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Shipped default sponsored grant-request batch size when `grant_request_batch_size` is omitted (`PR-10`, `LC-12`).
pub const DEFAULT_GRANT_REQUEST_BATCH_SIZE: u16 = MAX_GRANT_REQUEST_BATCH_SIZE;

/// Shipped default `CAIP-2` chain namespace when `caip2_namespace` is omitted (`PR-10`, `LC-12`).
pub const DEFAULT_CAIP2_NAMESPACE: Caip2ChainNamespace = Caip2ChainNamespace::Eip155;

/// Shipped default background prefetch concurrency when `prefetch_concurrency` is omitted (`PR-11`).
pub const DEFAULT_PREFETCH_CONCURRENCY: u16 = 4_u16;

/// Shipped default metered-network prefetch deferral flag when `defer_prefetch_on_metered_network` is omitted (`PR-11`).
pub const DEFAULT_DEFER_PREFETCH_ON_METERED_NETWORK: bool = true;

/// Shipped default battery-power prefetch deferral flag when `defer_prefetch_on_battery_power` is omitted (`PR-11`).
pub const DEFAULT_DEFER_PREFETCH_ON_BATTERY_POWER: bool = true;

/// Shipped default `PR-09` outage packument version ceiling when `outage_packument_max_versions` is omitted (`PR-09`).
pub const DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS: u16 = MAX_OUTAGE_PACKUMENT_VERSIONS;

/// Shipped default automatic grant-request consent flag in `DefaultHedged` mode (`SI-20`).
pub const DEFAULT_AUTOMATIC_GRANT_REQUESTS_CONSENTED: bool = true;

/// Shipped default ciphertext/sidecar prefetch consent flag in `DefaultHedged` mode (`SI-20`).
pub const DEFAULT_CIPHERTEXT_PREFETCH_CONSENTED: bool = true;

/// Shipped default first-run ~2x disk and bandwidth doubling disclosure flag in `DefaultHedged` mode (`SI-20`).
pub const DEFAULT_FIRST_RUN_DOUBLING_DISCLOSED: bool = true;

/// Closed identifier typing unknown-name and unknown-wire-code refusals in [`super`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: ResolutionSettingsDomain maps each variant to its canonical spelling and nonzero wire code and round-trips through boundary admissions.
/// // Arrange: ResolutionSettingsDomain::Field.
/// // Act: read name and wire_code and admit both back via try_from_name and try_from_wire_code.
/// // Assert: spelling is "field", wire_code is 2, and both boundary admissions return Ok(ResolutionSettingsDomain::Field).
/// use concrete_resolution_stage::settings::{
///     ResolutionSettingsDomain, ResolutionSettingsError,
/// };
///
/// // Arrange
/// let domain = ResolutionSettingsDomain::Field;
///
/// // Act
/// let name = domain.name();
/// let code = domain.wire_code();
/// let from_name = ResolutionSettingsDomain::try_from_name(name)?;
/// let from_code = ResolutionSettingsDomain::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(name, "field");
/// assert_eq!(code, 2_u8);
/// assert_eq!(from_name, domain);
/// assert_eq!(from_code, domain);
/// # Ok::<(), ResolutionSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionSettingsDomain {
    /// Domain of [`ResolutionSettingsDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`ResolutionSettingsField`] (`"field"`, wire code `2_u8`).
    Field,
    /// Domain of [`ExpectedJsonValueKind`] (`"json_value_kind"`, wire code `3_u8`).
    JsonValueKind,
}

/// Two-arm boundary admission return type for [`ResolutionSettingsDomain`].
pub type ResolutionSettingsDomainAdmissionReturn =
    Result<ResolutionSettingsDomain, ResolutionSettingsError>;

/// Closed identifier typing every admitted JSON configuration key and field-level refusal (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionSettingsField {
    /// Configuration schema version (`"schema_version"`, wire code `1_u8`).
    SchemaVersion,
    /// Active operating mode (`"operating_mode"`, wire code `2_u8`).
    OperatingMode,
    /// Automatic grant-request consent flag (`"automatic_grant_requests_consented"`, wire code `3_u8`).
    AutomaticGrantRequestsConsented,
    /// Ciphertext/sidecar prefetch consent flag (`"ciphertext_prefetch_consented"`, wire code `4_u8`).
    CiphertextPrefetchConsented,
    /// First-run ~2x disk and bandwidth doubling disclosure flag (`"first_run_doubling_disclosed"`, wire code `5_u8`).
    FirstRunDoublingDisclosed,
    /// Per-source hedge delay in milliseconds (`"hedge_delay_millis"`, wire code `6_u8`).
    HedgeDelayMillis,
    /// Bounded grant-wait budget in milliseconds (`"bounded_grant_wait_millis"`, wire code `7_u8`).
    BoundedGrantWaitMillis,
    /// Active health-probe deadline in milliseconds (`"health_probe_deadline_millis"`, wire code `8_u8`).
    HealthProbeDeadlineMillis,
    /// Required active health-probe components (`"required_health_probe_components"`, wire code `9_u8`).
    RequiredHealthProbeComponents,
    /// Maximum sponsored grant-request batch size (`"grant_request_batch_size"`, wire code `10_u8`).
    GrantRequestBatchSize,
    /// Target `CAIP-2` chain namespace (`"caip2_namespace"`, wire code `11_u8`).
    Caip2Namespace,
    /// Maximum background prefetch concurrency (`"prefetch_concurrency"`, wire code `12_u8`).
    PrefetchConcurrency,
    /// Defer prefetch on metered networks (`"defer_prefetch_on_metered_network"`, wire code `13_u8`).
    DeferPrefetchOnMeteredNetwork,
    /// Defer prefetch on battery power (`"defer_prefetch_on_battery_power"`, wire code `14_u8`).
    DeferPrefetchOnBatteryPower,
    /// Outage packument version expansion ceiling (`"outage_packument_max_versions"`, wire code `15_u8`).
    OutagePackumentMaxVersions,
}

/// Two-arm boundary admission return type for [`ResolutionSettingsField`].
pub type ResolutionSettingsFieldAdmissionReturn =
    Result<ResolutionSettingsField, ResolutionSettingsError>;

/// Closed identifier typing expected JSON value kinds on type-mismatch refusals (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExpectedJsonValueKind {
    /// JSON object (`"object"`, wire code `1_u8`).
    Object,
    /// Unsigned JSON integer (`"unsigned_integer"`, wire code `2_u8`).
    UnsignedInteger,
    /// JSON boolean (`"boolean"`, wire code `3_u8`).
    Boolean,
    /// JSON string (`"text"`, wire code `4_u8`).
    Text,
    /// JSON array of strings (`"string_array"`, wire code `5_u8`).
    StringArray,
}

/// Two-arm boundary admission return type for [`ExpectedJsonValueKind`].
pub type ExpectedJsonValueKindAdmissionReturn =
    Result<ExpectedJsonValueKind, ResolutionSettingsError>;

/// `DefaultHedged`-only grant-request batch settings projected into [`ResolutionGrantRequestBatchPolicy`] (`PR-10`, `LC-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantBatchSettingsInput {
    /// Maximum assets per sponsored grant-request batch (`1..=256`).
    pub max_batch_size: u16,
    /// Target `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub caip2_namespace: Caip2ChainNamespace,
}

/// `DefaultHedged`-only background prefetch settings projected into [`ResolutionPrefetchPolicy`] (`PR-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefetchSettingsInput {
    /// Maximum concurrent background ciphertext and sidecar fetches (`1..=16`).
    pub max_concurrency: u16,
    /// Whether prefetch defers on metered networks.
    pub defer_on_metered_network: bool,
    /// Whether prefetch defers on battery power.
    pub defer_on_battery_power: bool,
}

/// Typed constructor parameters for [`Settings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsConstructorParams {
    /// Configuration schema version (must equal [`SETTINGS_SCHEMA_VERSION_V1`]).
    pub schema_version: u16,
    /// Active operating mode (`DefaultHedged` or `CacheOnly`).
    pub operating_mode: ResolutionOperatingMode,
    /// Whether automatic grant requests are consented.
    pub automatic_grant_requests_consented: bool,
    /// Whether background ciphertext/sidecar prefetch is consented.
    pub ciphertext_prefetch_consented: bool,
    /// Whether first-run ~2x disk and bandwidth doubling disclosure was shown.
    pub first_run_doubling_disclosed: bool,
    /// Per-source hedge delay in milliseconds.
    pub hedge_delay_millis: u64,
    /// Bounded grant-wait budget in milliseconds during ingest outage.
    pub bounded_grant_wait_millis: u64,
    /// Active end-to-end health-probe deadline in milliseconds.
    pub health_probe_deadline_millis: u64,
    /// Non-empty set of required active health-probe components.
    pub required_health_probe_components: BTreeSet<HealthProbeComponent>,
    /// `DefaultHedged`-only grant-request batch settings (`None` in `CacheOnly`).
    pub grant_batch: Option<GrantBatchSettingsInput>,
    /// `DefaultHedged`-only background prefetch settings (`None` in `CacheOnly`).
    pub prefetch: Option<PrefetchSettingsInput>,
    /// Maximum outage packument versions expanded (`1..=1024`).
    pub outage_packument_max_versions: u16,
}

/// Two-arm boundary admission return type for [`Settings`].
pub type SettingsAdmissionReturn = Result<Settings, ResolutionSettingsError>;

/// Validated configuration product for `concrete-resolution-stage` (`ResolutionStageIdentifier::HedgedResolution`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-03, PR-09, PR-10, PR-11, LC-12, SI-13, SI-20, BRANCH-ADMIT-BYTES-DELEGATES-TO-VALUE, BRANCH-ADMIT-VALUE-VALID-DEFAULTS-AND-OVERRIDES, BRANCH-TRY-NEW-VALID-DEFAULT-HEDGED, BRANCH-TRY-NEW-VALID-CACHE-ONLY, BRANCH-SETTINGS-ACCESSORS-PROJECTION
/// // Contract: Settings::admit_json_bytes admits empty-object DefaultHedged defaults and explicit CacheOnly isolation with deterministic custody-class and traffic projections.
/// // Arrange: minimal "{}" DefaultHedged JSON bytes and explicit CacheOnly JSON bytes.
/// // Act: invoke Settings::admit_json_bytes on both byte slices and read validated accessors.
/// // Assert: DefaultHedged admits CustodyProtected and remote traffic with shipped defaults; CacheOnly admits MemoryOnly, zero remote traffic, and None grant/prefetch policies.
/// use boundary_wrappers::secret_wrapper::SecretCustodyClass;
/// use concrete_resolution_stage::settings::{
///     DEFAULT_HEDGE_DELAY_MILLIS, SETTINGS_SCHEMA_VERSION_V1, ResolutionSettingsError, Settings,
/// };
/// use resolution_stage_port::declaration::{ResolutionOperatingMode, ResolutionStageIdentifier};
///
/// // Arrange
/// let default_json = b"{}";
/// let cache_only_json = br#"{"operating_mode":"cache_only","hedge_delay_millis":200}"#;
///
/// // Act
/// let hedged = Settings::admit_json_bytes(default_json)?;
/// let cache_only = Settings::admit_json_bytes(cache_only_json)?;
///
/// // Assert
/// assert_eq!(hedged.schema_version(), SETTINGS_SCHEMA_VERSION_V1);
/// assert_eq!(hedged.member_id(), ResolutionStageIdentifier::HedgedResolution);
/// assert_eq!(hedged.operating_mode(), ResolutionOperatingMode::DefaultHedged);
/// assert_eq!(hedged.hedge_delay_millis(), DEFAULT_HEDGE_DELAY_MILLIS);
/// assert_eq!(hedged.health_probe_secret_custody_class(), SecretCustodyClass::CustodyProtected);
/// assert!(hedged.permits_chain_relayer_or_swarm_traffic());
/// assert!(hedged.grant_batch_policy().is_some());
/// assert!(hedged.prefetch_policy().is_some());
///
/// assert_eq!(cache_only.operating_mode(), ResolutionOperatingMode::CacheOnly);
/// assert_eq!(cache_only.hedge_delay_millis(), 200_u64);
/// assert_eq!(cache_only.health_probe_secret_custody_class(), SecretCustodyClass::MemoryOnly);
/// assert!(!cache_only.permits_chain_relayer_or_swarm_traffic());
/// assert!(cache_only.grant_batch_policy().is_none());
/// assert!(cache_only.prefetch_policy().is_none());
/// # Ok::<(), ResolutionSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub(super) schema_version: u16,
    pub(super) member_id: ResolutionStageIdentifier,
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) consent_state: ResolutionConsentState,
    pub(super) hedge_policy: ResolutionHedgeDeadlinePolicy,
    pub(super) grant_batch_policy: Option<ResolutionGrantRequestBatchPolicy>,
    pub(super) prefetch_policy: Option<ResolutionPrefetchPolicy>,
    pub(super) health_probe_policy: ResolutionHealthProbePolicy,
    pub(super) outage_packument_max_versions: u16,
    pub(super) health_probe_secret_custody_class: SecretCustodyClass,
}

/// Distinct pre-fold configuration refusal error surface for [`super`] carrying zero secret bytes (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-20, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// // Contract: ResolutionSettingsError formats secret-free diagnostics and returns None from Error::source for leaf configuration refusals.
/// // Arrange: ResolutionSettingsError::FieldDisallowedInCacheOnlyMode for GrantRequestBatchSize.
/// // Act: render Display text and query std::error::Error::source.
/// // Assert: Display names "grant_request_batch_size" and source returns None.
/// use std::error::Error;
/// use concrete_resolution_stage::settings::{ResolutionSettingsError, ResolutionSettingsField};
///
/// // Arrange
/// let error = ResolutionSettingsError::FieldDisallowedInCacheOnlyMode {
///     field: ResolutionSettingsField::GrantRequestBatchSize,
/// };
///
/// // Act
/// let message = error.to_string();
/// let source = error.source();
///
/// // Assert
/// assert!(message.contains("grant_request_batch_size"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionSettingsError {
    /// Untrusted JSON byte slice was empty (`XA-01`).
    EmptyJsonInput,
    /// Untrusted JSON byte slice exceeded [`MAX_SETTINGS_JSON_BYTES`] (`XA-01`).
    JsonByteLengthExceedsMaximum {
        /// Actual byte length supplied.
        actual_bytes: usize,
        /// Inclusive byte ceiling ([`MAX_SETTINGS_JSON_BYTES`]).
        max_bytes: usize,
    },
    /// Untrusted JSON byte slice failed syntax or UTF-8 decoding without retaining payload bytes (`XA-01`).
    JsonSyntaxInvalid {
        /// One-based line coordinate reported by `serde_json`.
        line: usize,
        /// One-based column coordinate reported by `serde_json`.
        column: usize,
    },
    /// Decoded JSON document exceeded [`MAX_SETTINGS_JSON_DEPTH`] (`XA-01`).
    JsonDepthExceedsMaximum {
        /// Inclusive nesting depth ceiling ([`MAX_SETTINGS_JSON_DEPTH`]).
        max_depth: usize,
    },
    /// Decoded JSON root value was not a JSON object (`XA-01`).
    JsonRootNotObject,
    /// Root JSON object carried more than [`MAX_SETTINGS_JSON_FIELDS`] keys (`XA-01`).
    JsonFieldCountExceedsMaximum {
        /// Actual top-level key count supplied.
        actual_fields: usize,
        /// Inclusive top-level key ceiling ([`MAX_SETTINGS_JSON_FIELDS`]).
        max_fields: usize,
    },
    /// Root JSON object carried an unrecognized configuration key (`XA-01`).
    UnknownField {
        /// Unrecognized top-level key name.
        unrecognized_field: String,
    },
    /// Configuration schema version did not equal [`SETTINGS_SCHEMA_VERSION_V1`].
    UnsupportedSchemaVersion {
        /// Supplied schema version.
        actual_version: u16,
        /// Expected schema version ([`SETTINGS_SCHEMA_VERSION_V1`]).
        expected_version: u16,
    },
    /// Recognized configuration field carried a JSON value whose kind disagreed with `expected_kind` (`XA-01`).
    FieldTypeMismatch {
        /// Recognized configuration field.
        field: ResolutionSettingsField,
        /// Expected JSON value kind.
        expected_kind: ExpectedJsonValueKind,
    },
    /// Numeric configuration field was negative or overflowed its target unsigned integer width (`XA-01`).
    FieldValueOutOfRange {
        /// Recognized numeric configuration field.
        field: ResolutionSettingsField,
    },
    /// String configuration field or component element exceeded [`MAX_SETTINGS_STRING_BYTES`] (`XA-01`).
    FieldStringLengthExceedsMaximum {
        /// Recognized string or string-array configuration field.
        field: ResolutionSettingsField,
        /// Actual UTF-8 byte length supplied.
        actual_bytes: usize,
        /// Inclusive byte ceiling ([`MAX_SETTINGS_STRING_BYTES`]).
        max_bytes: usize,
    },
    /// Unrecognized identifier spelling on a closed settings enum (`XA-01`).
    UnknownIdentifierName {
        /// Closed settings identifier domain queried.
        domain: ResolutionSettingsDomain,
        /// Unrecognized spelling supplied.
        unrecognized_name: String,
    },
    /// Unrecognized `u8` wire code (`0_u8` or out of range) on a closed settings enum (`XA-01`).
    UnknownWireCode {
        /// Closed settings identifier domain queried.
        domain: ResolutionSettingsDomain,
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Duplicate [`HealthProbeComponent`] entry appeared in `required_health_probe_components` (`SI-13`, `XA-01`).
    DuplicateHealthProbeComponent {
        /// Repeated health probe component.
        component: HealthProbeComponent,
    },
    /// `DefaultHedged`-only configuration field was supplied in `CacheOnly` mode (`SI-20`, `XA-01`).
    FieldDisallowedInCacheOnlyMode {
        /// Disallowed `DefaultHedged`-only field.
        field: ResolutionSettingsField,
    },
    /// `CacheOnly` constructor parameters supplied grant-batch or prefetch policy (`SI-20`).
    CacheOnlyForbidsGrantOrPrefetchPolicy,
    /// `DefaultHedged` constructor parameters omitted grant-batch or prefetch policy (`PR-10`, `PR-11`, `LC-12`).
    DefaultHedgedRequiresGrantAndPrefetchPolicy,
    /// `outage_packument_max_versions` fell outside `MIN_OUTAGE_PACKUMENT_VERSIONS..=MAX_OUTAGE_PACKUMENT_VERSIONS` (`PR-09`).
    OutagePackumentVersionLimitOutOfBounds {
        /// Rejected outage packument version limit.
        actual_limit: u16,
        /// Inclusive minimum version limit ([`MIN_OUTAGE_PACKUMENT_VERSIONS`]).
        min_limit: u16,
        /// Inclusive maximum version limit (`MAX_OUTAGE_PACKUMENT_VERSIONS`).
        max_limit: u16,
    },
    /// Upstream `CAIP-2` chain namespace admission failed.
    InvalidCaip2Namespace(IntentAndVoucherFormsError),
    /// Upstream `resolution-stage-port::declaration` identifier or policy validation failed.
    DeclarationPolicy(ResolutionStageDeclarationError),
}

/// Named `proptest` strategy type producing validated [`Settings`] values.
#[cfg(any(test, feature = "test-support"))]
pub type ValidSettingsStrategy = BoxedStrategy<Settings>;

/// Named `proptest` strategy type producing JSON [`serde_json::Value`] settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type SettingsJsonValueStrategy = BoxedStrategy<serde_json::Value>;

/// Named `proptest` strategy type producing raw JSON byte vectors for settings admission.
#[cfg(any(test, feature = "test-support"))]
pub type SettingsJsonBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Persisted fuzz regression fixture replayed against [`Settings::admit_json_bytes`] in unit tests (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SettingsRegressionCase {
    /// Reduced raw byte input replayed by unit tests.
    pub raw_input: Vec<u8>,
}
