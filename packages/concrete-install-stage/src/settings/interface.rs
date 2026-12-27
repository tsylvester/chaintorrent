//! Public constants, closed-set identifiers, constructor parameters, validated [`Settings`] object, and distinct pre-fold [`InstallSettingsError`] surface for [`super`].

use std::collections::BTreeMap;

use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallStageDeclarationError,
    InstallStoreRootKind, StorePermissionScope, StoreRootLayoutFormDescriptor,
    SwarmClientProvisioningMode,
};
use install_stage_port::port::MAX_INSTALL_ARTIFACT_BYTES;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

/// Sole admitted configuration document schema version (`>= MIN_CONFIG_SCHEMA_VERSION`, `IC-04`).
pub const SETTINGS_SCHEMA_VERSION: u32 = 1_u32;

/// Pre-parse UTF-8 byte ceiling (`16 KiB`) bounding untrusted configuration JSON documents ahead of `serde_json` allocation (`XA-01`).
pub const MAX_SETTINGS_JSON_BYTES: usize = 16_384_usize;

/// Pre-decode structural nesting ceiling bounding untrusted JSON objects and arrays across the root object, nested `store_root_scopes` map, and scalar leaves (`XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4_usize;

/// Default active end-to-end readiness probe timeout in milliseconds (`15 s`, within `[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]`, `SI-13`, `IC-08`).
pub const DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS: u64 = 15_000_u64;

/// Default durable checkpoint lease TTL in milliseconds (`60 s`, within `[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]`, `SI-15`, `IC-07`).
pub const DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS: u64 = 60_000_u64;

/// Inclusive lower bound on declared native installer and daemon artifact byte ceilings, refusing zero-byte limits (`SI-04`, `IC-02`).
pub const MIN_INSTALL_ARTIFACT_BYTES: u64 = 1_u64;

/// Default signed native artifact byte ceiling (`512 MiB`, reusing [`MAX_INSTALL_ARTIFACT_BYTES`] verbatim, `SI-04`, `IC-02`).
pub const DEFAULT_MAX_INSTALL_ARTIFACT_BYTES: u64 = MAX_INSTALL_ARTIFACT_BYTES;

/// Closed service elevation policy governing ordinary-user fallback vs. elevated system service selection (`SI-03`, `SI-06`, `IC-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-06, IC-03, XA-01, IC-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-ELEVATION-POLICY-ADMIT-KNOWN, BRANCH-ELEVATION-POLICY-REFUSE-UNKNOWN, BRANCH-ELEVATION-POLICY-PREDICATES
/// // Contract: ServiceElevationPolicy maps each closed variant to a canonical spelling, round-trips known names, refuses unknown names fail-closed, and reports exact elevation permission and preference predicates.
/// // Arrange: ServiceElevationPolicy::ALL alongside an unrecognized policy spelling.
/// // Act: inspect name(), try_from_name(), permits_elevated_facility(), prefers_elevated_facility(), and submit an unknown name.
/// // Assert: known variants round-trip with exact predicates and unknown text returns UnknownIdentifierValue for ServiceElevationPolicy.
/// use concrete_install_stage::settings::{
///     InstallSettingsError, InstallSettingsField, ServiceElevationPolicy,
/// };
///
/// // Arrange
/// let user_only = ServiceElevationPolicy::RequireUserServiceOnly;
/// let prefer_elevated = ServiceElevationPolicy::PreferElevatedSystemService;
///
/// // Act
/// let admitted = ServiceElevationPolicy::try_from_name(user_only.name())?;
/// let refused = ServiceElevationPolicy::try_from_name("root_only");
/// let user_only_flags = (
///     user_only.permits_elevated_facility(),
///     user_only.prefers_elevated_facility(),
/// );
/// let elevated_flags = (
///     prefer_elevated.permits_elevated_facility(),
///     prefer_elevated.prefers_elevated_facility(),
/// );
///
/// // Assert
/// assert_eq!(user_only.name(), "require_user_service_only");
/// assert_eq!(admitted, ServiceElevationPolicy::RequireUserServiceOnly);
/// assert_eq!(user_only_flags, (false, false));
/// assert_eq!(elevated_flags, (true, true));
/// assert_eq!(
///     refused,
///     Err(InstallSettingsError::UnknownIdentifierValue {
///         field: InstallSettingsField::ServiceElevationPolicy,
///         unrecognized_value: String::from("root_only"),
///     })
/// );
/// # Ok::<(), InstallSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceElevationPolicy {
    /// Prefer persistent unprivileged user services while still permitting elevated system services (`"prefer_user_service_fallback"`).
    PreferUserServiceFallback,
    /// Admit exclusively persistent unprivileged user services and forbid elevated system facilities (`"require_user_service_only"`).
    RequireUserServiceOnly,
    /// Prefer elevated system services when available while permitting fallback to unprivileged user services (`"prefer_elevated_system_service"`).
    PreferElevatedSystemService,
}

/// Two-arm boundary admission return type for [`ServiceElevationPolicy`].
pub type ServiceElevationPolicyAdmissionReturn =
    Result<ServiceElevationPolicy, InstallSettingsError>;

/// Closed top-level JSON configuration key identifier typing field-scoped [`InstallSettingsError`] refusals (`XA-01`, `IC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallSettingsField {
    /// Configuration schema version key (`"schema_version"`).
    SchemaVersion,
    /// Active end-to-end readiness probe timeout key (`"active_probe_timeout_millis"`).
    ActiveProbeTimeoutMillis,
    /// Durable checkpoint lease TTL key (`"checkpoint_lease_ttl_millis"`).
    CheckpointLeaseTtlMillis,
    /// Signed native artifact byte ceiling key (`"max_install_artifact_bytes"`).
    MaxInstallArtifactBytes,
    /// Service elevation policy key (`"service_elevation_policy"`).
    ServiceElevationPolicy,
    /// Default operating mode key (`"default_operating_mode"`).
    DefaultOperatingMode,
    /// Default swarm client provisioning mode key (`"default_swarm_provisioning"`).
    DefaultSwarmProvisioning,
    /// Default identity onboarding mode key (`"default_identity_onboarding"`).
    DefaultIdentityOnboarding,
    /// Default release compatibility set form descriptor key (`"default_release_compatibility_set_form"`).
    DefaultReleaseCompatibilitySetForm,
    /// Six-store-root permission scope map key (`"store_root_scopes"`).
    StoreRootScopes,
    /// Local daemon IPC endpoint permission scope key (`"ipc_endpoint_scope"`).
    IpcEndpointScope,
}

/// Constructor parameters for [`Settings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsConstructorParams {
    /// Configuration schema version (must equal [`SETTINGS_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Active end-to-end readiness probe timeout in milliseconds (`SI-13`, `IC-08`).
    pub active_probe_timeout_millis: u64,
    /// Durable checkpoint lease TTL in milliseconds (`SI-15`, `IC-07`).
    pub checkpoint_lease_ttl_millis: u64,
    /// Signed native artifact byte ceiling (`SI-04`, `IC-02`).
    pub max_install_artifact_bytes: u64,
    /// Host daemon service elevation policy (`SI-03`, `SI-06`, `IC-03`).
    pub service_elevation_policy: ServiceElevationPolicy,
    /// Default operating mode (`SI-19`, `SI-20`).
    pub default_operating_mode: InstallOperatingMode,
    /// Default swarm client provisioning mode (`SI-09`).
    pub default_swarm_provisioning: SwarmClientProvisioningMode,
    /// Default identity onboarding mode (`SI-11`, `SI-19`, `SI-20`).
    pub default_identity_onboarding: IdentityOnboardingMode,
    /// Default release compatibility set form descriptor (`IC-05`).
    pub default_release_compatibility_set_form: ReleaseCompatibilitySetFormDescriptor,
    /// Six-store-root permission scope map covering every variant of [`InstallStoreRootKind::ALL`] (`SI-05`).
    pub root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope>,
    /// Local daemon IPC endpoint permission scope (`SI-05`).
    pub ipc_endpoint_scope: StorePermissionScope,
}

/// Two-arm return type for [`Settings::try_new`], [`Settings::admit_json_bytes`], and [`Settings::admit_json_value`].
pub type SettingsReturn = Result<Settings, InstallSettingsError>;

/// Validated pre-fold configuration object for `concrete-install-stage` (`InstallStageIdentifier::Coordinator`) carrying zero raw secrets (`XA-01`, `SI-03` to `SI-06`, `SI-13`, `SI-15`, `SI-19`, `SI-20`, `IC-02` to `IC-04`, `IC-07`, `IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-04, SI-05, SI-06, SI-13, SI-15, SI-19, SI-20, IC-02, IC-03, IC-04, IC-07, IC-08, BRANCH-SETTINGS-DEFAULTS, BRANCH-ADMIT-BYTES-DELEGATES-VALUE, BRANCH-ADMIT-VALUE-CACHE-ONLY-DEFAULT-IDENTITY, BRANCH-ADMIT-VALUE-VALID, BRANCH-SETTINGS-ACCESSORS, BRANCH-SETTINGS-ADMITS-SERVICE-FACILITY-UNPRIVILEGED, BRANCH-SETTINGS-ADMITS-SERVICE-FACILITY-ELEVATED, BRANCH-SETTINGS-ADMITS-ARTIFACT-BYTE-LENGTH
/// // Contract: Settings::defaults produces baseline operational settings, admit_json_bytes narrows CacheOnly JSON with coherent DisabledCacheOnly defaults, and predicates enforce service-elevation and artifact-length bounds.
/// // Arrange: baseline Settings::defaults() and a CacheOnly JSON document with RequireUserServiceOnly and a 1 MiB artifact ceiling.
/// // Act: admit the JSON bytes and query accessors and predicates on both Settings values.
/// // Assert: defaults carry 15_000 ms probe / 60_000 ms lease / FullNetworked, while admitted CacheOnly defaults to DisabledCacheOnly, refuses elevated SystemdSystem, admits SystemdUser, and enforces the 1 MiB artifact ceiling.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use concrete_install_stage::settings::{
///     DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS, DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
///     InstallSettingsError, SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, Settings,
/// };
/// use install_stage_port::declaration::{
///     IdentityOnboardingMode, InstallOperatingMode, ServiceFacilityKind,
/// };
///
/// // Arrange
/// let defaults = Settings::defaults();
/// let raw = br#"{"default_operating_mode":"cache_only","service_elevation_policy":"require_user_service_only","max_install_artifact_bytes":1048576}"#;
///
/// // Act
/// let cache_only = Settings::admit_json_bytes(raw)?;
///
/// // Assert
/// assert_eq!(defaults.schema_version(), SETTINGS_SCHEMA_VERSION);
/// assert_eq!(defaults.active_probe_timeout_millis(), DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS);
/// assert_eq!(defaults.checkpoint_lease_ttl_millis(), DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS);
/// assert_eq!(defaults.default_operating_mode(), InstallOperatingMode::FullNetworked);
/// assert_eq!(defaults.outcome_record_version(), SettlementOutcomeRecordVersion::V1);
/// assert_eq!(defaults.default_idempotency_scope(), ExecutionIdempotencyScopeKind::StageExecution);
/// assert_eq!(cache_only.default_operating_mode(), InstallOperatingMode::CacheOnly);
/// assert_eq!(cache_only.default_identity_onboarding(), IdentityOnboardingMode::DisabledCacheOnly);
/// assert_eq!(cache_only.service_elevation_policy(), ServiceElevationPolicy::RequireUserServiceOnly);
/// assert!(cache_only.admits_service_facility(ServiceFacilityKind::SystemdUser));
/// assert!(!cache_only.admits_service_facility(ServiceFacilityKind::SystemdSystem));
/// assert!(cache_only.admits_artifact_byte_length(1_048_576_u64));
/// assert!(!cache_only.admits_artifact_byte_length(0_u64));
/// assert!(!cache_only.admits_artifact_byte_length(1_048_577_u64));
/// # Ok::<(), InstallSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub(super) schema_version: u32,
    pub(super) active_probe_timeout_millis: u64,
    pub(super) checkpoint_lease_ttl_millis: u64,
    pub(super) max_install_artifact_bytes: u64,
    pub(super) service_elevation_policy: ServiceElevationPolicy,
    pub(super) default_operating_mode: InstallOperatingMode,
    pub(super) default_swarm_provisioning: SwarmClientProvisioningMode,
    pub(super) default_identity_onboarding: IdentityOnboardingMode,
    pub(super) default_release_compatibility_set_form: ReleaseCompatibilitySetFormDescriptor,
    pub(super) default_store_root_layout: StoreRootLayoutFormDescriptor,
}

/// Distinct pre-fold configuration refusal error for `concrete-install-stage` (`XA-01`, `IC-04`), carrying zero `Arc`/`Rc` handles and zero raw secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallSettingsError {
    /// Untrusted JSON byte buffer was empty (`XA-01`).
    EmptyJsonDocument,
    /// Untrusted JSON byte buffer exceeded [`MAX_SETTINGS_JSON_BYTES`] (`XA-01`).
    JsonByteLengthExceedsMaximum {
        /// Observed byte length of the untrusted buffer.
        actual_bytes: usize,
        /// Inclusive maximum allowed byte length ([`MAX_SETTINGS_JSON_BYTES`]).
        max_bytes: usize,
    },
    /// Untrusted JSON byte buffer was not valid UTF-8 (`XA-01`).
    InvalidUtf8 {
        /// Byte offset of the first invalid UTF-8 sequence.
        valid_up_to: usize,
    },
    /// Untrusted UTF-8 text was not syntactically valid JSON (`XA-01`).
    MalformedJson {
        /// Parser diagnostic message without retaining raw untrusted document bytes.
        message: String,
    },
    /// Untrusted JSON document exceeded [`MAX_SETTINGS_JSON_DEPTH`] nesting levels (`XA-01`).
    JsonDepthExceedsMaximum {
        /// Inclusive maximum allowed nesting depth ([`MAX_SETTINGS_JSON_DEPTH`]).
        max_depth: usize,
    },
    /// Untrusted JSON document root was not a JSON object (`XA-01`).
    ExpectedJsonObject,
    /// Untrusted JSON object contained an unrecognized top-level key (`XA-01`, `IC-04`).
    UnknownField {
        /// Unrecognized top-level JSON key name.
        field_name: String,
    },
    /// Recognized top-level JSON field carried a value of the wrong JSON type or numeric range (`XA-01`, `IC-04`).
    InvalidFieldType {
        /// Recognized top-level field that failed type narrowing.
        field: InstallSettingsField,
        /// Expected JSON or integer type label.
        expected_type: &'static str,
    },
    /// Recognized identifier field carried a string matching no closed variant (`XA-01`, `IC-04`).
    UnknownIdentifierValue {
        /// Field whose closed identifier refused the spelling.
        field: InstallSettingsField,
        /// Unrecognized string spelling supplied by the caller.
        unrecognized_value: String,
    },
    /// `store_root_scopes` object contained a key matching no [`InstallStoreRootKind`] variant (`XA-01`, `SI-05`, `IC-04`).
    UnknownStoreRootKey {
        /// Unrecognized store-root key name.
        unrecognized_key: String,
    },
    /// `store_root_scopes` entry for a recognized store root carried a non-string scope value (`XA-01`, `SI-05`, `IC-04`).
    InvalidStoreRootScopeType {
        /// Recognized store root whose scope value was not a string.
        root: InstallStoreRootKind,
    },
    /// Declared configuration schema version did not equal [`SETTINGS_SCHEMA_VERSION`] (`IC-04`).
    UnsupportedSchemaVersion {
        /// Sole supported configuration schema version ([`SETTINGS_SCHEMA_VERSION`]).
        expected_version: u32,
        /// Caller-supplied configuration schema version.
        actual_version: u32,
    },
    /// Active end-to-end readiness probe timeout fell outside `[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]` (`SI-13`, `IC-08`).
    ActiveProbeTimeoutOutOfBounds {
        /// Caller-supplied probe timeout in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum allowed timeout in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed timeout in milliseconds.
        max_millis: u64,
    },
    /// Durable checkpoint lease TTL fell outside `[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]` (`SI-15`, `IC-07`).
    CheckpointLeaseTtlOutOfBounds {
        /// Caller-supplied checkpoint lease TTL in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum allowed lease TTL in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed lease TTL in milliseconds.
        max_millis: u64,
    },
    /// Signed native artifact byte ceiling fell outside `[MIN_INSTALL_ARTIFACT_BYTES, MAX_INSTALL_ARTIFACT_BYTES]` (`SI-04`, `IC-02`).
    MaxInstallArtifactBytesOutOfBounds {
        /// Caller-supplied artifact byte ceiling.
        actual_bytes: u64,
        /// Inclusive minimum allowed artifact byte ceiling.
        min_bytes: u64,
        /// Inclusive maximum allowed artifact byte ceiling.
        max_bytes: u64,
    },
    /// `CacheOnly` operating mode was paired with an identity onboarding mode other than `DisabledCacheOnly` (`SI-19`, `SI-20`).
    CacheOnlyForbidsIdentityOnboarding {
        /// Disallowed identity onboarding mode paired with `CacheOnly`.
        identity_onboarding: IdentityOnboardingMode,
    },
    /// `FullNetworked` operating mode was paired with `DisabledCacheOnly` identity onboarding (`SI-19`, `SI-20`).
    FullNetworkedRequiresIdentityOnboarding,
    /// `RequireUserServiceOnly` service elevation policy was paired with `ServicePrincipalScoped` permissions on a store root or IPC endpoint (`SI-05`, `SI-06`, `IC-03`).
    UserOnlyElevationForbidsServicePrincipalScope {
        /// Static spelling of the offending store root or `"ipc_endpoint_scope"`.
        target: &'static str,
    },
    /// Upstream [`install_stage_port::declaration`] refusal surfaced unchanged via [`std::error::Error::source`] (`SI-05`).
    Declaration(InstallStageDeclarationError),
}
