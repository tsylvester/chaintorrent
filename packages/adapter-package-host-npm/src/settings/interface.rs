//! Public constants, closed-set identifiers, validated settings value object, four-slot admission signature types, and secret-free configuration error surface for [`super`].

use package_host_port::declaration::{
    AliasEvidencePolicy, CanonicalRegistryHost, PackageHostDeclarationError, PreParseRequestCeiling,
};

/// Inclusive maximum untrusted JSON settings document byte length (`4_096`, `XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Inclusive maximum flat scalar-object JSON nesting depth (`2`, `XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 2;

/// Inclusive minimum non-privileged loopback bind port (`1_024`, `XA-02`, `PR-01`).
pub const MIN_LOOPBACK_BIND_PORT: u16 = 1_024;

/// Inclusive maximum loopback bind port (`65_535`, `XA-02`, `PR-01`).
pub const MAX_LOOPBACK_BIND_PORT: u16 = 65_535;

/// Shipped default non-privileged loopback bind port (`48_731`, `XA-02`, `PR-01`).
pub const DEFAULT_LOOPBACK_BIND_PORT: u16 = 48_731;

/// Shipped default pre-parse loopback HTTP request byte ceiling (`16_384`, `XA-01`, `XA-02`).
pub const DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES: u32 = 16_384;

/// Shipped default portable canonical HTTPS registry host (`"https://registry.npmjs.org"`, `PR-09`).
pub const DEFAULT_CANONICAL_REGISTRY_HOST: &str = "https://registry.npmjs.org";

/// Shipped default client-evidence alias policy (`PR-02`).
pub const DEFAULT_ALIAS_EVIDENCE_POLICY: AliasEvidencePolicy =
    AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity;

/// Inclusive minimum process-boundary call deadline in milliseconds (`100`, `XA-01`, `PR-01`).
pub const MIN_CALL_DEADLINE_MILLIS: u32 = 100;

/// Inclusive maximum process-boundary call deadline in milliseconds (`60_000`, `XA-01`, `PR-01`).
pub const MAX_CALL_DEADLINE_MILLIS: u32 = 60_000;

/// Shipped default process-boundary call deadline in milliseconds (`5_000`, `XA-01`, `PR-01`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u32 = 5_000;

/// Inclusive minimum concurrent loopback requests (`1`, `XA-01`, `XA-02`).
pub const MIN_CONCURRENT_LOOPBACK_REQUESTS: u16 = 1;

/// Inclusive maximum concurrent loopback requests (`256`, `XA-01`, `XA-02`).
pub const MAX_CONCURRENT_LOOPBACK_REQUESTS: u16 = 256;

/// Shipped default maximum concurrent loopback requests (`32`, `XA-01`, `XA-02`).
pub const DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS: u16 = 32;

/// Closed-set domain identifier typing unknown-spelling and unknown-wire-code refusals without holding domain names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmPackageHostSettingsDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Settings document schema version set (`"schema_version"`, wire code `2_u8`).
    SchemaVersion,
    /// Settings JSON object key field set (`"field"`, wire code `3_u8`).
    Field,
}

/// Two-arm return type for [`NpmPackageHostSettingsDomain::try_from_name`] and [`NpmPackageHostSettingsDomain::try_from_wire_code`].
pub type NpmPackageHostSettingsDomainAdmissionReturn =
    Result<NpmPackageHostSettingsDomain, NpmPackageHostSettingsError>;

/// Closed-set admitted settings document schema version (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmPackageHostSettingsSchemaVersion {
    /// Version 1 settings document schema (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm return type for [`NpmPackageHostSettingsSchemaVersion::try_from_name`] and [`NpmPackageHostSettingsSchemaVersion::try_from_wire_code`].
pub type NpmPackageHostSettingsSchemaVersionAdmissionReturn =
    Result<NpmPackageHostSettingsSchemaVersion, NpmPackageHostSettingsError>;

/// Closed-set JSON object key identifier typing field-scoped type and overflow refusals (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmPackageHostSettingsField {
    /// `"schema_version"` (`1_u8`).
    SchemaVersion,
    /// `"loopback_bind_port"` (`2_u8`).
    LoopbackBindPort,
    /// `"pre_parse_request_ceiling_bytes"` (`3_u8`).
    PreParseRequestCeilingBytes,
    /// `"canonical_registry_host"` (`4_u8`).
    CanonicalRegistryHost,
    /// `"alias_evidence_policy"` (`5_u8`).
    AliasEvidencePolicy,
    /// `"call_deadline_millis"` (`6_u8`).
    CallDeadlineMillis,
    /// `"max_concurrent_loopback_requests"` (`7_u8`).
    MaxConcurrentLoopbackRequests,
}

/// Two-arm return type for [`NpmPackageHostSettingsField::try_from_name`] and [`NpmPackageHostSettingsField::try_from_wire_code`].
pub type NpmPackageHostSettingsFieldAdmissionReturn =
    Result<NpmPackageHostSettingsField, NpmPackageHostSettingsError>;

/// Boundary constructor parameters for [`NpmPackageHostSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmPackageHostSettingsConstructorParams {
    /// Admitted settings schema version.
    pub schema_version: NpmPackageHostSettingsSchemaVersion,
    /// Non-privileged loopback bind port in `MIN_LOOPBACK_BIND_PORT..=MAX_LOOPBACK_BIND_PORT`.
    pub loopback_bind_port: u16,
    /// Pre-parse loopback HTTP request byte ceiling in `MIN_PRE_PARSE_REQUEST_CEILING_BYTES..=MAX_PRE_PARSE_REQUEST_CEILING_BYTES`.
    pub pre_parse_request_ceiling_bytes: u32,
    /// Portable canonical HTTPS registry host origin without loopback, `.local`, IP literal, or `:port`.
    pub canonical_registry_host: String,
    /// Client-evidence alias selection policy (`PR-02`).
    pub alias_evidence_policy: AliasEvidencePolicy,
    /// Process-boundary call deadline in `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    pub call_deadline_millis: u32,
    /// Maximum concurrent loopback requests in `MIN_CONCURRENT_LOOPBACK_REQUESTS..=MAX_CONCURRENT_LOOPBACK_REQUESTS`.
    pub max_concurrent_loopback_requests: u16,
}

/// Validated pre-fold settings value object for `adapter-package-host-npm` (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-SETTINGS-TRY-NEW-VALID
/// // Contract: NpmPackageHostSettings::try_new seals in-bounds operational settings and exposes fixed non-configurable protocol projections.
/// // Arrange: constructor params using shipped defaults and portable registry host.
/// // Act: call NpmPackageHostSettings::try_new and inspect accessors and fixed projections.
/// // Assert: every field accessor and fixed protocol projection matches declared invariants.
/// use adapter_package_host_npm::settings::{
///     DEFAULT_ALIAS_EVIDENCE_POLICY, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CANONICAL_REGISTRY_HOST,
///     DEFAULT_LOOPBACK_BIND_PORT, DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS,
///     DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES, NpmPackageHostSettings,
///     NpmPackageHostSettingsConstructorParams, NpmPackageHostSettingsError,
///     NpmPackageHostSettingsSchemaVersion,
/// };
/// use package_host_port::declaration::{
///     DistTagsTrustClass, MetadataStorePolicy, PackageHostAuthorityScope, PackageHostIdentifier,
///     PackageNamespaceIdentifier,
/// };
///
/// // Arrange
/// let params = NpmPackageHostSettingsConstructorParams {
///     schema_version: NpmPackageHostSettingsSchemaVersion::V1,
///     loopback_bind_port: DEFAULT_LOOPBACK_BIND_PORT,
///     pre_parse_request_ceiling_bytes: DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES,
///     canonical_registry_host: DEFAULT_CANONICAL_REGISTRY_HOST.to_owned(),
///     alias_evidence_policy: DEFAULT_ALIAS_EVIDENCE_POLICY,
///     call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
///     max_concurrent_loopback_requests: DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS,
/// };
///
/// // Act
/// let settings = NpmPackageHostSettings::try_new(params)?;
///
/// // Assert
/// assert_eq!(settings.schema_version(), NpmPackageHostSettingsSchemaVersion::V1);
/// assert_eq!(settings.loopback_bind_port(), DEFAULT_LOOPBACK_BIND_PORT);
/// assert_eq!(settings.pre_parse_request_ceiling().max_bytes(), DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES);
/// assert_eq!(settings.canonical_registry_host().as_str(), DEFAULT_CANONICAL_REGISTRY_HOST);
/// assert_eq!(settings.alias_evidence_policy(), DEFAULT_ALIAS_EVIDENCE_POLICY);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.max_concurrent_loopback_requests(), DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS);
/// assert_eq!(settings.member_identifier(), PackageHostIdentifier::Npm);
/// assert_eq!(settings.namespace(), PackageNamespaceIdentifier::Npm);
/// assert_eq!(settings.authority_scope(), PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe);
/// assert_eq!(settings.metadata_store_policy(), MetadataStorePolicy::ZeroLocalMetadataStore);
/// assert_eq!(settings.dist_tags_trust(), DistTagsTrustClass::BestEffortMutableSourceState);
/// # Ok::<(), NpmPackageHostSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmPackageHostSettings {
    pub(super) schema_version: NpmPackageHostSettingsSchemaVersion,
    pub(super) loopback_bind_port: u16,
    pub(super) pre_parse_request_ceiling: PreParseRequestCeiling,
    pub(super) canonical_registry_host: CanonicalRegistryHost,
    pub(super) alias_evidence_policy: AliasEvidencePolicy,
    pub(super) call_deadline_millis: u32,
    pub(super) max_concurrent_loopback_requests: u16,
}

/// Two-arm return type for [`NpmPackageHostSettings::try_new`].
pub type NpmPackageHostSettingsReturn = Result<NpmPackageHostSettings, NpmPackageHostSettingsError>;

/// Fieldless dependency bag for [`super::admit_npm_package_host_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitNpmPackageHostSettingsDeps {}

/// Fieldless parameter bag for [`super::admit_npm_package_host_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitNpmPackageHostSettingsParams {}

/// Two-arm return type for [`super::admit_npm_package_host_settings`].
pub type AdmitNpmPackageHostSettingsReturn =
    Result<NpmPackageHostSettings, NpmPackageHostSettingsError>;

/// Function pointer alias for [`super::admit_npm_package_host_settings`].
pub type AdmitNpmPackageHostSettingsFn = fn(
    &AdmitNpmPackageHostSettingsDeps,
    AdmitNpmPackageHostSettingsParams,
    serde_json::Value,
) -> AdmitNpmPackageHostSettingsReturn;

/// Secret-free uniquely owned thread-safe configuration refusal for [`super`] (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmPackageHostSettingsError {
    /// Underlying [`PackageHostDeclarationError`] surfaced unchanged via `Error::source`.
    PackageHostDeclaration(PackageHostDeclarationError),
    /// Untrusted settings JSON document exceeded `MAX_SETTINGS_DOCUMENT_BYTES`.
    DocumentExceedsMaximumBytes {
        /// Observed serialized byte length.
        actual_bytes: usize,
        /// Inclusive maximum allowed byte length.
        max_bytes: usize,
    },
    /// Untrusted settings JSON document exceeded `MAX_SETTINGS_JSON_DEPTH`.
    DocumentExceedsMaximumDepth {
        /// Inclusive maximum allowed JSON nesting depth.
        max_depth: usize,
    },
    /// Untrusted settings JSON root value was not a JSON object.
    DocumentNotJsonObject,
    /// Settings JSON object carried an unrecognized or authority-widening key.
    UnknownSettingsField {
        /// Unrecognized JSON object key name.
        field_name: String,
    },
    /// Present settings field carried an unexpected JSON scalar type.
    InvalidFieldType {
        /// Settings field whose JSON value had an invalid type.
        field: NpmPackageHostSettingsField,
    },
    /// Present integer settings field overflowed its target Rust integer width.
    IntegerOverflow {
        /// Settings field whose unsigned integer exceeded target width.
        field: NpmPackageHostSettingsField,
    },
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed identifier domain.
        domain: NpmPackageHostSettingsDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire byte matched no closed variant code in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed identifier domain.
        domain: NpmPackageHostSettingsDomain,
        /// Unrecognized boundary wire byte.
        wire_code: u8,
    },
    /// Loopback bind port lay outside `MIN_LOOPBACK_BIND_PORT..=MAX_LOOPBACK_BIND_PORT`.
    LoopbackBindPortOutOfBounds {
        /// Attempted bind port.
        attempted_port: u16,
        /// Inclusive minimum allowed port.
        min_port: u16,
        /// Inclusive maximum allowed port.
        max_port: u16,
    },
    /// Process-boundary call deadline lay outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Attempted call deadline in milliseconds.
        attempted_millis: u32,
        /// Inclusive minimum allowed deadline in milliseconds.
        min_millis: u32,
        /// Inclusive maximum allowed deadline in milliseconds.
        max_millis: u32,
    },
    /// Maximum concurrent loopback requests lay outside `MIN_CONCURRENT_LOOPBACK_REQUESTS..=MAX_CONCURRENT_LOOPBACK_REQUESTS`.
    MaxConcurrentRequestsOutOfBounds {
        /// Attempted concurrent request ceiling.
        attempted_requests: u16,
        /// Inclusive minimum allowed concurrent requests.
        min_requests: u16,
        /// Inclusive maximum allowed concurrent requests.
        max_requests: u16,
    },
}
