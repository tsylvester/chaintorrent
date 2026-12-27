//! Public constants, closed identifiers, validated settings value object, admission parameters, and typed error surface for [`super`].

use ingest_port::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudget, IngestDeclarationError,
    MAX_UPSTREAM_TARBALL_CEILING_BYTES, UpstreamTarballSizeCeiling,
};
use package_host_port::declaration::{CanonicalRegistryHost, PackageHostDeclarationError};

/// Pre-parse JSON byte ceiling (`4 KiB`) enforced ahead of UTF-8 and JSON parsing (`XA-01`).
pub const MAX_NPM_INGEST_SETTINGS_JSON_BYTES: usize = 4_096;

/// Exact closed key count matching [`NpmIngestSettingsField::ALL`] (`XA-01`).
pub const MAX_NPM_INGEST_SETTINGS_JSON_FIELDS: usize = 7;

/// Maximum JSON nesting depth (`2`: root object plus scalar leaves, zero nested objects or arrays, `XA-01`).
pub const MAX_NPM_INGEST_SETTINGS_JSON_DEPTH: usize = 2;

/// Default canonical HTTPS upstream npm registry host (`FF-01`, `XA-01`).
pub const DEFAULT_UPSTREAM_REGISTRY_URL: &str = "https://registry.npmjs.org";

/// Default upstream tarball byte ceiling (`512 KiB`, `FF-01`).
pub const DEFAULT_TARBALL_CEILING_BYTES: u32 = MAX_UPSTREAM_TARBALL_CEILING_BYTES;

/// Default per-call upstream ingest deadline in milliseconds (`15 s`, `FF-01`).
pub const DEFAULT_INGEST_DEADLINE_MILLIS: u64 = 15_000;

/// Default total upstream fetch attempts including initial try (`3`, `FF-01`).
pub const DEFAULT_INGEST_MAX_RETRY_ATTEMPTS: u8 = 3;

/// Default base exponential retry backoff in milliseconds (`250 ms`, `FF-01`).
pub const DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS: u64 = 250;

/// Default upstream release-attestation signature-scheme policy (`PC-02`, `LC08`, `S30`).
pub const DEFAULT_ATTESTATION_SCHEME_POLICY: IngestAttestationSchemePolicy =
    IngestAttestationSchemePolicy::EcdsaP256OrP384;

/// Closed domain identifier typing unknown-spelling and unknown-wire-code refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmIngestSettingsDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Settings schema version identifier set (`"schema_version"`, wire code `2_u8`).
    SchemaVersion,
    /// Settings JSON field identifier set (`"settings_field"`, wire code `3_u8`).
    SettingsField,
}

/// Two-arm boundary admission return type for [`NpmIngestSettingsDomain`].
pub type NpmIngestSettingsDomainAdmissionReturn =
    Result<NpmIngestSettingsDomain, NpmIngestSettingsError>;

/// Closed additive configuration-document schema version identifier (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: NpmIngestSettingsSchemaVersion::V1 maps to "v1" and wire code 1_u8 and round-trips boundary admission.
/// // Arrange: NpmIngestSettingsSchemaVersion::V1.
/// // Act: read name() and wire_code(), then re-admit via try_from_name and try_from_wire_code.
/// // Assert: spelling is "v1", wire_code is 1_u8, and both admissions return Ok(V1).
/// use adapter_ingest_npm::settings::{NpmIngestSettingsError, NpmIngestSettingsSchemaVersion};
///
/// // Arrange
/// let version = NpmIngestSettingsSchemaVersion::V1;
///
/// // Act
/// let spelling = version.name();
/// let wire_code = version.wire_code();
/// let from_name = NpmIngestSettingsSchemaVersion::try_from_name(spelling)?;
/// let from_code = NpmIngestSettingsSchemaVersion::try_from_wire_code(wire_code)?;
///
/// // Assert
/// assert_eq!(spelling, "v1");
/// assert_eq!(wire_code, 1_u8);
/// assert_eq!(from_name, NpmIngestSettingsSchemaVersion::V1);
/// assert_eq!(from_code, NpmIngestSettingsSchemaVersion::V1);
/// # Ok::<(), NpmIngestSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmIngestSettingsSchemaVersion {
    /// Initial flat JSON object configuration schema (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`NpmIngestSettingsSchemaVersion`].
pub type NpmIngestSettingsSchemaVersionAdmissionReturn =
    Result<NpmIngestSettingsSchemaVersion, NpmIngestSettingsError>;

/// Closed enumeration of every admitted JSON object key in `adapter-ingest-npm` settings (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmIngestSettingsField {
    /// Required schema version key (`"schema_version"`, wire code `1_u8`).
    SchemaVersion,
    /// Optional canonical HTTPS upstream registry host key (`"upstream_registry_url"`, wire code `2_u8`).
    UpstreamRegistryUrl,
    /// Optional upstream tarball byte ceiling key (`"tarball_ceiling_bytes"`, wire code `3_u8`).
    TarballCeilingBytes,
    /// Optional per-call ingest deadline key (`"deadline_millis"`, wire code `4_u8`).
    DeadlineMillis,
    /// Optional maximum upstream fetch attempts key (`"max_retry_attempts"`, wire code `5_u8`).
    MaxRetryAttempts,
    /// Optional base retry backoff key (`"base_retry_backoff_millis"`, wire code `6_u8`).
    BaseRetryBackoffMillis,
    /// Optional attestation signature-scheme policy key (`"attestation_scheme_policy"`, wire code `7_u8`).
    AttestationSchemePolicy,
}

/// Two-arm boundary admission return type for [`NpmIngestSettingsField`].
pub type NpmIngestSettingsFieldAdmissionReturn =
    Result<NpmIngestSettingsField, NpmIngestSettingsError>;

/// Typed constructor parameters for [`NpmIngestSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmIngestSettingsConstructorParams {
    /// Admitted configuration document schema version.
    pub schema_version: NpmIngestSettingsSchemaVersion,
    /// Validated canonical HTTPS upstream npm registry host.
    pub upstream_registry_url: CanonicalRegistryHost,
    /// Validated upstream tarball response byte ceiling.
    pub tarball_ceiling: UpstreamTarballSizeCeiling,
    /// Validated process-boundary call deadline and retry budget.
    pub call_budget: IngestCallBudget,
    /// Admitted upstream release-attestation signature-scheme policy.
    pub attestation_scheme_policy: IngestAttestationSchemePolicy,
}

/// Validated pre-fold operational settings for `adapter-ingest-npm` (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30, BRANCH-SETTINGS-CONSTRUCT-AND-PROJECT
/// // Contract: NpmIngestSettings::defaults() seals declared V1 operational defaults and exposes matching read-only projections.
/// // Arrange: no caller overrides.
/// // Act: construct via NpmIngestSettings::defaults() and read every projection.
/// // Assert: every projection matches its declared DEFAULT_* constant and V1 schema version.
/// use adapter_ingest_npm::settings::{
///     DEFAULT_ATTESTATION_SCHEME_POLICY, DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS,
///     DEFAULT_INGEST_DEADLINE_MILLIS, DEFAULT_INGEST_MAX_RETRY_ATTEMPTS,
///     DEFAULT_TARBALL_CEILING_BYTES, DEFAULT_UPSTREAM_REGISTRY_URL, NpmIngestSettings,
///     NpmIngestSettingsSchemaVersion,
/// };
///
/// // Act
/// let settings = NpmIngestSettings::defaults();
///
/// // Assert
/// assert_eq!(settings.schema_version(), NpmIngestSettingsSchemaVersion::V1);
/// assert_eq!(settings.upstream_registry_url().as_str(), DEFAULT_UPSTREAM_REGISTRY_URL);
/// assert_eq!(settings.tarball_ceiling().max_bytes(), DEFAULT_TARBALL_CEILING_BYTES);
/// assert_eq!(settings.call_budget().deadline_millis(), DEFAULT_INGEST_DEADLINE_MILLIS);
/// assert_eq!(settings.call_budget().max_attempts(), DEFAULT_INGEST_MAX_RETRY_ATTEMPTS);
/// assert_eq!(
///     settings.call_budget().base_backoff_millis(),
///     DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS
/// );
/// assert_eq!(
///     settings.attestation_scheme_policy(),
///     DEFAULT_ATTESTATION_SCHEME_POLICY
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmIngestSettings {
    pub(super) schema_version: NpmIngestSettingsSchemaVersion,
    pub(super) upstream_registry_url: CanonicalRegistryHost,
    pub(super) tarball_ceiling: UpstreamTarballSizeCeiling,
    pub(super) call_budget: IngestCallBudget,
    pub(super) attestation_scheme_policy: IngestAttestationSchemePolicy,
}

/// Two-arm return type for [`NpmIngestSettings::try_new`] and [`super::admit_npm_ingest_settings`].
pub type NpmIngestSettingsReturn = Result<NpmIngestSettings, NpmIngestSettingsError>;

/// Pure dependency bundle for [`super::admit_npm_ingest_settings`] holding zero external IO or process handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmIngestSettingsAdmissionDeps {}

/// Pre-parse ceiling parameters for [`super::admit_npm_ingest_settings`] bounded to `1..=MAX_NPM_INGEST_SETTINGS_JSON_BYTES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmIngestSettingsAdmissionParams {
    /// Maximum raw JSON byte length permitted before UTF-8 and JSON parsing.
    pub max_json_bytes: usize,
}

/// Untrusted settings document payload admitted by [`super::admit_npm_ingest_settings`] (`XA-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmIngestSettingsDocumentPayload {
    /// Pre-parsed JSON value handed from plan intake.
    JsonValue {
        /// Untrusted JSON document value.
        document: serde_json::Value,
    },
    /// Untrusted raw JSON bytes checked against `max_json_bytes` ahead of parsing.
    RawJsonBytes {
        /// Untrusted raw JSON byte buffer.
        raw_bytes: Vec<u8>,
    },
}

/// Secret-free uniquely owned thread-safe pre-fold configuration refusal for `adapter-ingest-npm` (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmIngestSettingsError {
    /// Underlying [`IngestDeclarationError`] surfaced unchanged via `Error::source`.
    IngestDeclaration(IngestDeclarationError),
    /// Underlying [`PackageHostDeclarationError`] surfaced unchanged via `Error::source`.
    PackageHostDeclaration(PackageHostDeclarationError),
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed identifier domain.
        domain: NpmIngestSettingsDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire byte matched no closed variant code in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed identifier domain.
        domain: NpmIngestSettingsDomain,
        /// Unrecognized boundary wire byte.
        wire_code: u8,
    },
    /// Caller supplied a zero or over-ceiling `max_json_bytes` pre-parse limit.
    InvalidPreParseCeiling {
        /// Attempted pre-parse ceiling in bytes.
        attempted_bytes: usize,
        /// Inclusive maximum admitted pre-parse ceiling in bytes.
        max_bytes: usize,
    },
    /// Untrusted raw settings byte buffer was empty (`0` bytes).
    EmptySettingsDocument,
    /// Untrusted raw settings byte buffer exceeded `params.max_json_bytes` before parsing.
    SettingsDocumentExceedsPreParseCeiling {
        /// Observed raw byte count.
        actual_bytes: usize,
        /// Enforced pre-parse byte ceiling.
        ceiling_bytes: usize,
    },
    /// Untrusted raw settings byte buffer was not valid UTF-8 JSON.
    MalformedSettingsJson {
        /// Observed raw byte count.
        byte_length: usize,
    },
    /// Admitted JSON document root was not a JSON object.
    SettingsDocumentNotObject,
    /// Admitted JSON object contained more than `MAX_NPM_INGEST_SETTINGS_JSON_FIELDS` keys.
    TooManySettingsFields {
        /// Observed top-level key count.
        actual_count: usize,
        /// Inclusive maximum top-level key count.
        max_count: usize,
    },
    /// Recognized settings field carried a nested JSON object or array value.
    NestedSettingsValueForbidden {
        /// Recognized field carrying a forbidden nested value.
        field: NpmIngestSettingsField,
    },
    /// Settings object contained an unrecognized or extra top-level key.
    UnknownSettingField {
        /// Unrecognized top-level key name.
        field_name: String,
    },
    /// Required settings field was absent from the JSON object.
    MissingRequiredField {
        /// Missing required field identifier.
        field: NpmIngestSettingsField,
    },
    /// Present settings field carried a non-matching JSON scalar type.
    InvalidFieldType {
        /// Field carrying the wrong JSON scalar type.
        field: NpmIngestSettingsField,
    },
    /// Present non-negative integer field overflowed its target Rust integer width.
    FieldIntegerOutOfRange {
        /// Integer field whose value exceeded its target width.
        field: NpmIngestSettingsField,
    },
    /// Present `"schema_version"` string matched no admitted schema version.
    UnsupportedSchemaVersion {
        /// Unrecognized schema version string.
        version_name: String,
    },
}
