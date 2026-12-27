//! Public constants, closed-set identifiers, validated settings record, four-slot admission signatures, and secret-free error types for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier,
    NativeArtifactRole, SignedArtifactBundleFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
#[cfg(any(test, feature = "test-support"))]
use serde_json::Value;

/// Closed admitted configuration document schema version (`"v1"`, `XA-01`).
pub const AUTHENTICODE_SETTINGS_SCHEMA_VERSION: &str = "v1";

/// Fixed verifier member identifier for `adapter-artifact-verifier-authenticode` (`IC-02`, `S30@v2`).
pub const AUTHENTICODE_VERIFIER_MEMBER_IDENTIFIER: ArtifactVerifierIdentifier =
    ArtifactVerifierIdentifier::Authenticode;

/// Fixed Windows-only host target OS binding (`IC-02`, `S30@v2`).
pub const AUTHENTICODE_VERIFIER_TARGET_OS: ArtifactTargetOs = ArtifactTargetOs::Windows;

/// Fixed signed-artifact bundle form binding for Authenticode (`IC-02`, `S30@v2`).
pub const AUTHENTICODE_VERIFIER_BUNDLE_FORM: SignedArtifactBundleFormDescriptor =
    SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary;

/// Fixed artifact provenance form binding for Authenticode (`IC-02`, `S30@v2`).
pub const AUTHENTICODE_VERIFIER_PROVENANCE_FORM: ArtifactProvenanceFormDescriptor =
    ArtifactProvenanceFormDescriptor::TimestampedCounterSignature;

/// Non-widening fail-closed invariant requiring RFC 3161 timestamped countersignatures (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
pub const AUTHENTICODE_REQUIRE_RFC3161_COUNTERSIGNATURE: bool = true;

/// Non-widening fail-closed invariant unconditionally refusing revoked signers (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
pub const AUTHENTICODE_REJECT_REVOKED_SIGNERS: bool = true;

/// Non-widening fail-closed invariant requiring `id-kp-codeSigning` EKU (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
pub const AUTHENTICODE_REQUIRE_CODE_SIGNING_EKU: bool = true;

/// Pre-parse raw JSON document byte ceiling (`16_384`, `16 KiB`) enforced strictly before `serde_json::from_slice` (`XA-01`).
pub const MAX_AUTHENTICODE_SETTINGS_JSON_BYTES: usize = 16_384;

/// Default maximum candidate artifact length in bytes (`134_217_728`, `128 MiB`, `XA-01`, `SI-04@v2`).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 134_217_728;

/// Default maximum signature bundle length in bytes (`16_384`, `16 KiB`, `XA-01`, `SI-04@v2`).
pub const DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES: usize = 16_384;

/// Default maximum provenance payload length in bytes (`16_384`, `16 KiB`, `XA-01`, `SI-04@v2`).
pub const DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES: usize = 16_384;

/// Inclusive minimum trusted signer key bound (`1`, `XA-08@v2`, `S30@v2`).
pub const MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS: usize = 1;

/// Default maximum trusted signer key bound (`16`, `XA-08@v2`, `S30@v2`).
pub const DEFAULT_MAX_TRUSTED_SIGNER_KEYS: usize = 16;

/// Inclusive minimum pinned Authenticode trust-anchor root certificate count (`1`, `XA-08@v2`, `S30@v2`).
pub const MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS: usize = 1;

/// Inclusive maximum pinned Authenticode trust-anchor root certificate count (`16`, `XA-08@v2`, `S30@v2`).
pub const MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS: usize = 16;

/// Default pinned Authenticode trust-anchor root certificate count (`4`, `XA-08@v2`, `S30@v2`).
pub const DEFAULT_MAX_TRUSTED_ROOT_CERTS: usize = 4;

/// Inclusive minimum X.509 certificate chain depth (`2`, preventing bare self-signed leaf bypass, `XA-08@v2`, `S30@v2`).
pub const MIN_AUTHENTICODE_CERT_CHAIN_DEPTH: u8 = 2;

/// Inclusive maximum X.509 certificate chain depth (`6`, `XA-08@v2`, `S30@v2`).
pub const MAX_AUTHENTICODE_CERT_CHAIN_DEPTH: u8 = 6;

/// Default X.509 certificate chain depth (`4`, `XA-08@v2`, `S30@v2`).
pub const DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH: u8 = 4;

/// Inclusive maximum RFC 3161 countersignature clock-skew tolerance in seconds (`300`, `5 min`, `XA-08@v2`, `S30@v2`).
pub const MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS: u64 = 300;

/// Default RFC 3161 countersignature clock-skew tolerance in seconds (`60`, `60 s`, `XA-08@v2`, `S30@v2`).
pub const DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS: u64 = 60;

/// Inclusive minimum process-boundary call deadline in milliseconds (`250`, `XA-01`, `S30@v2`).
pub const MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS: u64 = 250;

/// Inclusive maximum process-boundary call deadline in milliseconds (`30_000`, `30 s`, `XA-01`, `S30@v2`).
pub const MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS: u64 = 30_000;

/// Default process-boundary call deadline in milliseconds (`5_000`, `5 s`, `XA-01`, `S30@v2`).
pub const DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS: u64 = 5_000;

/// Inclusive maximum bounded retry attempts (`3`, `XA-01`, `S30@v2`).
pub const MAX_AUTHENTICODE_RETRY_ATTEMPTS: u8 = 3;

/// Fail-closed default retry attempts (`0`, `XA-01`, `S30@v2`).
pub const DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS: u8 = 0;

/// Inclusive minimum retry backoff duration in milliseconds (`50`, `XA-01`, `S30@v2`).
pub const MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS: u64 = 50;

/// Inclusive maximum retry backoff duration in milliseconds (`5_000`, `XA-01`, `S30@v2`).
pub const MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS: u64 = 5_000;

/// Default retry base backoff duration in milliseconds (`100`, present iff `max_retry_attempts > 0`, `XA-01`, `S30@v2`).
pub const DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS: u64 = 100;

/// Default retry maximum backoff duration in milliseconds (`1_000`, present iff `max_retry_attempts > 0`, `XA-01`, `S30@v2`).
pub const DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS: u64 = 1_000;

/// Closed schema version identifier for `adapter-artifact-verifier-authenticode` settings documents (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME, BRANCH-SCHEMA-VERSION-ADMIT-VALID, BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED
/// // Contract: AuthenticodeSettingsSchemaVersion exposes canonical "v1" spelling, admits "v1", and refuses unrecognized versions fail-closed.
/// // Arrange: canonical spelling "v1" and unrecognized spelling "v2".
/// // Act: admit both spellings via try_from_name.
/// // Assert: "v1" yields V1 and "v2" yields UnsupportedSchemaVersion.
/// use adapter_artifact_verifier_authenticode::settings::{
///     AuthenticodeSettingsSchemaVersion, AuthenticodeVerifierSettingsError,
/// };
///
/// // Arrange
/// let v1 = AuthenticodeSettingsSchemaVersion::V1;
///
/// // Act
/// let admitted = AuthenticodeSettingsSchemaVersion::try_from_name(v1.name());
/// let refused = AuthenticodeSettingsSchemaVersion::try_from_name("v2");
///
/// // Assert
/// assert_eq!(v1.name(), "v1");
/// assert_eq!(admitted, Ok(v1));
/// assert_eq!(
///     refused,
///     Err(AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeSettingsSchemaVersion {
    /// Initial schema version (`"v1"`).
    V1,
}

/// Closed identifier typing every admitted JSON key in `adapter-artifact-verifier-authenticode` settings documents (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeSettingsField {
    /// `"schema_version"`
    SchemaVersion,
    /// `"allowed_target_architectures"`
    AllowedTargetArchitectures,
    /// `"allowed_artifact_roles"`
    AllowedArtifactRoles,
    /// `"allowed_update_channels"`
    AllowedUpdateChannels,
    /// `"max_artifact_bytes"`
    MaxArtifactBytes,
    /// `"max_signature_bundle_bytes"`
    MaxSignatureBundleBytes,
    /// `"max_provenance_payload_bytes"`
    MaxProvenancePayloadBytes,
    /// `"max_trusted_signer_keys"`
    MaxTrustedSignerKeys,
    /// `"max_trusted_root_certs"`
    MaxTrustedRootCerts,
    /// `"max_certificate_chain_depth"`
    MaxCertificateChainDepth,
    /// `"max_countersignature_clock_skew_seconds"`
    MaxCountersignatureClockSkewSeconds,
    /// `"revocation_check_mode"`
    RevocationCheckMode,
    /// `"call_deadline_millis"`
    CallDeadlineMillis,
    /// `"max_retry_attempts"`
    MaxRetryAttempts,
    /// `"retry_base_backoff_millis"`
    RetryBaseBackoffMillis,
    /// `"retry_max_backoff_millis"`
    RetryMaxBackoffMillis,
}

/// Closed identifier typing expected JSON value kinds for field-type mismatch refusals (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeSettingsValueKind {
    /// JSON object (`"object"`).
    Object,
    /// JSON string (`"string"`).
    String,
    /// Unsigned integer JSON number (`"unsigned_integer"`).
    UnsignedInteger,
    /// JSON array of strings (`"string_array"`).
    StringArray,
}

/// Closed fail-closed certificate revocation checking posture (`XA-08@v2`, `S30@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthenticodeRevocationCheckMode {
    /// Offline CRL bundle only with zero unconfigured network calls (`"offline_crl_bundle_only"`).
    OfflineCrlBundleOnly,
    /// Fail-closed online OCSP or CRL check (`"online_ocsp_or_crl_fail_closed"`).
    OnlineOcspOrCrlFailClosed,
}

/// Validated, sealed configuration record for `adapter-artifact-verifier-authenticode` (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthenticodeVerifierSettings {
    pub(super) schema_version: AuthenticodeSettingsSchemaVersion,
    pub(super) allowed_target_architectures: BTreeSet<ArtifactTargetArchitecture>,
    pub(super) allowed_artifact_roles: BTreeSet<NativeArtifactRole>,
    pub(super) allowed_update_channels: BTreeSet<ArtifactUpdateChannel>,
    pub(super) max_artifact_bytes: u64,
    pub(super) max_signature_bundle_bytes: usize,
    pub(super) max_provenance_payload_bytes: usize,
    pub(super) max_trusted_signer_keys: usize,
    pub(super) max_trusted_root_certs: usize,
    pub(super) max_certificate_chain_depth: u8,
    pub(super) max_countersignature_clock_skew_seconds: u64,
    pub(super) revocation_check_mode: AuthenticodeRevocationCheckMode,
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_base_backoff_millis: Option<u64>,
    pub(super) retry_max_backoff_millis: Option<u64>,
}

/// Typed constructor parameters passed to [`AuthenticodeVerifierSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticodeVerifierSettingsConstructorParams {
    /// Admitted settings schema version.
    pub schema_version: AuthenticodeSettingsSchemaVersion,
    /// Admitted Windows host CPU architectures.
    pub allowed_target_architectures: BTreeSet<ArtifactTargetArchitecture>,
    /// Admitted native artifact roles.
    pub allowed_artifact_roles: BTreeSet<NativeArtifactRole>,
    /// Admitted update channels.
    pub allowed_update_channels: BTreeSet<ArtifactUpdateChannel>,
    /// Maximum candidate artifact length in bytes.
    pub max_artifact_bytes: u64,
    /// Maximum signature bundle length in bytes.
    pub max_signature_bundle_bytes: usize,
    /// Maximum provenance payload length in bytes.
    pub max_provenance_payload_bytes: usize,
    /// Maximum trusted signer key count.
    pub max_trusted_signer_keys: usize,
    /// Maximum pinned Authenticode trust-anchor root certificate count.
    pub max_trusted_root_certs: usize,
    /// Maximum X.509 certificate chain depth.
    pub max_certificate_chain_depth: u8,
    /// Maximum RFC 3161 countersignature clock-skew tolerance in seconds.
    pub max_countersignature_clock_skew_seconds: u64,
    /// Fail-closed revocation checking mode.
    pub revocation_check_mode: AuthenticodeRevocationCheckMode,
    /// Process-boundary verification call deadline in milliseconds.
    pub call_deadline_millis: u64,
    /// Maximum bounded retry attempts (`0..=3`).
    pub max_retry_attempts: u8,
    /// Base retry backoff duration in milliseconds (`Some` iff `max_retry_attempts > 0`).
    pub retry_base_backoff_millis: Option<u64>,
    /// Maximum retry backoff duration in milliseconds (`Some` iff `max_retry_attempts > 0`).
    pub retry_max_backoff_millis: Option<u64>,
}

/// Collaborator slot for [`super::admit_authenticode_verifier_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitAuthenticodeVerifierSettingsDeps {}

/// Parameter slot for [`super::admit_authenticode_verifier_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitAuthenticodeVerifierSettingsParams {}

/// Collaborator slot for [`super::admit_authenticode_verifier_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitAuthenticodeVerifierSettingsBytesDeps {}

/// Parameter slot for [`super::admit_authenticode_verifier_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitAuthenticodeVerifierSettingsBytesParams {}

/// Explicit two-arm return alias for [`AuthenticodeVerifierSettings`] construction and admission.
pub type AuthenticodeVerifierSettingsReturn =
    Result<AuthenticodeVerifierSettings, AuthenticodeVerifierSettingsError>;

/// Explicit two-arm return alias for [`AuthenticodeSettingsSchemaVersion`] admission.
pub type AuthenticodeSettingsSchemaVersionAdmissionReturn =
    Result<AuthenticodeSettingsSchemaVersion, AuthenticodeVerifierSettingsError>;

/// Explicit two-arm return alias for [`AuthenticodeSettingsField`] admission.
pub type AuthenticodeSettingsFieldAdmissionReturn =
    Result<AuthenticodeSettingsField, AuthenticodeVerifierSettingsError>;

/// Explicit two-arm return alias for [`AuthenticodeRevocationCheckMode`] admission.
pub type AuthenticodeRevocationCheckModeAdmissionReturn =
    Result<AuthenticodeRevocationCheckMode, AuthenticodeVerifierSettingsError>;

/// Function-pointer alias matching [`super::admit_authenticode_verifier_settings`].
pub type AdmitAuthenticodeVerifierSettingsFn = fn(
    &AdmitAuthenticodeVerifierSettingsDeps,
    AdmitAuthenticodeVerifierSettingsParams,
    &serde_json::Value,
) -> AuthenticodeVerifierSettingsReturn;

/// Function-pointer alias matching [`super::admit_authenticode_verifier_settings_bytes`].
pub type AdmitAuthenticodeVerifierSettingsBytesFn = fn(
    &AdmitAuthenticodeVerifierSettingsBytesDeps,
    AdmitAuthenticodeVerifierSettingsBytesParams,
    &[u8],
) -> AuthenticodeVerifierSettingsReturn;

/// Distinct pre-fold configuration refusal error for `adapter-artifact-verifier-authenticode` settings admission (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthenticodeVerifierSettingsError {
    /// Raw settings byte slice was empty.
    EmptySettingsDocument,
    /// Raw settings byte slice exceeded [`MAX_AUTHENTICODE_SETTINGS_JSON_BYTES`] before JSON parsing.
    SettingsDocumentExceedsMaximum {
        /// Actual untrusted byte length.
        actual_bytes: usize,
        /// Inclusive pre-parse maximum byte ceiling.
        max_bytes: usize,
    },
    /// Raw settings bytes were invalid UTF-8 or malformed JSON syntax.
    MalformedJsonDocument,
    /// Top-level JSON document was not a JSON object.
    RootMustBeJsonObject,
    /// JSON object contained an unrecognized or extra key.
    UnknownSettingsField,
    /// Required configuration field was absent from the JSON object.
    MissingRequiredField {
        /// Missing required setting field.
        field: AuthenticodeSettingsField,
    },
    /// `schema_version` string was not an admitted schema version.
    UnsupportedSchemaVersion,
    /// `revocation_check_mode` string was not an admitted revocation check mode.
    UnsupportedRevocationCheckMode,
    /// Known setting field carried a JSON value of the wrong shape.
    InvalidFieldType {
        /// Offending setting field.
        field: AuthenticodeSettingsField,
        /// Expected JSON value kind.
        expected: AuthenticodeSettingsValueKind,
    },
    /// Numeric setting field was negative, fractional, or overflowed its exact Rust integer type.
    IntegerOutOfTypeRange {
        /// Offending numeric setting field.
        field: AuthenticodeSettingsField,
    },
    /// String-array setting field contained a duplicate canonical identifier.
    DuplicateListEntry {
        /// Offending list setting field.
        field: AuthenticodeSettingsField,
    },
    /// Compatibility-matrix allowed set was empty.
    EmptyAllowedSet {
        /// Offending allowed-set field.
        field: AuthenticodeSettingsField,
    },
    /// `max_artifact_bytes` fell outside `MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES`.
    ArtifactByteCeilingOutOfRange {
        /// Presented byte ceiling.
        actual_bytes: u64,
        /// Inclusive minimum allowed bytes.
        min_bytes: u64,
        /// Inclusive maximum allowed bytes.
        max_bytes: u64,
    },
    /// `max_signature_bundle_bytes` fell outside `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`.
    SignatureBundleByteCeilingOutOfRange {
        /// Presented byte ceiling.
        actual_bytes: usize,
        /// Inclusive minimum allowed bytes.
        min_bytes: usize,
        /// Inclusive maximum allowed bytes.
        max_bytes: usize,
    },
    /// `max_provenance_payload_bytes` fell outside `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`.
    ProvenancePayloadByteCeilingOutOfRange {
        /// Presented byte ceiling.
        actual_bytes: usize,
        /// Inclusive minimum allowed bytes.
        min_bytes: usize,
        /// Inclusive maximum allowed bytes.
        max_bytes: usize,
    },
    /// `max_trusted_signer_keys` fell outside `MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS..=MAX_TRUSTED_SIGNER_KEYS`.
    TrustedSignerKeyBoundOutOfRange {
        /// Presented trusted signer key count.
        count: usize,
        /// Inclusive minimum allowed count.
        min_count: usize,
        /// Inclusive maximum allowed count.
        max_count: usize,
    },
    /// `max_trusted_root_certs` fell outside `MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS..=MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS`.
    TrustedRootCertBoundOutOfRange {
        /// Presented trusted root certificate count.
        count: usize,
        /// Inclusive minimum allowed count.
        min_count: usize,
        /// Inclusive maximum allowed count.
        max_count: usize,
    },
    /// `max_certificate_chain_depth` fell outside `MIN_AUTHENTICODE_CERT_CHAIN_DEPTH..=MAX_AUTHENTICODE_CERT_CHAIN_DEPTH`.
    CertificateChainDepthOutOfRange {
        /// Presented certificate chain depth.
        depth: u8,
        /// Inclusive minimum allowed depth.
        min_depth: u8,
        /// Inclusive maximum allowed depth.
        max_depth: u8,
    },
    /// `max_countersignature_clock_skew_seconds` exceeded [`MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS`].
    CountersignatureClockSkewOutOfRange {
        /// Presented clock-skew tolerance in seconds.
        seconds: u64,
        /// Inclusive maximum allowed seconds.
        max_seconds: u64,
    },
    /// `call_deadline_millis` fell outside `MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS..=MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfRange {
        /// Presented call deadline in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed milliseconds.
        max_millis: u64,
    },
    /// `max_retry_attempts` exceeded [`MAX_AUTHENTICODE_RETRY_ATTEMPTS`].
    RetryAttemptsOutOfRange {
        /// Presented retry attempt count.
        attempts: u8,
        /// Inclusive maximum allowed retry attempts.
        max_attempts: u8,
    },
    /// Retry backoff field was supplied while `max_retry_attempts == 0`.
    UnexpectedRetryBackoffWithoutRetries,
    /// Required retry backoff field was `None` while `max_retry_attempts > 0`.
    MissingRetryBackoffForRetries {
        /// Missing retry backoff field.
        field: AuthenticodeSettingsField,
    },
    /// `retry_base_backoff_millis` fell outside `MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS..=MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS`.
    RetryBaseBackoffOutOfRange {
        /// Presented base backoff in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed milliseconds.
        max_millis: u64,
    },
    /// `retry_max_backoff_millis` fell outside `MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS..=MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS`.
    RetryMaxBackoffOutOfRange {
        /// Presented maximum backoff in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed milliseconds.
        max_millis: u64,
    },
    /// `retry_max_backoff_millis` was strictly less than `retry_base_backoff_millis`.
    RetryMaxBackoffPrecedesBase {
        /// Configured base backoff in milliseconds.
        base_millis: u64,
        /// Configured maximum backoff in milliseconds.
        max_millis: u64,
    },
    /// `retry_max_backoff_millis` exceeded `call_deadline_millis`.
    RetryMaxBackoffExceedsDeadline {
        /// Configured maximum backoff in milliseconds.
        max_backoff_millis: u64,
        /// Configured call deadline in milliseconds.
        call_deadline_millis: u64,
    },
    /// Upstream `artifact-verifier-port` declaration identifier admission refusal preserved unchanged.
    Declaration(ArtifactVerifierDeclarationError),
}

/// Persisted reduced malformed-settings regression fixture replayed ahead of seeded generation (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticodeSettingsRegressionCase {
    /// Human-readable regression fixture label.
    pub label: String,
    /// Raw untrusted settings bytes replayed against [`super::admit_authenticode_verifier_settings_bytes`].
    pub raw_bytes: Vec<u8>,
    /// Exact expected whole-error refusal.
    pub expected_error: AuthenticodeVerifierSettingsError,
}

/// Named `proptest` boxed strategy alias for malformed raw settings byte slices.
#[cfg(any(test, feature = "test-support"))]
pub type AuthenticodeSettingsBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` boxed strategy alias for malformed `serde_json::Value` settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type AuthenticodeSettingsJsonStrategy = BoxedStrategy<Value>;
