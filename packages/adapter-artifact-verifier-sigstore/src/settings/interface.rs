//! Public constants, closed-set identifiers, validated settings record, admission signatures, and secret-free error types for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, ArtifactVerifierDeclarationError, MAX_TRUSTED_SIGNER_KEYS,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

/// Minimum admitted raw settings JSON byte length (`"{}"`, `2` bytes, `XA-01`).
pub const MIN_SETTINGS_DOCUMENT_BYTES: usize = 2;

/// Maximum admitted raw settings JSON byte length enforced before parsing (`16_384`, `16 KiB`, `XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 16_384;

/// Maximum admitted JSON nesting depth bounding stack usage (`4`, `XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;

/// Maximum admitted top-level keys in a settings JSON object (`17`, matching `SigstoreSettingsField::ALL.len()`, `XA-01`).
pub const MAX_SETTINGS_TOP_LEVEL_KEYS: usize = 17;

/// Inclusive minimum byte length for `trusted_root_id` (`1`, `XA-08@v2`, `S30@v2`).
pub const MIN_TRUSTED_ROOT_ID_BYTES: usize = 1;

/// Inclusive maximum byte length for `trusted_root_id` (`128`, `XA-08@v2`, `S30@v2`).
pub const MAX_TRUSTED_ROOT_ID_BYTES: usize = 128;

/// Default Sigstore trusted-root identifier (`"sigstore-public-good-v1"`, printable ASCII `[a-z0-9._-]`).
pub const DEFAULT_TRUSTED_ROOT_ID: &str = "sigstore-public-good-v1";

/// Inclusive minimum Rekor checkpoint witness quorum (`1`, `XA-08@v2`, `S30@v2`).
pub const MIN_REKOR_CHECKPOINT_QUORUM: u8 = 1;

/// Inclusive maximum Rekor checkpoint witness quorum (`8`, `XA-08@v2`, `S30@v2`).
pub const MAX_REKOR_CHECKPOINT_QUORUM: u8 = 8;

/// Default Rekor checkpoint witness quorum (`1`, `XA-08@v2`, `S30@v2`).
pub const DEFAULT_REKOR_CHECKPOINT_QUORUM: u8 = 1;

/// Inclusive minimum trusted signer key limit (`1`, `XA-08@v2`, `S30@v2`).
pub const MIN_TRUSTED_SIGNER_KEYS: usize = 1;

/// Inclusive maximum trusted signer key limit (`64`, bound by [`MAX_TRUSTED_SIGNER_KEYS`]).
pub const MAX_TRUSTED_SIGNER_KEYS_LIMIT: usize = MAX_TRUSTED_SIGNER_KEYS;

/// Default maximum trusted signer keys admitted per verification plan (`64`).
pub const DEFAULT_MAX_TRUSTED_SIGNER_KEYS: usize = 64;

/// Inclusive minimum X.509 certificate chain depth (`1`, `XA-08@v2`, `S30@v2`).
pub const MIN_CERTIFICATE_CHAIN_DEPTH: u8 = 1;

/// Inclusive maximum X.509 certificate chain depth (`8`, `XA-08@v2`, `S30@v2`).
pub const MAX_CERTIFICATE_CHAIN_DEPTH: u8 = 8;

/// Default maximum X.509 certificate chain depth (`4`).
pub const DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH: u8 = 4;

/// Default maximum verified artifact byte ceiling (`536_870_912`, `512 MiB`, `SI-04@v2`, `S30@v2`).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 536_870_912;

/// Default maximum raw signature-bundle byte ceiling (`16_384`, `16 KiB`, `SI-04@v2`, `S30@v2`).
pub const DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES: usize = 16_384;

/// Default maximum raw provenance-payload byte ceiling (`16_384`, `16 KiB`, `SI-04@v2`, `S30@v2`).
pub const DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES: usize = 16_384;

/// Inclusive minimum allowed clock skew in milliseconds (`0`, `XA-08@v2`).
pub const MIN_CLOCK_SKEW_MILLIS: u64 = 0;

/// Inclusive maximum allowed clock skew in milliseconds (`300_000`, `5 min`, `XA-08@v2`).
pub const MAX_CLOCK_SKEW_MILLIS: u64 = 300_000;

/// Default allowed clock skew in milliseconds (`60_000`, `60 s`, `XA-08@v2`).
pub const DEFAULT_CLOCK_SKEW_MILLIS: u64 = 60_000;

/// Inclusive minimum process-boundary call deadline in milliseconds (`100`, `S30@v2`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Inclusive maximum process-boundary call deadline in milliseconds (`60_000`, `60 s`, `S30@v2`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 60_000;

/// Default process-boundary call deadline in milliseconds (`10_000`, `10 s`, `S30@v2`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 10_000;

/// Inclusive minimum retry attempts on transient process-boundary faults (`0`, `S30@v2`).
pub const MIN_RETRY_ATTEMPTS: u8 = 0;

/// Inclusive maximum retry attempts on transient process-boundary faults (`5`, `S30@v2`).
pub const MAX_RETRY_ATTEMPTS: u8 = 5;

/// Default retry attempts on transient process-boundary faults (`2`, `S30@v2`).
pub const DEFAULT_RETRY_ATTEMPTS: u8 = 2;

/// Inclusive minimum initial retry backoff in milliseconds (`50`, `S30@v2`).
pub const MIN_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 50;

/// Inclusive maximum initial retry backoff in milliseconds (`5_000`, `S30@v2`).
pub const MAX_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 5_000;

/// Default initial retry backoff in milliseconds (`250`, `S30@v2`).
pub const DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 250;

/// Inclusive minimum maximum retry backoff in milliseconds (`50`, `S30@v2`).
pub const MIN_RETRY_MAX_BACKOFF_MILLIS: u64 = 50;

/// Inclusive maximum maximum retry backoff in milliseconds (`30_000`, `S30@v2`).
pub const MAX_RETRY_MAX_BACKOFF_MILLIS: u64 = 30_000;

/// Default maximum retry backoff in milliseconds (`4_000`, `S30@v2`).
pub const DEFAULT_RETRY_MAX_BACKOFF_MILLIS: u64 = 4_000;

/// Inclusive minimum retry jitter ratio in basis points (`0`, `0%`, `S30@v2`).
pub const MIN_RETRY_JITTER_RATIO_BPS: u16 = 0;

/// Inclusive maximum retry jitter ratio in basis points (`5_000`, `50%`, `S30@v2`).
pub const MAX_RETRY_JITTER_RATIO_BPS: u16 = 5_000;

/// Default retry jitter ratio in basis points (`2_000`, `20%`, `S30@v2`).
pub const DEFAULT_RETRY_JITTER_RATIO_BPS: u16 = 2_000;

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigstoreSettingsDomain {
    /// Domain of [`SigstoreSettingsDomain`] (`"domain"`, `1`).
    Domain,
    /// Domain of [`SigstoreSettingsSchemaVersion`] (`"schema_version"`, `2`).
    SchemaVersion,
    /// Domain of [`RekorInclusionPolicy`] (`"rekor_policy"`, `3`).
    RekorPolicy,
    /// Domain of [`HistoricalSignerPolicy`] (`"signer_lifecycle"`, `4`).
    SignerLifecycle,
    /// Domain of [`SigstoreSettingsField`] (`"setting_field"`, `5`).
    SettingField,
}

/// Two-arm boundary admission return type for [`SigstoreSettingsDomain`].
pub type SigstoreSettingsDomainAdmissionReturn =
    Result<SigstoreSettingsDomain, SigstoreVerifierSettingsError>;

/// Closed additive schema-version identifier for Sigstore verifier settings documents (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// // Contract: SigstoreSettingsSchemaVersion round-trips canonical spelling and wire code for V1 and refuses unknown inputs fail-closed.
/// // Arrange: V1 plus unknown name "v2" and reserved wire code 0_u8.
/// // Act: query name and wire_code, then admit valid and invalid names and wire codes.
/// // Assert: V1 admits cleanly while unknown name and wire code return exact typed refusal variants.
/// use adapter_artifact_verifier_sigstore::settings::{
///     SigstoreSettingsDomain, SigstoreSettingsSchemaVersion, SigstoreVerifierSettingsError,
/// };
///
/// // Arrange
/// let v1 = SigstoreSettingsSchemaVersion::V1;
///
/// // Act
/// let ok_name = SigstoreSettingsSchemaVersion::try_from_name(v1.name());
/// let ok_code = SigstoreSettingsSchemaVersion::try_from_wire_code(v1.wire_code());
/// let err_name = SigstoreSettingsSchemaVersion::try_from_name("v2");
/// let err_code = SigstoreSettingsSchemaVersion::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(v1.name(), "v1");
/// assert_eq!(v1.wire_code(), 1_u8);
/// assert_eq!(ok_name, Ok(v1));
/// assert_eq!(ok_code, Ok(v1));
/// assert_eq!(
///     err_name,
///     Err(SigstoreVerifierSettingsError::UnknownIdentifierName {
///         domain: SigstoreSettingsDomain::SchemaVersion,
///         unrecognized_name: "v2".to_owned(),
///     })
/// );
/// assert_eq!(
///     err_code,
///     Err(SigstoreVerifierSettingsError::UnknownWireCode {
///         domain: SigstoreSettingsDomain::SchemaVersion,
///         wire_code: 0_u8,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigstoreSettingsSchemaVersion {
    /// Initial schema version (`"v1"`, `1`).
    V1,
}

/// Two-arm boundary admission return type for [`SigstoreSettingsSchemaVersion`].
pub type SigstoreSettingsSchemaVersionAdmissionReturn =
    Result<SigstoreSettingsSchemaVersion, SigstoreVerifierSettingsError>;

/// Closed Rekor transparency-log inclusion verification policy (`S30@v2`, `XA-08@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RekorInclusionPolicy {
    /// Require verified inclusion proof (`"verified_proof"`, `1`).
    VerifiedProof,
    /// Require verified inclusion proof plus witness checkpoint quorum (`"checkpoint_quorum"`, `2`, shipped default).
    CheckpointQuorum,
}

/// Two-arm boundary admission return type for [`RekorInclusionPolicy`].
pub type RekorInclusionPolicyAdmissionReturn =
    Result<RekorInclusionPolicy, SigstoreVerifierSettingsError>;

/// Closed policy selecting whether historical rotated keys remain verifiable within their validity window (`XA-08@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HistoricalSignerPolicy {
    /// Admit `Active` and `RetiredHistorical` keys within their validity window while keeping `Revoked` refused (`"validity_window"`, `1`, shipped default).
    ValidityWindow,
    /// Admit `Active` keys only while keeping `Revoked` refused (`"active_only"`, `2`).
    ActiveOnly,
}

/// Two-arm boundary admission return type for [`HistoricalSignerPolicy`].
pub type HistoricalSignerPolicyAdmissionReturn =
    Result<HistoricalSignerPolicy, SigstoreVerifierSettingsError>;

/// Closed identifier naming every admitted top-level key in a Sigstore verifier settings document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigstoreSettingsField {
    /// `"schema_version"` (`1`).
    SchemaVersion,
    /// `"trusted_root_id"` (`2`).
    TrustedRootId,
    /// `"rekor_inclusion_policy"` (`3`).
    RekorPolicy,
    /// `"min_rekor_checkpoint_quorum"` (`4`).
    CheckpointQuorum,
    /// `"historical_signer_policy"` (`5`).
    SignerLifecycle,
    /// `"max_trusted_signer_keys"` (`6`).
    TrustedKeyLimit,
    /// `"max_certificate_chain_depth"` (`7`).
    CertChainDepth,
    /// `"max_artifact_bytes"` (`8`).
    ArtifactByteCeiling,
    /// `"max_signature_bundle_bytes"` (`9`).
    BundleByteCeiling,
    /// `"max_provenance_payload_bytes"` (`10`).
    ProvenanceByteCeiling,
    /// `"max_clock_skew_millis"` (`11`).
    ClockSkewMillis,
    /// `"allowed_target_oses"` (`12`).
    AllowedTargetOses,
    /// `"call_deadline_millis"` (`13`).
    CallDeadlineMillis,
    /// `"max_retry_attempts"` (`14`).
    RetryAttempts,
    /// `"retry_initial_backoff_millis"` (`15`).
    InitialBackoffMillis,
    /// `"retry_max_backoff_millis"` (`16`).
    MaxBackoffMillis,
    /// `"retry_jitter_ratio_bps"` (`17`).
    JitterRatioBps,
}

/// Two-arm boundary admission return type for [`SigstoreSettingsField`].
pub type SigstoreSettingsFieldAdmissionReturn =
    Result<SigstoreSettingsField, SigstoreVerifierSettingsError>;

/// Typed constructor parameters carrying all seventeen Sigstore verifier settings fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigstoreVerifierSettingsConstructorParams {
    /// Additive settings document schema version.
    pub schema_version: SigstoreSettingsSchemaVersion,
    /// Sigstore trusted-root bundle identifier (`[a-z0-9._-]`, `1..=128` bytes).
    pub trusted_root_id: String,
    /// Rekor transparency-log inclusion verification policy.
    pub rekor_inclusion_policy: RekorInclusionPolicy,
    /// Minimum Rekor checkpoint witness quorum (`1..=8`).
    pub min_rekor_checkpoint_quorum: u8,
    /// Historical rotated signer key lifecycle admission policy.
    pub historical_signer_policy: HistoricalSignerPolicy,
    /// Maximum trusted signer keys admitted per plan (`1..=64`).
    pub max_trusted_signer_keys: usize,
    /// Maximum X.509 certificate chain depth (`1..=8`).
    pub max_certificate_chain_depth: u8,
    /// Maximum verified artifact byte length (`MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES`).
    pub max_artifact_bytes: u64,
    /// Maximum raw signature-bundle byte length (`MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`).
    pub max_signature_bundle_bytes: usize,
    /// Maximum raw provenance-payload byte length (`MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`).
    pub max_provenance_payload_bytes: usize,
    /// Maximum allowed clock skew in milliseconds (`0..=300_000`).
    pub max_clock_skew_millis: u64,
    /// Non-empty set of admitted host target operating systems.
    pub allowed_target_oses: BTreeSet<ArtifactTargetOs>,
    /// Bounded process-boundary call deadline in milliseconds (`100..=60_000`).
    pub call_deadline_millis: u64,
    /// Maximum retry attempts on transient faults (`0..=5`).
    pub max_retry_attempts: u8,
    /// Initial retry backoff in milliseconds (`50..=5_000`).
    pub retry_initial_backoff_millis: u64,
    /// Maximum retry backoff in milliseconds (`50..=30_000`).
    pub retry_max_backoff_millis: u64,
    /// Retry jitter ratio in basis points (`0..=5_000`).
    pub retry_jitter_ratio_bps: u16,
}

/// Validated, sealed Sigstore verifier settings record (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigstoreVerifierSettings {
    pub(super) schema_version: SigstoreSettingsSchemaVersion,
    pub(super) trusted_root_id: String,
    pub(super) rekor_inclusion_policy: RekorInclusionPolicy,
    pub(super) min_rekor_checkpoint_quorum: u8,
    pub(super) historical_signer_policy: HistoricalSignerPolicy,
    pub(super) max_trusted_signer_keys: usize,
    pub(super) max_certificate_chain_depth: u8,
    pub(super) max_artifact_bytes: u64,
    pub(super) max_signature_bundle_bytes: usize,
    pub(super) max_provenance_payload_bytes: usize,
    pub(super) max_clock_skew_millis: u64,
    pub(super) allowed_target_oses: BTreeSet<ArtifactTargetOs>,
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_max_backoff_millis: u64,
    pub(super) retry_jitter_ratio_bps: u16,
}

/// Fieldless collaborator slot for Sigstore verifier settings admission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierSettingsAdmissionDeps {}

/// Fieldless parameter slot for Sigstore verifier settings admission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierSettingsAdmissionParams {}

/// Two-arm boundary admission outcome for [`SigstoreVerifierSettings`].
pub type SigstoreVerifierSettingsAdmissionReturn =
    Result<SigstoreVerifierSettings, SigstoreVerifierSettingsError>;

/// Function pointer alias matching [`super::admit_sigstore_verifier_settings`].
pub type SigstoreVerifierSettingsAdmissionFn = fn(
    &SigstoreVerifierSettingsAdmissionDeps,
    SigstoreVerifierSettingsAdmissionParams,
    &serde_json::Value,
) -> SigstoreVerifierSettingsAdmissionReturn;

/// Function pointer alias matching [`super::admit_sigstore_verifier_settings_bytes`].
pub type SigstoreVerifierSettingsBytesAdmissionFn = fn(
    &SigstoreVerifierSettingsAdmissionDeps,
    SigstoreVerifierSettingsAdmissionParams,
    &[u8],
) -> SigstoreVerifierSettingsAdmissionReturn;

/// Uniquely owned thread-safe pre-fold configuration refusal error for [`super`] (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigstoreVerifierSettingsError {
    /// Raw settings byte slice was shorter than [`MIN_SETTINGS_DOCUMENT_BYTES`].
    DocumentTooSmall {
        /// Inclusive minimum admitted byte length.
        min_bytes: usize,
        /// Actual untrusted byte length.
        actual_bytes: usize,
    },
    /// Raw settings byte slice exceeded [`MAX_SETTINGS_DOCUMENT_BYTES`] ahead of parsing.
    DocumentExceedsMaximumBytes {
        /// Inclusive maximum admitted byte length.
        max_bytes: usize,
        /// Actual untrusted byte length.
        actual_bytes: usize,
    },
    /// Raw settings byte slice was not valid UTF-8.
    InvalidUtf8Document,
    /// Raw settings UTF-8 text failed strict JSON syntax parsing.
    MalformedJsonDocument,
    /// JSON nesting depth exceeded [`MAX_SETTINGS_JSON_DEPTH`].
    JsonDepthExceedsMaximum {
        /// Inclusive maximum admitted JSON depth.
        max_depth: usize,
        /// Observed JSON depth.
        actual_depth: usize,
    },
    /// JSON document repeated an object key within the same JSON object.
    DuplicateJsonKey {
        /// Repeated object key.
        key: String,
    },
    /// Top-level JSON value was not a JSON object.
    RootNotJsonObject,
    /// Root JSON object exceeded [`MAX_SETTINGS_TOP_LEVEL_KEYS`].
    TopLevelKeyCountExceedsMaximum {
        /// Inclusive maximum admitted top-level key count.
        max_keys: usize,
        /// Observed top-level key count.
        actual_keys: usize,
    },
    /// Root JSON object contained an unrecognized setting key.
    UnknownSettingKey {
        /// Unrecognized top-level key.
        key: String,
    },
    /// Known setting key carried a JSON value of the wrong type.
    InvalidFieldType {
        /// Typed setting field identifier.
        field: SigstoreSettingsField,
    },
    /// Boundary text admission received an unrecognized closed-set identifier spelling.
    UnknownIdentifierName {
        /// Closed-set domain queried.
        domain: SigstoreSettingsDomain,
        /// Unrecognized identifier spelling.
        unrecognized_name: String,
    },
    /// Boundary wire-code admission received an unrecognized or reserved `u8` wire code.
    UnknownWireCode {
        /// Closed-set domain queried.
        domain: SigstoreSettingsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// `trusted_root_id` byte length fell outside [`MIN_TRUSTED_ROOT_ID_BYTES`]..=[`MAX_TRUSTED_ROOT_ID_BYTES`].
    InvalidTrustedRootIdLength {
        /// Inclusive minimum byte length.
        min_bytes: usize,
        /// Inclusive maximum byte length.
        max_bytes: usize,
        /// Observed byte length.
        actual_bytes: usize,
    },
    /// `trusted_root_id` contained a byte outside lowercase ASCII `[a-z0-9._-]`.
    InvalidTrustedRootIdCharacter {
        /// Zero-based byte offset of the first disallowed byte.
        byte_index: usize,
    },
    /// Numeric setting fell outside its declared inclusive `[min_value, max_value]` range.
    IntegerSettingOutOfBounds {
        /// Typed setting field identifier.
        field: SigstoreSettingsField,
        /// Inclusive minimum allowed value.
        min_value: u64,
        /// Inclusive maximum allowed value.
        max_value: u64,
        /// Supplied out-of-range value.
        actual_value: u64,
    },
    /// `allowed_target_oses` set was empty.
    EmptyAllowedTargetOsSet,
    /// `allowed_target_oses` JSON array repeated an admitted [`ArtifactTargetOs`].
    DuplicateAllowedTargetOs {
        /// Duplicated target OS identifier.
        target_os: ArtifactTargetOs,
    },
    /// `retry_initial_backoff_millis` exceeded `retry_max_backoff_millis`.
    InitialBackoffExceedsMaxBackoff {
        /// Supplied initial retry backoff in milliseconds.
        initial_backoff_millis: u64,
        /// Supplied maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
    },
    /// `retry_max_backoff_millis` exceeded `call_deadline_millis`.
    MaxBackoffExceedsCallDeadline {
        /// Supplied maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
        /// Supplied per-call deadline in milliseconds.
        call_deadline_millis: u64,
    },
    /// Upstream `artifact-verifier-port` declaration identifier refusal preserved unchanged.
    ArtifactVerifierDeclaration(ArtifactVerifierDeclarationError),
}

/// Named `proptest` boxed strategy alias generating `serde_json::Value` settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type SigstoreSettingsJsonStrategy = BoxedStrategy<serde_json::Value>;

/// Named `proptest` boxed strategy alias generating raw `Vec<u8>` settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type SigstoreSettingsBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Closed regression fixture classification for persisted malformed-settings replay (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigstoreSettingsRegressionKind {
    /// Raw byte buffer shorter than [`MIN_SETTINGS_DOCUMENT_BYTES`] (`"document_too_small"`).
    DocumentTooSmall,
    /// Raw byte buffer exceeding [`MAX_SETTINGS_DOCUMENT_BYTES`] (`"document_exceeds_max_bytes"`).
    DocumentExceedsMaxBytes,
    /// Raw byte buffer failing UTF-8 validation (`"invalid_utf8"`).
    InvalidUtf8,
    /// Raw UTF-8 text failing strict JSON parsing (`"malformed_json"`).
    MalformedJson,
    /// Nested JSON exceeding [`MAX_SETTINGS_JSON_DEPTH`] (`"json_depth_exceeded"`).
    JsonDepthExceeded,
    /// JSON object containing duplicate keys (`"duplicate_json_key"`).
    DuplicateJsonKey,
    /// Non-object JSON root (`"root_not_object"`).
    RootNotObject,
    /// Top-level JSON object exceeding [`MAX_SETTINGS_TOP_LEVEL_KEYS`] (`"excess_top_level_keys"`).
    ExcessTopLevelKeys,
    /// Unknown top-level setting key (`"unknown_setting_key"`).
    UnknownSettingKey,
    /// Wrong JSON value type for a recognized key (`"invalid_field_type"`).
    InvalidFieldType,
    /// Unrecognized closed identifier spelling (`"unknown_identifier"`).
    UnknownIdentifier,
    /// Invalid `trusted_root_id` length or character (`"invalid_trusted_root_id"`).
    InvalidTrustedRootId,
    /// Out-of-bounds integer setting (`"integer_out_of_bounds"`).
    IntegerOutOfBounds,
    /// Empty or duplicate `allowed_target_oses` array (`"invalid_target_os_set"`).
    InvalidTargetOsSet,
    /// Inverted retry backoff or backoff exceeding call deadline (`"invalid_retry_schedule"`).
    InvalidRetrySchedule,
}

/// Persisted reduced failing input replayed by unit tests and `fuzz/fuzz_targets/settings.rs` (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigstoreVerifierSettingsRegressionCase {
    /// Closed regression category.
    pub kind: SigstoreSettingsRegressionKind,
    /// Human-readable fixture label.
    pub label: String,
    /// Untrusted raw settings bytes replayed into [`super::admit_sigstore_verifier_settings_bytes`].
    pub raw_bytes: Vec<u8>,
    /// Exact expected whole-error refusal.
    pub expected_error: SigstoreVerifierSettingsError,
}
