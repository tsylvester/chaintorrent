//! Public constants, closed identifiers, validated settings structs, four-slot admission signatures, error enum, and `test-support` strategy/regression types for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierIdentifier,
    MAX_TRUSTED_SIGNER_KEYS, SignedArtifactBundleFormDescriptor,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

/// Fixed non-configurable family member identifier bound by every admitted settings value (`IC-02`, `S30@v2`).
pub const BOUND_VERIFIER_IDENTIFIER: ArtifactVerifierIdentifier =
    ArtifactVerifierIdentifier::AppleNotarization;

/// Fixed non-configurable macOS target operating system bound by every admitted settings value (`IC-02`).
pub const BOUND_TARGET_OS: ArtifactTargetOs = ArtifactTargetOs::Macos;

/// Fixed non-configurable signed-artifact bundle form descriptor bound by every admitted settings value (`S30@v2`).
pub const BOUND_SIGNED_BUNDLE_FORM: SignedArtifactBundleFormDescriptor =
    SignedArtifactBundleFormDescriptor::AppleNotarizedTicket;

/// Fixed non-configurable provenance form descriptor bound by every admitted settings value (`S30@v2`).
pub const BOUND_PROVENANCE_FORM: ArtifactProvenanceFormDescriptor =
    ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt;

/// Minimum admitted raw JSON settings document byte length (`2`, smallest JSON object `"{}"`, `XA-01`).
pub const MIN_SETTINGS_DOCUMENT_BYTES: usize = 2;

/// Maximum admitted raw JSON settings document byte length enforced ahead of JSON parsing (`16_384`, 16 KiB, `XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 16_384;

/// Maximum admitted JSON container nesting depth enforced before key extraction (`4`, `XA-01`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;

/// Maximum admitted top-level JSON object key count (`16`, matching `AppleNotarizationSettingsField::ALL.len()`, `XA-01`).
pub const MAX_SETTINGS_TOP_LEVEL_KEYS: usize = 16;

/// Minimum admitted `trusted_root_id` byte length (`1`, `XA-08@v2`).
pub const MIN_TRUSTED_ROOT_ID_BYTES: usize = 1;

/// Maximum admitted `trusted_root_id` byte length (`128`, `XA-08@v2`).
pub const MAX_TRUSTED_ROOT_ID_BYTES: usize = 128;

/// Fail-closed shipped default Apple Developer ID trusted root identifier (`XA-08@v2`, `S30@v2`).
pub const DEFAULT_TRUSTED_ROOT_ID: &str = "apple-developer-id-g2-root-v1";

/// Minimum admitted notarization ticket version floor (`1`, `S30@v2`).
pub const MIN_NOTARIZATION_TICKET_VERSION: u8 = 1;

/// Maximum admitted notarization ticket version floor (`4`, `S30@v2`).
pub const MAX_NOTARIZATION_TICKET_VERSION: u8 = 4;

/// Fail-closed shipped default minimum notarization ticket version (`1`, `S30@v2`).
pub const DEFAULT_MIN_NOTARIZATION_TICKET_VERSION: u8 = 1;

/// Minimum admitted trusted signer key count ceiling (`1`, `XA-08@v2`).
pub const MIN_TRUSTED_SIGNER_KEYS: usize = 1;

/// Maximum admitted trusted signer key count ceiling bound by [`MAX_TRUSTED_SIGNER_KEYS`] (`64`, `XA-08@v2`).
pub const MAX_TRUSTED_SIGNER_KEYS_LIMIT: usize = MAX_TRUSTED_SIGNER_KEYS;

/// Fail-closed shipped default maximum trusted signer key count (`64`, `XA-08@v2`).
pub const DEFAULT_MAX_TRUSTED_SIGNER_KEYS: usize = 64;

/// Minimum admitted Developer ID certificate chain depth (`1`, `XA-08@v2`).
pub const MIN_CERTIFICATE_CHAIN_DEPTH: u8 = 1;

/// Maximum admitted Developer ID certificate chain depth (`8`, `XA-08@v2`).
pub const MAX_CERTIFICATE_CHAIN_DEPTH: u8 = 8;

/// Fail-closed shipped default maximum Developer ID certificate chain depth (`4`, `XA-08@v2`).
pub const DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH: u8 = 4;

/// Fail-closed shipped default maximum verified artifact byte ceiling (`536_870_912`, 512 MiB, `SI-04@v2`).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 536_870_912;

/// Fail-closed shipped default maximum signed-artifact bundle byte ceiling (`16_384`, 16 KiB, `SI-04@v2`, `S30@v2`).
pub const DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES: usize = 16_384;

/// Fail-closed shipped default maximum stapled notarization receipt byte ceiling (`16_384`, 16 KiB, `SI-04@v2`, `S30@v2`).
pub const DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES: usize = 16_384;

/// Minimum admitted clock-skew tolerance in milliseconds (`0`, `XA-08@v2`).
pub const MIN_CLOCK_SKEW_MILLIS: u64 = 0;

/// Maximum admitted clock-skew tolerance in milliseconds (`300_000`, 5 min, `XA-08@v2`).
pub const MAX_CLOCK_SKEW_MILLIS: u64 = 300_000;

/// Fail-closed shipped default clock-skew tolerance in milliseconds (`60_000`, 60 s, `XA-08@v2`).
pub const DEFAULT_CLOCK_SKEW_MILLIS: u64 = 60_000;

/// Minimum admitted process-boundary call deadline in milliseconds (`100`, `S30@v2`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Maximum admitted process-boundary call deadline in milliseconds (`60_000`, 60 s, `S30@v2`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 60_000;

/// Fail-closed shipped default process-boundary call deadline in milliseconds (`10_000`, 10 s, `S30@v2`).
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 10_000;

/// Minimum admitted retry attempt count (`0`, `S30@v2`).
pub const MIN_RETRY_ATTEMPTS: u8 = 0;

/// Maximum admitted retry attempt count (`5`, `S30@v2`).
pub const MAX_RETRY_ATTEMPTS: u8 = 5;

/// Fail-closed shipped default retry attempt count (`2`, `S30@v2`).
pub const DEFAULT_RETRY_ATTEMPTS: u8 = 2;

/// Minimum admitted initial retry backoff in milliseconds (`50`, `S30@v2`).
pub const MIN_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 50;

/// Maximum admitted initial retry backoff in milliseconds (`5_000`, `S30@v2`).
pub const MAX_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 5_000;

/// Fail-closed shipped default initial retry backoff in milliseconds (`250`, `S30@v2`).
pub const DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 250;

/// Minimum admitted maximum retry backoff in milliseconds (`50`, `S30@v2`).
pub const MIN_RETRY_MAX_BACKOFF_MILLIS: u64 = 50;

/// Maximum admitted maximum retry backoff in milliseconds (`30_000`, `S30@v2`).
pub const MAX_RETRY_MAX_BACKOFF_MILLIS: u64 = 30_000;

/// Fail-closed shipped default maximum retry backoff in milliseconds (`4_000`, `S30@v2`).
pub const DEFAULT_RETRY_MAX_BACKOFF_MILLIS: u64 = 4_000;

/// Minimum admitted retry jitter ratio in basis points (`0`, 0%, `S30@v2`).
pub const MIN_RETRY_JITTER_RATIO_BPS: u16 = 0;

/// Maximum admitted retry jitter ratio in basis points (`5_000`, 50%, `S30@v2`).
pub const MAX_RETRY_JITTER_RATIO_BPS: u16 = 5_000;

/// Fail-closed shipped default retry jitter ratio in basis points (`2_000`, 20%, `S30@v2`).
pub const DEFAULT_RETRY_JITTER_RATIO_BPS: u16 = 2_000;

/// Closed identifier naming every closed identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppleNotarizationSettingsDomain {
    /// Domain of [`AppleNotarizationSettingsDomain`] (`"domain"`, `1`).
    Domain,
    /// Domain of [`AppleNotarizationSettingsSchemaVersion`] (`"schema_version"`, `2`).
    SchemaVersion,
    /// Domain of [`StapledTicketPolicy`] (`"ticket_policy"`, `3`).
    TicketPolicy,
    /// Domain of [`HistoricalSignerPolicy`] (`"signer_lifecycle"`, `4`).
    SignerLifecycle,
    /// Domain of [`AppleNotarizationSettingsField`] (`"setting_field"`, `5`).
    SettingField,
}

/// Two-arm boundary admission return type for [`AppleNotarizationSettingsDomain`].
pub type AppleNotarizationSettingsDomainAdmissionReturn =
    Result<AppleNotarizationSettingsDomain, AppleNotarizationVerifierSettingsError>;

/// Closed additive settings document schema version identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppleNotarizationSettingsSchemaVersion {
    /// Initial settings document schema version (`"v1"`, `1`).
    V1,
}

/// Two-arm boundary admission return type for [`AppleNotarizationSettingsSchemaVersion`].
pub type AppleNotarizationSettingsSchemaVersionAdmissionReturn =
    Result<AppleNotarizationSettingsSchemaVersion, AppleNotarizationVerifierSettingsError>;

/// Closed stapled notarization ticket enforcement policy (`S30@v2`, `XA-08@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StapledTicketPolicy {
    /// Requires a valid stapled notarization ticket without enforcing Hardened Runtime flags (`"stapled_only"`, `1`).
    StapledOnly,
    /// Fail-closed shipped default requiring both a valid stapled notarization ticket and macOS Hardened Runtime (`"hardened_runtime"`, `2`).
    HardenedRuntime,
}

/// Two-arm boundary admission return type for [`StapledTicketPolicy`].
pub type StapledTicketPolicyAdmissionReturn =
    Result<StapledTicketPolicy, AppleNotarizationVerifierSettingsError>;

/// Closed policy selecting whether retired historical Developer ID signer keys within their validity window are admitted (`XA-08@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HistoricalSignerPolicy {
    /// Shipped default admitting `RetiredHistorical` keys within their validity window alongside `Active` keys while `Revoked` stays refused (`"validity_window"`, `1`).
    ValidityWindow,
    /// Admits `Active` Developer ID keys only while refusing both `RetiredHistorical` and `Revoked` keys (`"active_only"`, `2`).
    ActiveOnly,
}

/// Two-arm boundary admission return type for [`HistoricalSignerPolicy`].
pub type HistoricalSignerPolicyAdmissionReturn =
    Result<HistoricalSignerPolicy, AppleNotarizationVerifierSettingsError>;

/// Closed identifier typing every configurable settings field for field-level type and bound refusals (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppleNotarizationSettingsField {
    /// Settings document schema version (`"schema_version"`, `1`).
    SchemaVersion,
    /// Trusted Apple Developer ID root identifier (`"trusted_root_id"`, `2`).
    TrustedRootId,
    /// Stapled notarization ticket policy (`"stapled_ticket_policy"`, `3`).
    TicketPolicy,
    /// Minimum notarization ticket version floor (`"min_notarization_ticket_version"`, `4`).
    MinTicketVersion,
    /// Historical rotated signer key lifecycle policy (`"historical_signer_policy"`, `5`).
    SignerLifecycle,
    /// Maximum trusted signer key count (`"max_trusted_signer_keys"`, `6`).
    TrustedKeyLimit,
    /// Maximum Developer ID certificate chain depth (`"max_certificate_chain_depth"`, `7`).
    CertChainDepth,
    /// Maximum verified artifact payload byte ceiling (`"max_artifact_bytes"`, `8`).
    ArtifactByteCeiling,
    /// Maximum signed-artifact bundle byte ceiling (`"max_signature_bundle_bytes"`, `9`).
    BundleByteCeiling,
    /// Maximum stapled notarization receipt byte ceiling (`"max_notarization_receipt_bytes"`, `10`).
    ReceiptByteCeiling,
    /// Maximum clock-skew tolerance in milliseconds (`"max_clock_skew_millis"`, `11`).
    ClockSkewMillis,
    /// Per-call process-boundary deadline in milliseconds (`"call_deadline_millis"`, `12`).
    CallDeadlineMillis,
    /// Maximum retry attempt count (`"max_retry_attempts"`, `13`).
    RetryAttempts,
    /// Initial retry backoff delay in milliseconds (`"retry_initial_backoff_millis"`, `14`).
    InitialBackoffMillis,
    /// Maximum retry backoff delay in milliseconds (`"retry_max_backoff_millis"`, `15`).
    MaxBackoffMillis,
    /// Retry jitter ratio in basis points (`"retry_jitter_ratio_bps"`, `16`).
    JitterRatioBps,
}

/// Two-arm boundary admission return type for [`AppleNotarizationSettingsField`].
pub type AppleNotarizationSettingsFieldAdmissionReturn =
    Result<AppleNotarizationSettingsField, AppleNotarizationVerifierSettingsError>;

/// Typed constructor parameters for [`AppleNotarizationVerifierSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationVerifierSettingsConstructorParams {
    /// Settings document schema version.
    pub schema_version: AppleNotarizationSettingsSchemaVersion,
    /// Trusted Apple Developer ID root identifier (`[a-z0-9._-]`, `1..=128` bytes).
    pub trusted_root_id: String,
    /// Stapled notarization ticket enforcement policy.
    pub stapled_ticket_policy: StapledTicketPolicy,
    /// Minimum notarization ticket version floor (`1..=4`).
    pub min_notarization_ticket_version: u8,
    /// Historical signer key lifecycle policy.
    pub historical_signer_policy: HistoricalSignerPolicy,
    /// Maximum trusted signer key count (`1..=64`).
    pub max_trusted_signer_keys: usize,
    /// Maximum certificate chain depth (`1..=8`).
    pub max_certificate_chain_depth: u8,
    /// Maximum verified artifact payload byte ceiling (`1..=536_870_912`).
    pub max_artifact_bytes: u64,
    /// Maximum signed-artifact bundle byte ceiling (`1..=16_384`).
    pub max_signature_bundle_bytes: usize,
    /// Maximum stapled notarization receipt byte ceiling (`1..=16_384`).
    pub max_notarization_receipt_bytes: usize,
    /// Maximum clock-skew tolerance in milliseconds (`0..=300_000`).
    pub max_clock_skew_millis: u64,
    /// Per-call process-boundary deadline in milliseconds (`100..=60_000`).
    pub call_deadline_millis: u64,
    /// Maximum retry attempt count (`0..=5`).
    pub max_retry_attempts: u8,
    /// Initial retry backoff in milliseconds (`50..=5_000`).
    pub retry_initial_backoff_millis: u64,
    /// Maximum retry backoff in milliseconds (`50..=30_000`).
    pub retry_max_backoff_millis: u64,
    /// Retry jitter ratio in basis points (`0..=5_000`).
    pub retry_jitter_ratio_bps: u16,
}

/// Validated owned Apple Notarization verifier configuration with private fields and read-only accessors (`XA-01`, `SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationVerifierSettings {
    pub(super) schema_version: AppleNotarizationSettingsSchemaVersion,
    pub(super) trusted_root_id: String,
    pub(super) stapled_ticket_policy: StapledTicketPolicy,
    pub(super) min_notarization_ticket_version: u8,
    pub(super) historical_signer_policy: HistoricalSignerPolicy,
    pub(super) max_trusted_signer_keys: usize,
    pub(super) max_certificate_chain_depth: u8,
    pub(super) max_artifact_bytes: u64,
    pub(super) max_signature_bundle_bytes: usize,
    pub(super) max_notarization_receipt_bytes: usize,
    pub(super) max_clock_skew_millis: u64,
    pub(super) call_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_max_backoff_millis: u64,
    pub(super) retry_jitter_ratio_bps: u16,
}

/// Fieldless dependencies slot for standalone Apple Notarization settings admission functions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierSettingsAdmissionDeps {}

/// Fieldless parameters slot for standalone Apple Notarization settings admission functions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierSettingsAdmissionParams {}

/// Two-arm boundary admission return type for [`AppleNotarizationVerifierSettings`].
pub type AppleNotarizationVerifierSettingsAdmissionReturn =
    Result<AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsError>;

/// Standalone function pointer type for [`super::admit_apple_notarization_verifier_settings`].
pub type AppleNotarizationVerifierSettingsAdmissionFn =
    fn(
        &AppleNotarizationVerifierSettingsAdmissionDeps,
        AppleNotarizationVerifierSettingsAdmissionParams,
        &serde_json::Value,
    ) -> AppleNotarizationVerifierSettingsAdmissionReturn;

/// Standalone function pointer type for [`super::admit_apple_notarization_verifier_settings_bytes`].
pub type AppleNotarizationVerifierSettingsBytesAdmissionFn =
    fn(
        &AppleNotarizationVerifierSettingsAdmissionDeps,
        AppleNotarizationVerifierSettingsAdmissionParams,
        &[u8],
    ) -> AppleNotarizationVerifierSettingsAdmissionReturn;

/// Uniquely owned thread-safe pre-fold configuration refusal error for Apple Notarization settings admission (`XA-01`, `SI-04@v2`, `XA-08@v2`, `S30@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppleNotarizationVerifierSettingsError {
    /// Raw JSON settings buffer is smaller than [`MIN_SETTINGS_DOCUMENT_BYTES`].
    DocumentTooSmall {
        /// Minimum admitted byte length.
        min_bytes: usize,
        /// Actual presented byte length.
        actual_bytes: usize,
    },
    /// Raw JSON settings buffer exceeds [`MAX_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsMaximumBytes {
        /// Maximum admitted byte length.
        max_bytes: usize,
        /// Actual presented byte length.
        actual_bytes: usize,
    },
    /// Raw settings buffer is not valid UTF-8.
    InvalidUtf8Document,
    /// Raw settings document failed strict JSON syntax parsing.
    MalformedJsonDocument,
    /// Raw JSON settings document repeats an object key within the same JSON object.
    DuplicateJsonKey {
        /// Repeated object key decoded from JSON.
        key: String,
    },
    /// JSON settings document nesting depth exceeds [`MAX_SETTINGS_JSON_DEPTH`].
    JsonDepthExceedsMaximum {
        /// Maximum admitted nesting depth.
        max_depth: usize,
        /// Measured nesting depth.
        actual_depth: usize,
    },
    /// JSON settings document root value is not a JSON object.
    RootNotJsonObject,
    /// Root JSON object carries more than [`MAX_SETTINGS_TOP_LEVEL_KEYS`] keys.
    TopLevelKeyCountExceedsMaximum {
        /// Maximum admitted top-level key count.
        max_keys: usize,
        /// Actual top-level key count.
        actual_keys: usize,
    },
    /// Root JSON object contains an unrecognized setting key.
    UnknownSettingKey {
        /// Unrecognized setting key name.
        key: String,
    },
    /// Recognized setting key carries a JSON value of an incompatible type.
    InvalidFieldType {
        /// Setting field whose JSON value failed type narrowing.
        field: AppleNotarizationSettingsField,
    },
    /// Boundary text admission received an unrecognized closed-set identifier spelling.
    UnknownIdentifierName {
        /// Closed-set domain that refused the spelling.
        domain: AppleNotarizationSettingsDomain,
        /// Unrecognized spelling presented at the boundary.
        unrecognized_name: String,
    },
    /// Boundary wire-code admission received an unrecognized `u8` wire code.
    UnknownWireCode {
        /// Closed-set domain that refused the wire code.
        domain: AppleNotarizationSettingsDomain,
        /// Unrecognized wire code presented at the boundary.
        wire_code: u8,
    },
    /// `trusted_root_id` byte length lies outside `MIN_TRUSTED_ROOT_ID_BYTES..=MAX_TRUSTED_ROOT_ID_BYTES`.
    InvalidTrustedRootIdLength {
        /// Minimum admitted length in bytes.
        min_bytes: usize,
        /// Maximum admitted length in bytes.
        max_bytes: usize,
        /// Actual length in bytes.
        actual_bytes: usize,
    },
    /// `trusted_root_id` contains a byte outside lowercase ASCII `[a-z0-9._-]`.
    InvalidTrustedRootIdCharacter {
        /// Zero-based byte offset of the first disallowed byte.
        byte_index: usize,
    },
    /// Integer setting value lies outside its declared `MIN_*..=MAX_*` interval.
    IntegerSettingOutOfBounds {
        /// Setting field whose integer value violated bounds.
        field: AppleNotarizationSettingsField,
        /// Inclusive minimum bound.
        min_value: u64,
        /// Inclusive maximum bound.
        max_value: u64,
        /// Presented integer value.
        actual_value: u64,
    },
    /// Initial retry backoff exceeds maximum retry backoff.
    InitialBackoffExceedsMaxBackoff {
        /// Presented initial retry backoff in milliseconds.
        initial_backoff_millis: u64,
        /// Presented maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
    },
    /// Maximum retry backoff exceeds the per-call deadline.
    MaxBackoffExceedsCallDeadline {
        /// Presented maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
        /// Presented per-call deadline in milliseconds.
        call_deadline_millis: u64,
    },
}

/// Named `proptest` boxed strategy type for `serde_json::Value` Apple Notarization settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type AppleNotarizationSettingsJsonStrategy = BoxedStrategy<serde_json::Value>;

/// Named `proptest` boxed strategy type for raw JSON byte-slice Apple Notarization settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type AppleNotarizationSettingsBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Closed regression fixture kind classifying persisted settings admission refusal fixtures.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppleNotarizationSettingsRegressionKind {
    /// Empty or 1-byte raw buffer (`"document_too_small"`).
    DocumentTooSmall,
    /// Raw buffer exceeding `MAX_SETTINGS_DOCUMENT_BYTES` (`"document_exceeds_max"`).
    DocumentExceedsMax,
    /// Non-UTF-8 raw bytes (`"invalid_utf8"`).
    InvalidUtf8,
    /// Syntactically malformed JSON (`"malformed_json"`).
    MalformedJson,
    /// Duplicate key within a JSON object (`"duplicate_key"`).
    DuplicateKey,
    /// Nesting depth exceeding `MAX_SETTINGS_JSON_DEPTH` (`"json_depth_exceeded"`).
    JsonDepthExceeded,
    /// Non-object JSON root (`"non_object_root"`).
    NonObjectRoot,
    /// Unknown top-level setting key (`"unknown_key"`).
    UnknownKey,
    /// Incompatible JSON field value type (`"invalid_field_type"`).
    InvalidFieldType,
    /// Unrecognized closed identifier spelling (`"unknown_identifier"`).
    UnknownIdentifier,
    /// Invalid `trusted_root_id` length or character (`"invalid_trusted_root"`).
    InvalidTrustedRoot,
    /// Out-of-bounds integer setting (`"integer_out_of_bounds"`).
    IntegerOutOfBounds,
    /// Inverted backoff or backoff-exceeds-deadline schedule (`"invalid_backoff_schedule"`).
    InvalidBackoffSchedule,
}

/// Persisted minimal regression replay fixture for Apple Notarization settings admission.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleNotarizationVerifierSettingsRegressionCase {
    /// Closed regression classification kind.
    pub kind: AppleNotarizationSettingsRegressionKind,
    /// Stable diagnostic label identifying the persisted case.
    pub label: &'static str,
    /// Raw JSON settings document bytes fed to [`super::admit_apple_notarization_verifier_settings_bytes`].
    pub raw_bytes: Vec<u8>,
    /// Exact expected configuration refusal error.
    pub expected_error: AppleNotarizationVerifierSettingsError,
}

/// Field-by-field overrides for [`super::build_apple_notarization_verifier_settings_constructor_params`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierSettingsConstructorParamsOverrides {
    /// Override for `schema_version`.
    pub schema_version: Option<AppleNotarizationSettingsSchemaVersion>,
    /// Override for `trusted_root_id`.
    pub trusted_root_id: Option<String>,
    /// Override for `stapled_ticket_policy`.
    pub stapled_ticket_policy: Option<StapledTicketPolicy>,
    /// Override for `min_notarization_ticket_version`.
    pub min_notarization_ticket_version: Option<u8>,
    /// Override for `historical_signer_policy`.
    pub historical_signer_policy: Option<HistoricalSignerPolicy>,
    /// Override for `max_trusted_signer_keys`.
    pub max_trusted_signer_keys: Option<usize>,
    /// Override for `max_certificate_chain_depth`.
    pub max_certificate_chain_depth: Option<u8>,
    /// Override for `max_artifact_bytes`.
    pub max_artifact_bytes: Option<u64>,
    /// Override for `max_signature_bundle_bytes`.
    pub max_signature_bundle_bytes: Option<usize>,
    /// Override for `max_notarization_receipt_bytes`.
    pub max_notarization_receipt_bytes: Option<usize>,
    /// Override for `max_clock_skew_millis`.
    pub max_clock_skew_millis: Option<u64>,
    /// Override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Override for `retry_initial_backoff_millis`.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Override for `retry_max_backoff_millis`.
    pub retry_max_backoff_millis: Option<u64>,
    /// Override for `retry_jitter_ratio_bps`.
    pub retry_jitter_ratio_bps: Option<u16>,
}
