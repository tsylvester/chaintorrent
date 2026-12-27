//! Test-support builders, overrides, regression fixtures, and standalone function mocks for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, ArtifactVerifierDeclarationError, ArtifactVerifierDomain,
};
use serde_json::{Map, Value};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CLOCK_SKEW_MILLIS, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH, DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
    DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
    DEFAULT_REKOR_CHECKPOINT_QUORUM, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    DEFAULT_RETRY_JITTER_RATIO_BPS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_TRUSTED_ROOT_ID,
    HistoricalSignerPolicy, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_TOP_LEVEL_KEYS, MAX_TRUSTED_ROOT_ID_BYTES, MIN_REKOR_CHECKPOINT_QUORUM,
    MIN_SETTINGS_DOCUMENT_BYTES, MIN_TRUSTED_ROOT_ID_BYTES, RekorInclusionPolicy,
    SigstoreSettingsDomain, SigstoreSettingsField, SigstoreSettingsRegressionKind,
    SigstoreSettingsSchemaVersion, SigstoreVerifierSettings, SigstoreVerifierSettingsAdmissionDeps,
    SigstoreVerifierSettingsAdmissionParams, SigstoreVerifierSettingsAdmissionReturn,
    SigstoreVerifierSettingsConstructorParams, SigstoreVerifierSettingsError,
    SigstoreVerifierSettingsRegressionCase,
};

impl SigstoreSettingsRegressionKind {
    /// All closed regression categories in strictly ascending `Ord` order.
    pub const ALL: [Self; 15] = [
        Self::DocumentTooSmall,
        Self::DocumentExceedsMaxBytes,
        Self::InvalidUtf8,
        Self::MalformedJson,
        Self::JsonDepthExceeded,
        Self::DuplicateJsonKey,
        Self::RootNotObject,
        Self::ExcessTopLevelKeys,
        Self::UnknownSettingKey,
        Self::InvalidFieldType,
        Self::UnknownIdentifier,
        Self::InvalidTrustedRootId,
        Self::IntegerOutOfBounds,
        Self::InvalidTargetOsSet,
        Self::InvalidRetrySchedule,
    ];

    /// Returns the canonical lowercase snake-case spelling of this regression category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DocumentTooSmall => "document_too_small",
            Self::DocumentExceedsMaxBytes => "document_exceeds_max_bytes",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::MalformedJson => "malformed_json",
            Self::JsonDepthExceeded => "json_depth_exceeded",
            Self::DuplicateJsonKey => "duplicate_json_key",
            Self::RootNotObject => "root_not_object",
            Self::ExcessTopLevelKeys => "excess_top_level_keys",
            Self::UnknownSettingKey => "unknown_setting_key",
            Self::InvalidFieldType => "invalid_field_type",
            Self::UnknownIdentifier => "unknown_identifier",
            Self::InvalidTrustedRootId => "invalid_trusted_root_id",
            Self::IntegerOutOfBounds => "integer_out_of_bounds",
            Self::InvalidTargetOsSet => "invalid_target_os_set",
            Self::InvalidRetrySchedule => "invalid_retry_schedule",
        }
    }
}

/// Optional field overrides for building [`SigstoreVerifierSettingsConstructorParams`] in tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigstoreVerifierSettingsConstructorParamsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<SigstoreSettingsSchemaVersion>,
    /// Optional override for `trusted_root_id`.
    pub trusted_root_id: Option<String>,
    /// Optional override for `rekor_inclusion_policy`.
    pub rekor_inclusion_policy: Option<RekorInclusionPolicy>,
    /// Optional override for `min_rekor_checkpoint_quorum`.
    pub min_rekor_checkpoint_quorum: Option<u8>,
    /// Optional override for `historical_signer_policy`.
    pub historical_signer_policy: Option<HistoricalSignerPolicy>,
    /// Optional override for `max_trusted_signer_keys`.
    pub max_trusted_signer_keys: Option<usize>,
    /// Optional override for `max_certificate_chain_depth`.
    pub max_certificate_chain_depth: Option<u8>,
    /// Optional override for `max_artifact_bytes`.
    pub max_artifact_bytes: Option<u64>,
    /// Optional override for `max_signature_bundle_bytes`.
    pub max_signature_bundle_bytes: Option<usize>,
    /// Optional override for `max_provenance_payload_bytes`.
    pub max_provenance_payload_bytes: Option<usize>,
    /// Optional override for `max_clock_skew_millis`.
    pub max_clock_skew_millis: Option<u64>,
    /// Optional override for `allowed_target_oses`.
    pub allowed_target_oses: Option<BTreeSet<ArtifactTargetOs>>,
    /// Optional override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional override for `retry_initial_backoff_millis`.
    pub retry_initial_backoff_millis: Option<u64>,
    /// Optional override for `retry_max_backoff_millis`.
    pub retry_max_backoff_millis: Option<u64>,
    /// Optional override for `retry_jitter_ratio_bps`.
    pub retry_jitter_ratio_bps: Option<u16>,
}

/// Builds a [`SigstoreVerifierSettingsConstructorParams`] seeded with shipped defaults plus explicit overrides.
#[must_use]
pub fn build_sigstore_verifier_settings_constructor_params(
    overrides: SigstoreVerifierSettingsConstructorParamsOverrides,
) -> SigstoreVerifierSettingsConstructorParams {
    SigstoreVerifierSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(SigstoreSettingsSchemaVersion::V1),
        trusted_root_id: overrides
            .trusted_root_id
            .unwrap_or_else(|| DEFAULT_TRUSTED_ROOT_ID.to_owned()),
        rekor_inclusion_policy: overrides
            .rekor_inclusion_policy
            .unwrap_or(RekorInclusionPolicy::CheckpointQuorum),
        min_rekor_checkpoint_quorum: overrides
            .min_rekor_checkpoint_quorum
            .unwrap_or(DEFAULT_REKOR_CHECKPOINT_QUORUM),
        historical_signer_policy: overrides
            .historical_signer_policy
            .unwrap_or(HistoricalSignerPolicy::ValidityWindow),
        max_trusted_signer_keys: overrides
            .max_trusted_signer_keys
            .unwrap_or(DEFAULT_MAX_TRUSTED_SIGNER_KEYS),
        max_certificate_chain_depth: overrides
            .max_certificate_chain_depth
            .unwrap_or(DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH),
        max_artifact_bytes: overrides
            .max_artifact_bytes
            .unwrap_or(DEFAULT_MAX_ARTIFACT_BYTES),
        max_signature_bundle_bytes: overrides
            .max_signature_bundle_bytes
            .unwrap_or(DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES),
        max_provenance_payload_bytes: overrides
            .max_provenance_payload_bytes
            .unwrap_or(DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES),
        max_clock_skew_millis: overrides
            .max_clock_skew_millis
            .unwrap_or(DEFAULT_CLOCK_SKEW_MILLIS),
        allowed_target_oses: overrides
            .allowed_target_oses
            .unwrap_or_else(|| ArtifactTargetOs::ALL.into_iter().collect()),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_RETRY_ATTEMPTS),
        retry_initial_backoff_millis: overrides
            .retry_initial_backoff_millis
            .unwrap_or(DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_max_backoff_millis: overrides
            .retry_max_backoff_millis
            .unwrap_or(DEFAULT_RETRY_MAX_BACKOFF_MILLIS),
        retry_jitter_ratio_bps: overrides
            .retry_jitter_ratio_bps
            .unwrap_or(DEFAULT_RETRY_JITTER_RATIO_BPS),
    }
}

/// Builds a validated [`SigstoreVerifierSettings`] from overrides, falling back to [`SigstoreVerifierSettings::shipped_defaults`] if overrides violate invariants.
#[must_use]
pub fn build_sigstore_verifier_settings(
    overrides: SigstoreVerifierSettingsConstructorParamsOverrides,
) -> SigstoreVerifierSettings {
    let params = build_sigstore_verifier_settings_constructor_params(overrides);
    SigstoreVerifierSettings::try_new(params)
        .unwrap_or_else(|_| SigstoreVerifierSettings::shipped_defaults())
}

/// Builds a JSON settings document (`serde_json::Value`) from overrides.
#[must_use]
pub fn build_sigstore_verifier_settings_json(
    overrides: SigstoreVerifierSettingsConstructorParamsOverrides,
) -> Value {
    let params = build_sigstore_verifier_settings_constructor_params(overrides);
    let mut map = Map::new();
    map.insert(
        SigstoreSettingsField::SchemaVersion.name().to_owned(),
        Value::String(params.schema_version.name().to_owned()),
    );
    map.insert(
        SigstoreSettingsField::TrustedRootId.name().to_owned(),
        Value::String(params.trusted_root_id),
    );
    map.insert(
        SigstoreSettingsField::RekorPolicy.name().to_owned(),
        Value::String(params.rekor_inclusion_policy.name().to_owned()),
    );
    map.insert(
        SigstoreSettingsField::CheckpointQuorum.name().to_owned(),
        Value::from(params.min_rekor_checkpoint_quorum),
    );
    map.insert(
        SigstoreSettingsField::SignerLifecycle.name().to_owned(),
        Value::String(params.historical_signer_policy.name().to_owned()),
    );
    map.insert(
        SigstoreSettingsField::TrustedKeyLimit.name().to_owned(),
        Value::from(params.max_trusted_signer_keys),
    );
    map.insert(
        SigstoreSettingsField::CertChainDepth.name().to_owned(),
        Value::from(params.max_certificate_chain_depth),
    );
    map.insert(
        SigstoreSettingsField::ArtifactByteCeiling.name().to_owned(),
        Value::from(params.max_artifact_bytes),
    );
    map.insert(
        SigstoreSettingsField::BundleByteCeiling.name().to_owned(),
        Value::from(params.max_signature_bundle_bytes),
    );
    map.insert(
        SigstoreSettingsField::ProvenanceByteCeiling
            .name()
            .to_owned(),
        Value::from(params.max_provenance_payload_bytes),
    );
    map.insert(
        SigstoreSettingsField::ClockSkewMillis.name().to_owned(),
        Value::from(params.max_clock_skew_millis),
    );
    map.insert(
        SigstoreSettingsField::AllowedTargetOses.name().to_owned(),
        Value::Array(
            params
                .allowed_target_oses
                .into_iter()
                .map(|os| Value::String(os.name().to_owned()))
                .collect(),
        ),
    );
    map.insert(
        SigstoreSettingsField::CallDeadlineMillis.name().to_owned(),
        Value::from(params.call_deadline_millis),
    );
    map.insert(
        SigstoreSettingsField::RetryAttempts.name().to_owned(),
        Value::from(params.max_retry_attempts),
    );
    map.insert(
        SigstoreSettingsField::InitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(params.retry_initial_backoff_millis),
    );
    map.insert(
        SigstoreSettingsField::MaxBackoffMillis.name().to_owned(),
        Value::from(params.retry_max_backoff_millis),
    );
    map.insert(
        SigstoreSettingsField::JitterRatioBps.name().to_owned(),
        Value::from(params.retry_jitter_ratio_bps),
    );
    Value::Object(map)
}

/// Builds canonical UTF-8 JSON bytes for a settings document from overrides.
#[must_use]
pub fn build_sigstore_verifier_settings_bytes(
    overrides: SigstoreVerifierSettingsConstructorParamsOverrides,
) -> Vec<u8> {
    let value = build_sigstore_verifier_settings_json(overrides);
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec())
}

/// Standalone function mock matching [`super::SigstoreVerifierSettingsAdmissionFn`], returning shipped defaults.
pub fn mock_admit_sigstore_verifier_settings(
    _deps: &SigstoreVerifierSettingsAdmissionDeps,
    _params: SigstoreVerifierSettingsAdmissionParams,
    _payload: &Value,
) -> SigstoreVerifierSettingsAdmissionReturn {
    Ok(SigstoreVerifierSettings::shipped_defaults())
}

/// Standalone function mock matching [`super::SigstoreVerifierSettingsBytesAdmissionFn`], returning shipped defaults.
pub fn mock_admit_sigstore_verifier_settings_bytes(
    _deps: &SigstoreVerifierSettingsAdmissionDeps,
    _params: SigstoreVerifierSettingsAdmissionParams,
    _payload: &[u8],
) -> SigstoreVerifierSettingsAdmissionReturn {
    Ok(SigstoreVerifierSettings::shipped_defaults())
}

/// Persisted reduced malformed-settings regression cases replayed by unit tests and the `settings` fuzz target (`XA-01`).
#[must_use]
pub fn persisted_sigstore_verifier_settings_regression_cases()
-> Vec<SigstoreVerifierSettingsRegressionCase> {
    let oversized_len = MAX_SETTINGS_DOCUMENT_BYTES + 1;
    let mut excess_keys_body = String::from("{");
    for index in 0..=MAX_SETTINGS_TOP_LEVEL_KEYS {
        if index > 0 {
            excess_keys_body.push(',');
        }
        excess_keys_body.push_str(&format!("\"k{index}\":1"));
    }
    excess_keys_body.push('}');

    vec![
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::DocumentTooSmall,
            label: "empty_slice".to_owned(),
            raw_bytes: Vec::new(),
            expected_error: SigstoreVerifierSettingsError::DocumentTooSmall {
                min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: 0,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::DocumentExceedsMaxBytes,
            label: "oversized_16kib_plus_1".to_owned(),
            raw_bytes: vec![b' '; oversized_len],
            expected_error: SigstoreVerifierSettingsError::DocumentExceedsMaximumBytes {
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: oversized_len,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::InvalidUtf8,
            label: "invalid_utf8_bytes".to_owned(),
            raw_bytes: vec![0xFF, 0xFE],
            expected_error: SigstoreVerifierSettingsError::InvalidUtf8Document,
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::MalformedJson,
            label: "truncated_json_object".to_owned(),
            raw_bytes: b"{\"schema_version\":".to_vec(),
            expected_error: SigstoreVerifierSettingsError::MalformedJsonDocument,
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::JsonDepthExceeded,
            label: "depth_five_nested_object".to_owned(),
            raw_bytes: b"{\"a\":{\"b\":{\"c\":{\"d\":1}}}}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
                actual_depth: 5,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::DuplicateJsonKey,
            label: "duplicate_top_level_key".to_owned(),
            raw_bytes: b"{\"schema_version\":\"v1\",\"schema_version\":\"v1\"}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::DuplicateJsonKey {
                key: "schema_version".to_owned(),
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::RootNotObject,
            label: "array_root".to_owned(),
            raw_bytes: b"[]".to_vec(),
            expected_error: SigstoreVerifierSettingsError::RootNotJsonObject,
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::ExcessTopLevelKeys,
            label: "eighteen_top_level_keys".to_owned(),
            raw_bytes: excess_keys_body.into_bytes(),
            expected_error: SigstoreVerifierSettingsError::TopLevelKeyCountExceedsMaximum {
                max_keys: MAX_SETTINGS_TOP_LEVEL_KEYS,
                actual_keys: MAX_SETTINGS_TOP_LEVEL_KEYS + 1,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::UnknownSettingKey,
            label: "unknown_setting_key".to_owned(),
            raw_bytes: b"{\"disable_rekor\":true}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::UnknownSettingKey {
                key: "disable_rekor".to_owned(),
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::InvalidFieldType,
            label: "float_retry_attempts".to_owned(),
            raw_bytes: b"{\"max_retry_attempts\":1.5}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::InvalidFieldType {
                field: SigstoreSettingsField::RetryAttempts,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::UnknownIdentifier,
            label: "unknown_schema_version_v2".to_owned(),
            raw_bytes: b"{\"schema_version\":\"v2\"}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::UnknownIdentifierName {
                domain: SigstoreSettingsDomain::SchemaVersion,
                unrecognized_name: "v2".to_owned(),
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::UnknownIdentifier,
            label: "unknown_target_os_bsd".to_owned(),
            raw_bytes: b"{\"allowed_target_oses\":[\"freebsd\"]}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::ArtifactVerifierDeclaration(
                ArtifactVerifierDeclarationError::UnknownIdentifierName {
                    domain: ArtifactVerifierDomain::TargetOs,
                    unrecognized_name: "freebsd".to_owned(),
                },
            ),
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::InvalidTrustedRootId,
            label: "empty_trusted_root_id".to_owned(),
            raw_bytes: b"{\"trusted_root_id\":\"\"}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::InvalidTrustedRootIdLength {
                min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
                max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
                actual_bytes: 0,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::InvalidTrustedRootId,
            label: "uppercase_trusted_root_id".to_owned(),
            raw_bytes: b"{\"trusted_root_id\":\"sigstore-V1\"}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::InvalidTrustedRootIdCharacter {
                byte_index: 9,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::IntegerOutOfBounds,
            label: "zero_checkpoint_quorum".to_owned(),
            raw_bytes: b"{\"min_rekor_checkpoint_quorum\":0}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::CheckpointQuorum,
                min_value: u64::from(MIN_REKOR_CHECKPOINT_QUORUM),
                max_value: 8,
                actual_value: 0,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::InvalidTargetOsSet,
            label: "duplicate_target_os".to_owned(),
            raw_bytes: b"{\"allowed_target_oses\":[\"linux\",\"linux\"]}".to_vec(),
            expected_error: SigstoreVerifierSettingsError::DuplicateAllowedTargetOs {
                target_os: ArtifactTargetOs::Linux,
            },
        },
        SigstoreVerifierSettingsRegressionCase {
            kind: SigstoreSettingsRegressionKind::InvalidRetrySchedule,
            label: "initial_backoff_exceeds_max".to_owned(),
            raw_bytes: b"{\"retry_initial_backoff_millis\":5000,\"retry_max_backoff_millis\":1000}"
                .to_vec(),
            expected_error: SigstoreVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
                initial_backoff_millis: 5_000,
                max_backoff_millis: 1_000,
            },
        },
    ]
}
