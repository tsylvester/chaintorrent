//! Test-support builders, `Option`-override structs, valid JSON document builders, shrinking `proptest` malformed-settings generators, and persisted regression fixtures for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactUpdateChannel, ArtifactVerifierDeclarationError,
    ArtifactVerifierDomain, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
    MAX_TRUSTED_SIGNER_KEYS, MAX_VERIFIED_ARTIFACT_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES,
    MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole,
};
use proptest::prelude::{Strategy, any, prop_oneof};
use serde_json::{Value, json};

use super::interface::{
    AUTHENTICODE_SETTINGS_SCHEMA_VERSION, AuthenticodeRevocationCheckMode,
    AuthenticodeSettingsBytesStrategy, AuthenticodeSettingsField, AuthenticodeSettingsJsonStrategy,
    AuthenticodeSettingsRegressionCase, AuthenticodeSettingsSchemaVersion,
    AuthenticodeSettingsValueKind, AuthenticodeVerifierSettings,
    AuthenticodeVerifierSettingsConstructorParams, AuthenticodeVerifierSettingsError,
    DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS, DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH,
    DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS, DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS,
    DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
    DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_MAX_TRUSTED_ROOT_CERTS,
    DEFAULT_MAX_TRUSTED_SIGNER_KEYS, MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS,
    MAX_AUTHENTICODE_CERT_CHAIN_DEPTH, MAX_AUTHENTICODE_RETRY_ATTEMPTS,
    MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS, MAX_AUTHENTICODE_SETTINGS_JSON_BYTES,
    MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS, MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
    MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS, MIN_AUTHENTICODE_CERT_CHAIN_DEPTH,
    MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS, MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS,
    MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
};

/// Test-support override struct for [`AuthenticodeVerifierSettingsConstructorParams`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthenticodeVerifierSettingsConstructorParamsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<AuthenticodeSettingsSchemaVersion>,
    /// Optional override for `allowed_target_architectures`.
    pub allowed_target_architectures: Option<BTreeSet<ArtifactTargetArchitecture>>,
    /// Optional override for `allowed_artifact_roles`.
    pub allowed_artifact_roles: Option<BTreeSet<NativeArtifactRole>>,
    /// Optional override for `allowed_update_channels`.
    pub allowed_update_channels: Option<BTreeSet<ArtifactUpdateChannel>>,
    /// Optional override for `max_artifact_bytes`.
    pub max_artifact_bytes: Option<u64>,
    /// Optional override for `max_signature_bundle_bytes`.
    pub max_signature_bundle_bytes: Option<usize>,
    /// Optional override for `max_provenance_payload_bytes`.
    pub max_provenance_payload_bytes: Option<usize>,
    /// Optional override for `max_trusted_signer_keys`.
    pub max_trusted_signer_keys: Option<usize>,
    /// Optional override for `max_trusted_root_certs`.
    pub max_trusted_root_certs: Option<usize>,
    /// Optional override for `max_certificate_chain_depth`.
    pub max_certificate_chain_depth: Option<u8>,
    /// Optional override for `max_countersignature_clock_skew_seconds`.
    pub max_countersignature_clock_skew_seconds: Option<u64>,
    /// Optional override for `revocation_check_mode`.
    pub revocation_check_mode: Option<AuthenticodeRevocationCheckMode>,
    /// Optional override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional override for `retry_base_backoff_millis` (`Some(None)` clears, `Some(Some(v))` sets).
    pub retry_base_backoff_millis: Option<Option<u64>>,
    /// Optional override for `retry_max_backoff_millis` (`Some(None)` clears, `Some(Some(v))` sets).
    pub retry_max_backoff_millis: Option<Option<u64>>,
}

/// Builds an [`AuthenticodeVerifierSettingsConstructorParams`] instance from fail-closed defaults and explicit overrides.
#[must_use]
pub fn build_authenticode_verifier_settings_constructor_params(
    overrides: AuthenticodeVerifierSettingsConstructorParamsOverrides,
) -> AuthenticodeVerifierSettingsConstructorParams {
    let max_retry_attempts = overrides
        .max_retry_attempts
        .unwrap_or(DEFAULT_AUTHENTICODE_RETRY_ATTEMPTS);
    let default_base = if max_retry_attempts > 0 {
        Some(DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS)
    } else {
        None
    };
    let default_max = if max_retry_attempts > 0 {
        Some(DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS)
    } else {
        None
    };
    AuthenticodeVerifierSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(AuthenticodeSettingsSchemaVersion::V1),
        allowed_target_architectures: overrides
            .allowed_target_architectures
            .unwrap_or_else(|| ArtifactTargetArchitecture::ALL.into_iter().collect()),
        allowed_artifact_roles: overrides
            .allowed_artifact_roles
            .unwrap_or_else(|| NativeArtifactRole::ALL.into_iter().collect()),
        allowed_update_channels: overrides
            .allowed_update_channels
            .unwrap_or_else(|| BTreeSet::from([ArtifactUpdateChannel::Stable])),
        max_artifact_bytes: overrides
            .max_artifact_bytes
            .unwrap_or(DEFAULT_MAX_ARTIFACT_BYTES),
        max_signature_bundle_bytes: overrides
            .max_signature_bundle_bytes
            .unwrap_or(DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES),
        max_provenance_payload_bytes: overrides
            .max_provenance_payload_bytes
            .unwrap_or(DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES),
        max_trusted_signer_keys: overrides
            .max_trusted_signer_keys
            .unwrap_or(DEFAULT_MAX_TRUSTED_SIGNER_KEYS),
        max_trusted_root_certs: overrides
            .max_trusted_root_certs
            .unwrap_or(DEFAULT_MAX_TRUSTED_ROOT_CERTS),
        max_certificate_chain_depth: overrides
            .max_certificate_chain_depth
            .unwrap_or(DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH),
        max_countersignature_clock_skew_seconds: overrides
            .max_countersignature_clock_skew_seconds
            .unwrap_or(DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS),
        revocation_check_mode: overrides
            .revocation_check_mode
            .unwrap_or(AuthenticodeRevocationCheckMode::OfflineCrlBundleOnly),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS),
        max_retry_attempts,
        retry_base_backoff_millis: overrides.retry_base_backoff_millis.unwrap_or(default_base),
        retry_max_backoff_millis: overrides.retry_max_backoff_millis.unwrap_or(default_max),
    }
}

/// Test-support override struct for [`AuthenticodeVerifierSettings`].
pub type AuthenticodeVerifierSettingsOverrides =
    AuthenticodeVerifierSettingsConstructorParamsOverrides;

/// Builds a validated [`AuthenticodeVerifierSettings`] instance directly from fail-closed defaults and explicit overrides.
#[must_use]
pub fn build_authenticode_verifier_settings(
    overrides: AuthenticodeVerifierSettingsOverrides,
) -> AuthenticodeVerifierSettings {
    let params = build_authenticode_verifier_settings_constructor_params(overrides);
    AuthenticodeVerifierSettings {
        schema_version: params.schema_version,
        allowed_target_architectures: params.allowed_target_architectures,
        allowed_artifact_roles: params.allowed_artifact_roles,
        allowed_update_channels: params.allowed_update_channels,
        max_artifact_bytes: params.max_artifact_bytes,
        max_signature_bundle_bytes: params.max_signature_bundle_bytes,
        max_provenance_payload_bytes: params.max_provenance_payload_bytes,
        max_trusted_signer_keys: params.max_trusted_signer_keys,
        max_trusted_root_certs: params.max_trusted_root_certs,
        max_certificate_chain_depth: params.max_certificate_chain_depth,
        max_countersignature_clock_skew_seconds: params.max_countersignature_clock_skew_seconds,
        revocation_check_mode: params.revocation_check_mode,
        call_deadline_millis: params.call_deadline_millis,
        max_retry_attempts: params.max_retry_attempts,
        retry_base_backoff_millis: params.retry_base_backoff_millis,
        retry_max_backoff_millis: params.retry_max_backoff_millis,
    }
}

/// Builds a valid Authenticode settings JSON document for a given revocation check mode and retry profile.
#[must_use]
pub fn build_authenticode_settings_json(
    revocation_check_mode: AuthenticodeRevocationCheckMode,
    with_bounded_retries: bool,
) -> Value {
    let mut doc = json!({
        "schema_version": AUTHENTICODE_SETTINGS_SCHEMA_VERSION,
        "allowed_target_architectures": ["x86_64", "aarch64"],
        "allowed_artifact_roles": [
            "standalone_executable",
            "system_installer",
            "atomic_update_package"
        ],
        "allowed_update_channels": ["stable"],
        "max_artifact_bytes": DEFAULT_MAX_ARTIFACT_BYTES,
        "max_signature_bundle_bytes": DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES,
        "max_provenance_payload_bytes": DEFAULT_MAX_PROVENANCE_PAYLOAD_BYTES,
        "max_trusted_signer_keys": DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
        "max_trusted_root_certs": DEFAULT_MAX_TRUSTED_ROOT_CERTS,
        "max_certificate_chain_depth": DEFAULT_AUTHENTICODE_CERT_CHAIN_DEPTH,
        "max_countersignature_clock_skew_seconds": DEFAULT_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
        "revocation_check_mode": revocation_check_mode.name(),
        "call_deadline_millis": DEFAULT_AUTHENTICODE_CALL_DEADLINE_MILLIS,
        "max_retry_attempts": if with_bounded_retries { 2_u8 } else { 0_u8 }
    });
    if with_bounded_retries && let Value::Object(map) = &mut doc {
        map.insert(
            "retry_base_backoff_millis".to_owned(),
            json!(DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS),
        );
        map.insert(
            "retry_max_backoff_millis".to_owned(),
            json!(DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS),
        );
    }
    doc
}

/// Builds a valid serialized UTF-8 JSON settings byte buffer for a given revocation mode and retry profile.
#[must_use]
pub fn build_authenticode_settings_bytes(
    revocation_check_mode: AuthenticodeRevocationCheckMode,
    with_bounded_retries: bool,
) -> Vec<u8> {
    let value = build_authenticode_settings_json(revocation_check_mode, with_bounded_retries);
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{\"schema_version\":\"v1\"}".to_vec())
}

/// Shrinking `proptest` generator emitting malformed `serde_json::Value` documents covering every admission refusal (`XA-01`).
pub fn arb_malformed_authenticode_settings_json() -> AuthenticodeSettingsJsonStrategy {
    prop_oneof![
        // Non-object roots
        proptest::strategy::Just(Value::Null),
        proptest::strategy::Just(json!(true)),
        proptest::strategy::Just(json!(42)),
        proptest::strategy::Just(json!("v1")),
        proptest::strategy::Just(json!([])),
        // Missing or invalid schema_version
        proptest::strategy::Just(json!({})),
        proptest::strategy::Just(json!({ "schema_version": 1 })),
        "[a-zA-Z0-9_-]{0,8}"
            .prop_filter("exclude valid v1", |s| s != "v1")
            .prop_map(|bad| json!({ "schema_version": bad })),
        // Unknown field
        "[a-z]{3,10}_extra".prop_map(|key| json!({ "schema_version": "v1", key: 1 })),
        // Wrong field types and integer-range errors
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_artifact_bytes": "128" })),
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_artifact_bytes": -1 })),
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_artifact_bytes": 1.5 })),
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_retry_attempts": 300 })),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "allowed_target_architectures": [123] })
        ),
        // Unknown identifiers and duplicate list entries
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "revocation_check_mode": "disabled" })
        ),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "allowed_target_architectures": ["mips64"] })
        ),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "allowed_target_architectures": ["x86_64", "x86_64"] })
        ),
        // Empty allowed set
        proptest::strategy::Just(json!({ "schema_version": "v1", "allowed_update_channels": [] })),
        // Out-of-range byte ceilings, trust bounds, clock skew, deadline, and retry policy
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_artifact_bytes": 0 })),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "max_signature_bundle_bytes": 16_385 })
        ),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "max_provenance_payload_bytes": 0 })
        ),
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_trusted_signer_keys": 65 })),
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_trusted_root_certs": 17 })),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "max_certificate_chain_depth": 1 })
        ),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "max_countersignature_clock_skew_seconds": 301 })
        ),
        proptest::strategy::Just(json!({ "schema_version": "v1", "call_deadline_millis": 100 })),
        proptest::strategy::Just(json!({ "schema_version": "v1", "max_retry_attempts": 4 })),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "max_retry_attempts": 0, "retry_base_backoff_millis": 100 })
        ),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "max_retry_attempts": 2, "retry_base_backoff_millis": 2000, "retry_max_backoff_millis": 500 })
        ),
        proptest::strategy::Just(
            json!({ "schema_version": "v1", "call_deadline_millis": 500, "max_retry_attempts": 1, "retry_base_backoff_millis": 100, "retry_max_backoff_millis": 1000 })
        ),
    ]
    .boxed()
}

/// Shrinking `proptest` generator emitting malformed raw settings byte slices for unit tests and fuzz seeding (`XA-01`).
pub fn arb_malformed_authenticode_settings_bytes() -> AuthenticodeSettingsBytesStrategy {
    prop_oneof![
        proptest::strategy::Just(Vec::new()),
        (1_usize..=128_usize).prop_map(|extra| vec![
            b' ';
            MAX_AUTHENTICODE_SETTINGS_JSON_BYTES
                .saturating_add(extra)
        ]),
        proptest::strategy::Just(vec![0xFF, 0xFE, 0xFD]),
        proptest::strategy::Just(b"{".to_vec()),
        proptest::strategy::Just(b"{\"schema_version\":\"v1\"".to_vec()),
        arb_malformed_authenticode_settings_json()
            .prop_map(|val| serde_json::to_vec(&val).unwrap_or_else(|_| b"{".to_vec())),
        any::<u8>().prop_map(|byte| vec![b'{', byte]),
    ]
    .boxed()
}

/// Persisted minimal malformed-settings regression fixtures replayed ahead of seeded generation (`XA-01`).
#[must_use]
pub fn persisted_authenticode_settings_regression_cases() -> Vec<AuthenticodeSettingsRegressionCase>
{
    vec![
        AuthenticodeSettingsRegressionCase {
            label: "empty-document".to_owned(),
            raw_bytes: Vec::new(),
            expected_error: AuthenticodeVerifierSettingsError::EmptySettingsDocument,
        },
        AuthenticodeSettingsRegressionCase {
            label: "exceeds-16kib-ceiling".to_owned(),
            raw_bytes: vec![b' '; MAX_AUTHENTICODE_SETTINGS_JSON_BYTES + 1],
            expected_error: AuthenticodeVerifierSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES + 1,
                max_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "invalid-utf8-bytes".to_owned(),
            raw_bytes: vec![0xFF, 0xFE],
            expected_error: AuthenticodeVerifierSettingsError::MalformedJsonDocument,
        },
        AuthenticodeSettingsRegressionCase {
            label: "truncated-json".to_owned(),
            raw_bytes: b"{".to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::MalformedJsonDocument,
        },
        AuthenticodeSettingsRegressionCase {
            label: "non-object-root-array".to_owned(),
            raw_bytes: b"[]".to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::RootMustBeJsonObject,
        },
        AuthenticodeSettingsRegressionCase {
            label: "unknown-field".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","allow_revoked":true}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::UnknownSettingsField,
        },
        AuthenticodeSettingsRegressionCase {
            label: "missing-schema-version".to_owned(),
            raw_bytes: b"{}".to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::MissingRequiredField {
                field: AuthenticodeSettingsField::SchemaVersion,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "unsupported-schema-version".to_owned(),
            raw_bytes: br#"{"schema_version":"v2"}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion,
        },
        AuthenticodeSettingsRegressionCase {
            label: "unsupported-revocation-mode".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","revocation_check_mode":"none"}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode,
        },
        AuthenticodeSettingsRegressionCase {
            label: "wrong-field-type-u64".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","call_deadline_millis":"5000"}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::InvalidFieldType {
                field: AuthenticodeSettingsField::CallDeadlineMillis,
                expected: AuthenticodeSettingsValueKind::UnsignedInteger,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "integer-out-of-u8-range".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_retry_attempts":256}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange {
                field: AuthenticodeSettingsField::MaxRetryAttempts,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "unknown-upstream-arch".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","allowed_target_architectures":["riscv64"]}"#
                .to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::Declaration(
                ArtifactVerifierDeclarationError::UnknownIdentifierName {
                    domain: ArtifactVerifierDomain::TargetArchitecture,
                    unrecognized_name: "riscv64".to_owned(),
                },
            ),
        },
        AuthenticodeSettingsRegressionCase {
            label: "duplicate-channel-entry".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","allowed_update_channels":["stable","stable"]}"#
                .to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::DuplicateListEntry {
                field: AuthenticodeSettingsField::AllowedUpdateChannels,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "empty-allowed-roles".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","allowed_artifact_roles":[]}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::EmptyAllowedSet {
                field: AuthenticodeSettingsField::AllowedArtifactRoles,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "artifact-ceiling-zero".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_artifact_bytes":0}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::ArtifactByteCeilingOutOfRange {
                actual_bytes: 0,
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "bundle-ceiling-exceeds-max".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_signature_bundle_bytes":16385}"#.to_vec(),
            expected_error:
                AuthenticodeVerifierSettingsError::SignatureBundleByteCeilingOutOfRange {
                    actual_bytes: 16_385,
                    min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                    max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
                },
        },
        AuthenticodeSettingsRegressionCase {
            label: "provenance-ceiling-zero".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_provenance_payload_bytes":0}"#.to_vec(),
            expected_error:
                AuthenticodeVerifierSettingsError::ProvenancePayloadByteCeilingOutOfRange {
                    actual_bytes: 0,
                    min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                    max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
                },
        },
        AuthenticodeSettingsRegressionCase {
            label: "signer-keys-exceeds-max".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_trusted_signer_keys":65}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::TrustedSignerKeyBoundOutOfRange {
                count: 65,
                min_count: MIN_AUTHENTICODE_TRUSTED_SIGNER_KEYS,
                max_count: MAX_TRUSTED_SIGNER_KEYS,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "root-certs-exceeds-max".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_trusted_root_certs":17}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::TrustedRootCertBoundOutOfRange {
                count: 17,
                min_count: MIN_AUTHENTICODE_TRUSTED_ROOT_CERTS,
                max_count: MAX_AUTHENTICODE_TRUSTED_ROOT_CERTS,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "chain-depth-below-min".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_certificate_chain_depth":1}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::CertificateChainDepthOutOfRange {
                depth: 1,
                min_depth: MIN_AUTHENTICODE_CERT_CHAIN_DEPTH,
                max_depth: MAX_AUTHENTICODE_CERT_CHAIN_DEPTH,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "clock-skew-exceeds-max".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_countersignature_clock_skew_seconds":301}"#
                .to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::CountersignatureClockSkewOutOfRange {
                seconds: 301,
                max_seconds: MAX_COUNTERSIGNATURE_CLOCK_SKEW_SECONDS,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "deadline-below-min".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","call_deadline_millis":249}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::CallDeadlineOutOfRange {
                millis: 249,
                min_millis: MIN_AUTHENTICODE_CALL_DEADLINE_MILLIS,
                max_millis: MAX_AUTHENTICODE_CALL_DEADLINE_MILLIS,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "retry-attempts-exceeds-max".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_retry_attempts":4}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::RetryAttemptsOutOfRange {
                attempts: 4,
                max_attempts: MAX_AUTHENTICODE_RETRY_ATTEMPTS,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "backoff-without-retries".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","retry_base_backoff_millis":100}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::UnexpectedRetryBackoffWithoutRetries,
        },
        AuthenticodeSettingsRegressionCase {
            label: "backoff-base-below-min".to_owned(),
            raw_bytes:
                br#"{"schema_version":"v1","max_retry_attempts":1,"retry_base_backoff_millis":49}"#
                    .to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::RetryBaseBackoffOutOfRange {
                millis: 49,
                min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "backoff-max-above-max".to_owned(),
            raw_bytes:
                br#"{"schema_version":"v1","max_retry_attempts":1,"retry_max_backoff_millis":5001}"#
                    .to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::RetryMaxBackoffOutOfRange {
                millis: 5_001,
                min_millis: MIN_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_AUTHENTICODE_RETRY_BACKOFF_MILLIS,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "backoff-max-precedes-base".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","max_retry_attempts":1,"retry_base_backoff_millis":500,"retry_max_backoff_millis":200}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::RetryMaxBackoffPrecedesBase {
                base_millis: 500,
                max_millis: 200,
            },
        },
        AuthenticodeSettingsRegressionCase {
            label: "backoff-max-exceeds-deadline".to_owned(),
            raw_bytes: br#"{"schema_version":"v1","call_deadline_millis":500,"max_retry_attempts":1,"retry_base_backoff_millis":100,"retry_max_backoff_millis":600}"#.to_vec(),
            expected_error: AuthenticodeVerifierSettingsError::RetryMaxBackoffExceedsDeadline {
                max_backoff_millis: 600,
                call_deadline_millis: 500,
            },
        },
    ]
}
