//! Reusable `test-support` builders, shrinking `proptest` valid and malformed settings generators, persisted regression replay fixtures, and standalone function mocks for [`super`].

use artifact_verifier_port::declaration::{
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
};
use proptest::prelude::{Just, Strategy, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    AppleNotarizationSettingsBytesStrategy, AppleNotarizationSettingsDomain,
    AppleNotarizationSettingsField, AppleNotarizationSettingsJsonStrategy,
    AppleNotarizationSettingsRegressionKind, AppleNotarizationSettingsSchemaVersion,
    AppleNotarizationVerifierSettings, AppleNotarizationVerifierSettingsAdmissionDeps,
    AppleNotarizationVerifierSettingsAdmissionParams,
    AppleNotarizationVerifierSettingsAdmissionReturn,
    AppleNotarizationVerifierSettingsConstructorParams,
    AppleNotarizationVerifierSettingsConstructorParamsOverrides,
    AppleNotarizationVerifierSettingsError, AppleNotarizationVerifierSettingsRegressionCase,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CLOCK_SKEW_MILLIS, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_CERTIFICATE_CHAIN_DEPTH, DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES,
    DEFAULT_MAX_SIGNATURE_BUNDLE_BYTES, DEFAULT_MAX_TRUSTED_SIGNER_KEYS,
    DEFAULT_MIN_NOTARIZATION_TICKET_VERSION, DEFAULT_RETRY_ATTEMPTS,
    DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_RETRY_JITTER_RATIO_BPS,
    DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_TRUSTED_ROOT_ID, HistoricalSignerPolicy,
    MAX_CALL_DEADLINE_MILLIS, MAX_CERTIFICATE_CHAIN_DEPTH, MAX_CLOCK_SKEW_MILLIS,
    MAX_NOTARIZATION_TICKET_VERSION, MAX_RETRY_ATTEMPTS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_RETRY_JITTER_RATIO_BPS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_TRUSTED_ROOT_ID_BYTES, MAX_TRUSTED_SIGNER_KEYS_LIMIT,
    MIN_CALL_DEADLINE_MILLIS, MIN_CERTIFICATE_CHAIN_DEPTH, MIN_CLOCK_SKEW_MILLIS,
    MIN_NOTARIZATION_TICKET_VERSION, MIN_RETRY_ATTEMPTS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    MIN_RETRY_JITTER_RATIO_BPS, MIN_RETRY_MAX_BACKOFF_MILLIS, MIN_SETTINGS_DOCUMENT_BYTES,
    MIN_TRUSTED_ROOT_ID_BYTES, MIN_TRUSTED_SIGNER_KEYS, StapledTicketPolicy,
};

impl AppleNotarizationSettingsRegressionKind {
    /// All closed regression kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 13] = [
        Self::DocumentTooSmall,
        Self::DocumentExceedsMax,
        Self::InvalidUtf8,
        Self::MalformedJson,
        Self::DuplicateKey,
        Self::JsonDepthExceeded,
        Self::NonObjectRoot,
        Self::UnknownKey,
        Self::InvalidFieldType,
        Self::UnknownIdentifier,
        Self::InvalidTrustedRoot,
        Self::IntegerOutOfBounds,
        Self::InvalidBackoffSchedule,
    ];

    /// Total canonical lowercase snake-case spelling for this regression kind.
    pub const fn name(self) -> &'static str {
        match self {
            Self::DocumentTooSmall => "document_too_small",
            Self::DocumentExceedsMax => "document_exceeds_max",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::MalformedJson => "malformed_json",
            Self::DuplicateKey => "duplicate_key",
            Self::JsonDepthExceeded => "json_depth_exceeded",
            Self::NonObjectRoot => "non_object_root",
            Self::UnknownKey => "unknown_key",
            Self::InvalidFieldType => "invalid_field_type",
            Self::UnknownIdentifier => "unknown_identifier",
            Self::InvalidTrustedRoot => "invalid_trusted_root",
            Self::IntegerOutOfBounds => "integer_out_of_bounds",
            Self::InvalidBackoffSchedule => "invalid_backoff_schedule",
        }
    }
}

/// Builds a valid [`AppleNotarizationVerifierSettingsConstructorParams`] from fail-closed shipped defaults and optional overrides.
pub fn build_apple_notarization_verifier_settings_constructor_params(
    overrides: AppleNotarizationVerifierSettingsConstructorParamsOverrides,
) -> AppleNotarizationVerifierSettingsConstructorParams {
    AppleNotarizationVerifierSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(AppleNotarizationSettingsSchemaVersion::V1),
        trusted_root_id: overrides
            .trusted_root_id
            .unwrap_or_else(|| DEFAULT_TRUSTED_ROOT_ID.to_owned()),
        stapled_ticket_policy: overrides
            .stapled_ticket_policy
            .unwrap_or(StapledTicketPolicy::HardenedRuntime),
        min_notarization_ticket_version: overrides
            .min_notarization_ticket_version
            .unwrap_or(DEFAULT_MIN_NOTARIZATION_TICKET_VERSION),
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
        max_notarization_receipt_bytes: overrides
            .max_notarization_receipt_bytes
            .unwrap_or(DEFAULT_MAX_NOTARIZATION_RECEIPT_BYTES),
        max_clock_skew_millis: overrides
            .max_clock_skew_millis
            .unwrap_or(DEFAULT_CLOCK_SKEW_MILLIS),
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

/// Builds a validated [`AppleNotarizationVerifierSettings`] from fail-closed shipped defaults and optional overrides.
pub fn build_apple_notarization_verifier_settings(
    overrides: AppleNotarizationVerifierSettingsConstructorParamsOverrides,
) -> AppleNotarizationVerifierSettings {
    let params = build_apple_notarization_verifier_settings_constructor_params(overrides);
    match AppleNotarizationVerifierSettings::try_new(params) {
        Ok(settings) => settings,
        Err(_) => AppleNotarizationVerifierSettings::shipped_defaults(),
    }
}

/// Builds a valid `serde_json::Value` configuration object matching the supplied overrides.
pub fn build_apple_notarization_verifier_settings_json(
    overrides: AppleNotarizationVerifierSettingsConstructorParamsOverrides,
) -> Value {
    let params = build_apple_notarization_verifier_settings_constructor_params(overrides);
    json!({
        "schema_version": params.schema_version.name(),
        "trusted_root_id": params.trusted_root_id,
        "stapled_ticket_policy": params.stapled_ticket_policy.name(),
        "min_notarization_ticket_version": params.min_notarization_ticket_version,
        "historical_signer_policy": params.historical_signer_policy.name(),
        "max_trusted_signer_keys": params.max_trusted_signer_keys,
        "max_certificate_chain_depth": params.max_certificate_chain_depth,
        "max_artifact_bytes": params.max_artifact_bytes,
        "max_signature_bundle_bytes": params.max_signature_bundle_bytes,
        "max_notarization_receipt_bytes": params.max_notarization_receipt_bytes,
        "max_clock_skew_millis": params.max_clock_skew_millis,
        "call_deadline_millis": params.call_deadline_millis,
        "max_retry_attempts": params.max_retry_attempts,
        "retry_initial_backoff_millis": params.retry_initial_backoff_millis,
        "retry_max_backoff_millis": params.retry_max_backoff_millis,
        "retry_jitter_ratio_bps": params.retry_jitter_ratio_bps,
    })
}

/// Builds a valid UTF-8 JSON byte vector matching the supplied overrides.
pub fn build_apple_notarization_verifier_settings_bytes(
    overrides: AppleNotarizationVerifierSettingsConstructorParamsOverrides,
) -> Vec<u8> {
    let value = build_apple_notarization_verifier_settings_json(overrides);
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec())
}

/// Multi-sample `proptest` strategy yielding valid `serde_json::Value` Apple Notarization settings documents.
pub fn arb_apple_notarization_verifier_settings_json() -> AppleNotarizationSettingsJsonStrategy {
    let root_id_strat = "[a-z0-9._-]{1,32}";
    let ticket_policy_strat = prop_oneof![
        Just(StapledTicketPolicy::StapledOnly),
        Just(StapledTicketPolicy::HardenedRuntime),
    ];
    let signer_policy_strat = prop_oneof![
        Just(HistoricalSignerPolicy::ValidityWindow),
        Just(HistoricalSignerPolicy::ActiveOnly),
    ];
    let core_strat = (
        root_id_strat,
        ticket_policy_strat,
        MIN_NOTARIZATION_TICKET_VERSION..=MAX_NOTARIZATION_TICKET_VERSION,
        signer_policy_strat,
        MIN_TRUSTED_SIGNER_KEYS..=MAX_TRUSTED_SIGNER_KEYS_LIMIT,
        MIN_CERTIFICATE_CHAIN_DEPTH..=MAX_CERTIFICATE_CHAIN_DEPTH,
    );
    let ceiling_strat = (
        MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES,
        MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES,
        MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES,
        MIN_CLOCK_SKEW_MILLIS..=MAX_CLOCK_SKEW_MILLIS,
    );
    let budget_strat = (
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS,
        MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        MIN_RETRY_MAX_BACKOFF_MILLIS..=MAX_RETRY_MAX_BACKOFF_MILLIS,
        MIN_RETRY_JITTER_RATIO_BPS..=MAX_RETRY_JITTER_RATIO_BPS,
    );

    (core_strat, ceiling_strat, budget_strat)
        .prop_map(|(core, ceilings, budget)| {
            let (root_id, ticket_policy, min_ver, signer_policy, key_limit, cert_depth) = core;
            let (max_artifact, max_bundle, max_receipt, clock_skew) = ceilings;
            let (deadline, retries, raw_init, raw_max, jitter) = budget;
            let capped_max = raw_max.min(deadline).max(MIN_RETRY_MAX_BACKOFF_MILLIS);
            let capped_init = raw_init
                .min(capped_max)
                .max(MIN_RETRY_INITIAL_BACKOFF_MILLIS);
            build_apple_notarization_verifier_settings_json(
                AppleNotarizationVerifierSettingsConstructorParamsOverrides {
                    schema_version: Some(AppleNotarizationSettingsSchemaVersion::V1),
                    trusted_root_id: Some(root_id),
                    stapled_ticket_policy: Some(ticket_policy),
                    min_notarization_ticket_version: Some(min_ver),
                    historical_signer_policy: Some(signer_policy),
                    max_trusted_signer_keys: Some(key_limit),
                    max_certificate_chain_depth: Some(cert_depth),
                    max_artifact_bytes: Some(max_artifact),
                    max_signature_bundle_bytes: Some(max_bundle),
                    max_notarization_receipt_bytes: Some(max_receipt),
                    max_clock_skew_millis: Some(clock_skew),
                    call_deadline_millis: Some(deadline),
                    max_retry_attempts: Some(retries),
                    retry_initial_backoff_millis: Some(capped_init),
                    retry_max_backoff_millis: Some(capped_max),
                    retry_jitter_ratio_bps: Some(jitter),
                },
            )
        })
        .boxed()
}

/// Multi-sample `proptest` strategy yielding valid UTF-8 JSON byte documents.
pub fn arb_apple_notarization_verifier_settings_bytes() -> AppleNotarizationSettingsBytesStrategy {
    arb_apple_notarization_verifier_settings_json()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()))
        .boxed()
}

fn excess_keys_object() -> Value {
    let mut map = Map::new();
    for idx in 0..=16_usize {
        let key = format!("extra_key_{idx}");
        map.insert(key, Value::from(1_u64));
    }
    Value::Object(map)
}

/// Shrinking `proptest` strategy generating malformed `serde_json::Value` settings documents across every refusal class.
pub fn arb_malformed_apple_notarization_verifier_settings_json()
-> AppleNotarizationSettingsJsonStrategy {
    let malformed_structural = prop_oneof![
        Just(json!({"a": {"b": {"c": {"d": {}}}}})),
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(json!(42)),
        Just(json!("not-an-object")),
        Just(json!([1, 2, 3])),
        Just(excess_keys_object()),
        Just(json!({"unknown_setting_key": 1})),
    ];
    let malformed_types_and_ids = prop_oneof![
        Just(json!({"schema_version": 1})),
        Just(json!({"schema_version": "v99"})),
        Just(json!({"trusted_root_id": 123})),
        Just(json!({"stapled_ticket_policy": "disabled"})),
        Just(json!({"historical_signer_policy": "allow_revoked"})),
        Just(json!({"min_notarization_ticket_version": -1})),
        Just(json!({"max_artifact_bytes": 1.5})),
        Just(json!({"call_deadline_millis": "10000"})),
    ];
    let malformed_bounds = prop_oneof![
        Just(json!({"trusted_root_id": ""})),
        Just(json!({"trusted_root_id": "a".repeat(MAX_TRUSTED_ROOT_ID_BYTES.saturating_add(1))})),
        Just(json!({"trusted_root_id": "Apple-Dev-ID"})),
        Just(json!({"min_notarization_ticket_version": 0})),
        Just(
            json!({"min_notarization_ticket_version": MAX_NOTARIZATION_TICKET_VERSION.saturating_add(1)})
        ),
        Just(json!({"max_trusted_signer_keys": 0})),
        Just(json!({"max_trusted_signer_keys": MAX_TRUSTED_SIGNER_KEYS_LIMIT.saturating_add(1)})),
        Just(json!({"max_certificate_chain_depth": 0})),
        Just(json!({"max_artifact_bytes": 0})),
        Just(json!({"max_signature_bundle_bytes": 0})),
        Just(json!({"max_notarization_receipt_bytes": 0})),
        Just(json!({"max_clock_skew_millis": MAX_CLOCK_SKEW_MILLIS.saturating_add(1)})),
        Just(json!({"call_deadline_millis": MIN_CALL_DEADLINE_MILLIS.saturating_sub(1)})),
        Just(json!({"max_retry_attempts": MAX_RETRY_ATTEMPTS.saturating_add(1)})),
        Just(json!({"retry_initial_backoff_millis": 10})),
        Just(json!({"retry_max_backoff_millis": MAX_RETRY_MAX_BACKOFF_MILLIS.saturating_add(1)})),
        Just(json!({"retry_jitter_ratio_bps": MAX_RETRY_JITTER_RATIO_BPS.saturating_add(1)})),
        Just(json!({"retry_initial_backoff_millis": 2_000, "retry_max_backoff_millis": 1_000})),
        Just(
            json!({"call_deadline_millis": 500, "retry_initial_backoff_millis": 100, "retry_max_backoff_millis": 1_000})
        ),
    ];

    prop_oneof![
        malformed_structural,
        malformed_types_and_ids,
        malformed_bounds,
    ]
    .boxed()
}

/// Shrinking `proptest` strategy generating malformed raw JSON byte slices across every byte-intake and schema refusal class.
pub fn arb_malformed_apple_notarization_verifier_settings_bytes()
-> AppleNotarizationSettingsBytesStrategy {
    let raw_malformed = prop_oneof![
        Just(Vec::new()),
        Just(b"{".to_vec()),
        Just(vec![b' '; MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1)]),
        Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
        Just(b"{invalid json}".to_vec()),
        Just(b"{\"max_retry_attempts\": 1, \"max_retry_attempts\": 2}".to_vec()),
        Just(b"{\"a\": {\"x\": 1, \"x\": 2}}".to_vec()),
    ];
    let serialized_malformed = arb_malformed_apple_notarization_verifier_settings_json()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{".to_vec()));

    prop_oneof![raw_malformed, serialized_malformed].boxed()
}

/// Persisted minimal regression replay fixtures covering every settings admission refusal class.
pub fn persisted_apple_notarization_verifier_settings_regression_cases()
-> Vec<AppleNotarizationVerifierSettingsRegressionCase> {
    let oversized_len = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1);
    vec![
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::DocumentTooSmall,
            label: "empty_buffer",
            raw_bytes: Vec::new(),
            expected_error: AppleNotarizationVerifierSettingsError::DocumentTooSmall {
                min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: 0,
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::DocumentExceedsMax,
            label: "oversized_buffer",
            raw_bytes: vec![b' '; oversized_len],
            expected_error: AppleNotarizationVerifierSettingsError::DocumentExceedsMaximumBytes {
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: oversized_len,
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::InvalidUtf8,
            label: "invalid_utf8_bytes",
            raw_bytes: vec![0xFF_u8, 0xFE_u8],
            expected_error: AppleNotarizationVerifierSettingsError::InvalidUtf8Document,
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::MalformedJson,
            label: "malformed_json_syntax",
            raw_bytes: b"{\"schema_version\":".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::MalformedJsonDocument,
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::DuplicateKey,
            label: "duplicate_top_level_key",
            raw_bytes: b"{\"max_retry_attempts\":1,\"max_retry_attempts\":2}".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::DuplicateJsonKey {
                key: "max_retry_attempts".to_owned(),
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::JsonDepthExceeded,
            label: "nesting_depth_five",
            raw_bytes: b"{\"a\":{\"b\":{\"c\":{\"d\":{}}}}}".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
                actual_depth: MAX_SETTINGS_JSON_DEPTH.saturating_add(1),
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::NonObjectRoot,
            label: "array_root",
            raw_bytes: b"[1,2]".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::RootNotJsonObject,
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::UnknownKey,
            label: "unknown_setting_key",
            raw_bytes: b"{\"unexpected_key\":1}".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::UnknownSettingKey {
                key: "unexpected_key".to_owned(),
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::InvalidFieldType,
            label: "float_for_integer_field",
            raw_bytes: b"{\"max_artifact_bytes\":1.5}".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::InvalidFieldType {
                field: AppleNotarizationSettingsField::ArtifactByteCeiling,
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::UnknownIdentifier,
            label: "unknown_ticket_policy",
            raw_bytes: b"{\"stapled_ticket_policy\":\"disabled\"}".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::UnknownIdentifierName {
                domain: AppleNotarizationSettingsDomain::TicketPolicy,
                unrecognized_name: "disabled".to_owned(),
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::InvalidTrustedRoot,
            label: "empty_trusted_root_id",
            raw_bytes: b"{\"trusted_root_id\":\"\"}".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::InvalidTrustedRootIdLength {
                min_bytes: MIN_TRUSTED_ROOT_ID_BYTES,
                max_bytes: MAX_TRUSTED_ROOT_ID_BYTES,
                actual_bytes: 0,
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::IntegerOutOfBounds,
            label: "zero_artifact_byte_ceiling",
            raw_bytes: b"{\"max_artifact_bytes\":0}".to_vec(),
            expected_error: AppleNotarizationVerifierSettingsError::IntegerSettingOutOfBounds {
                field: AppleNotarizationSettingsField::ArtifactByteCeiling,
                min_value: MIN_VERIFIED_ARTIFACT_BYTES,
                max_value: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_value: 0,
            },
        },
        AppleNotarizationVerifierSettingsRegressionCase {
            kind: AppleNotarizationSettingsRegressionKind::InvalidBackoffSchedule,
            label: "inverted_backoff_bounds",
            raw_bytes: b"{\"retry_initial_backoff_millis\":2000,\"retry_max_backoff_millis\":1000}"
                .to_vec(),
            expected_error:
                AppleNotarizationVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
                    initial_backoff_millis: 2_000,
                    max_backoff_millis: 1_000,
                },
        },
    ]
}

/// Production-typed standalone function mock for [`super::admit_apple_notarization_verifier_settings`].
pub fn mock_admit_apple_notarization_verifier_settings(
    _deps: &AppleNotarizationVerifierSettingsAdmissionDeps,
    _params: AppleNotarizationVerifierSettingsAdmissionParams,
    _payload: &Value,
) -> AppleNotarizationVerifierSettingsAdmissionReturn {
    Ok(build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides::default(),
    ))
}

/// Production-typed standalone function mock for [`super::admit_apple_notarization_verifier_settings_bytes`].
pub fn mock_admit_apple_notarization_verifier_settings_bytes(
    _deps: &AppleNotarizationVerifierSettingsAdmissionDeps,
    _params: AppleNotarizationVerifierSettingsAdmissionParams,
    _payload: &[u8],
) -> AppleNotarizationVerifierSettingsAdmissionReturn {
    Ok(build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides::default(),
    ))
}
