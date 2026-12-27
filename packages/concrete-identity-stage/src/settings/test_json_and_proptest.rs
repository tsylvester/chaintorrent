//! Unit tests, persisted regression replay, and `proptest` suites for JSON byte/value admission in [`super`].

use std::iter::repeat_n;

use identity_stage_port::declaration::IdentitySubmissionMode;
use proptest::prelude::{ProptestConfig, proptest};
use proptest::test_runner::FileFailurePersistence;
use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::{
    Argon2idOverrideField, Argon2idPresetIdentifier, CustodyUpgradeVersionPolicy,
    IdentityStageSettings, IdentityStageSettingsDomain, IdentityStageSettingsError,
    IdentityStageSettingsField, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_KEY_COUNT, arb_malformed_identity_stage_settings_json,
    arb_valid_identity_stage_settings_json, persisted_settings_regression_cases,
};

/// Covers: XA-01, BRANCH-JSON-BYTES-EXCEED-MAXIMUM, BRANCH-JSON-BYTES-INVALID-UTF8, BRANCH-JSON-BYTES-DEPTH-EXCEEDED, BRANCH-JSON-BYTES-DUPLICATE-KEY, BRANCH-JSON-BYTES-MALFORMED-SYNTAX, BRANCH-JSON-BYTES-DELEGATE-VALUE
/// Contract: admit_json_bytes enforces byte ceiling, UTF-8 validity, pre-parse depth <= 4, duplicate-key refusal across scopes and escapes, syntax checking, and delegation to admit_json_value.
/// Arrange: oversized buffer, invalid UTF-8, depth-5 JSON, top-level duplicate key, nested duplicate key, escaped duplicate key, malformed syntax, and valid minimal JSON.
/// Act: invoke IdentityStageSettings::admit_json_bytes on each input.
/// Assert: exact pre-parse and syntax refusal variants on malformed inputs and Ok(defaults()) on valid minimal v1 JSON.
#[test]
fn admit_json_bytes_enforces_preparse_ceilings_and_delegates() {
    // Arrange
    let oversized: Vec<u8> = repeat_n(b' ', MAX_SETTINGS_JSON_BYTES.saturating_add(1)).collect();
    let invalid_utf8 = vec![0xFF_u8, 0xFE_u8];
    let deep: Vec<u8> = repeat_n(b'{', 5).chain(repeat_n(b'}', 5)).collect();
    let dup_top = br#"{"schema_version":"v1","schema_version":"v1"}"#;
    let dup_nested =
        br#"{"schema_version":"v1","argon2id_override":{"memory_kib":65536,"time_cost":3,"lanes":4,"lanes":2}}"#;
    let dup_escaped = br#"{"schema_version":"v1","\u0073chema_version":"v1"}"#;
    let malformed = br#"{"schema_version":"v1""#;
    let valid = br#"{"schema_version":"v1"}"#;

    // Act
    let r_over = IdentityStageSettings::admit_json_bytes(&oversized);
    let r_utf8 = IdentityStageSettings::admit_json_bytes(&invalid_utf8);
    let r_deep = IdentityStageSettings::admit_json_bytes(&deep);
    let r_dup_top = IdentityStageSettings::admit_json_bytes(dup_top);
    let r_dup_nested = IdentityStageSettings::admit_json_bytes(dup_nested);
    let r_dup_escaped = IdentityStageSettings::admit_json_bytes(dup_escaped);
    let r_malformed = IdentityStageSettings::admit_json_bytes(malformed);
    let r_valid = IdentityStageSettings::admit_json_bytes(valid);

    // Assert
    assert_eq!(
        r_over,
        Err(IdentityStageSettingsError::JsonBytesExceedMaximum {
            actual_bytes: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(r_utf8, Err(IdentityStageSettingsError::InvalidUtf8Json));
    assert_eq!(
        r_deep,
        Err(IdentityStageSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        r_dup_top,
        Err(IdentityStageSettingsError::DuplicateJsonKey {
            key: "schema_version".to_owned(),
        })
    );
    assert_eq!(
        r_dup_nested,
        Err(IdentityStageSettingsError::DuplicateJsonKey {
            key: "lanes".to_owned(),
        })
    );
    assert_eq!(
        r_dup_escaped,
        Err(IdentityStageSettingsError::DuplicateJsonKey {
            key: "schema_version".to_owned(),
        })
    );
    assert_eq!(
        r_malformed,
        Err(IdentityStageSettingsError::MalformedJsonSyntax)
    );
    assert_eq!(r_valid, Ok(IdentityStageSettings::defaults()));
} // admit_json_bytes_enforces_preparse_ceilings_and_delegates

/// Covers: XA-01, BRANCH-JSON-VALUE-NOT-OBJECT, BRANCH-JSON-VALUE-DEPTH-OR-KEYS-EXCEEDED, BRANCH-JSON-VALUE-UNKNOWN-FIELD, BRANCH-JSON-VALUE-MISSING-OR-INVALID-SCHEMA-VERSION
/// Contract: admit_json_value refuses non-object roots, depth > 4, key count > 32, unknown top-level/nested keys, and missing/wrong-type/unsupported schema_version.
/// Arrange: JSON values for array root, depth-5 object, 33-key object, unknown top-level key, unknown argon2id_override key, missing schema_version, numeric schema_version, and v99 schema_version.
/// Act: call IdentityStageSettings::admit_json_value on each document.
/// Assert: exact typed refusal variant for every structural and schema-version error.
#[test]
fn admit_json_value_refuses_structural_unknown_and_schema_errors() {
    // Arrange
    let non_object = serde_json::json!([1, 2, 3]);
    let deep_value = serde_json::json!({"a": {"b": {"c": {"d": {"e": 1}}}}});
    let mut many_keys = serde_json::Map::new();
    for idx in 0..=MAX_SETTINGS_JSON_KEY_COUNT {
        many_keys.insert(format!("k_{idx}"), serde_json::Value::from(1_u64));
    }
    let too_many_keys = serde_json::Value::Object(many_keys);
    let unknown_top = serde_json::json!({"schema_version": "v1", "mystery_key": 1});
    let unknown_nested = serde_json::json!({
        "schema_version": "v1",
        "argon2id_override": {"memory_kib": 65536, "time_cost": 3, "lanes": 4, "extra": 1}
    });
    let missing_ver = serde_json::json!({});
    let wrong_type_ver = serde_json::json!({"schema_version": 1});
    let unsupported_ver = serde_json::json!({"schema_version": "v99"});

    // Act
    let r_non_obj = IdentityStageSettings::admit_json_value(&non_object);
    let r_deep = IdentityStageSettings::admit_json_value(&deep_value);
    let r_keys = IdentityStageSettings::admit_json_value(&too_many_keys);
    let r_unk_top = IdentityStageSettings::admit_json_value(&unknown_top);
    let r_unk_nested = IdentityStageSettings::admit_json_value(&unknown_nested);
    let r_miss_ver = IdentityStageSettings::admit_json_value(&missing_ver);
    let r_type_ver = IdentityStageSettings::admit_json_value(&wrong_type_ver);
    let r_unsup_ver = IdentityStageSettings::admit_json_value(&unsupported_ver);

    // Assert
    assert_eq!(
        r_non_obj,
        Err(IdentityStageSettingsError::ExpectedJsonObject)
    );
    assert_eq!(
        r_deep,
        Err(IdentityStageSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        r_keys,
        Err(IdentityStageSettingsError::JsonKeyCountExceedsMaximum {
            actual_keys: MAX_SETTINGS_JSON_KEY_COUNT.saturating_add(1),
            max_keys: MAX_SETTINGS_JSON_KEY_COUNT,
        })
    );
    assert_eq!(
        r_unk_top,
        Err(IdentityStageSettingsError::UnknownTopLevelField {
            field_name: "mystery_key".to_owned(),
        })
    );
    assert_eq!(
        r_unk_nested,
        Err(IdentityStageSettingsError::UnknownArgon2idField {
            field_name: "extra".to_owned(),
        })
    );
    assert_eq!(
        r_miss_ver,
        Err(IdentityStageSettingsError::MissingRequiredField {
            field: IdentityStageSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        r_type_ver,
        Err(IdentityStageSettingsError::InvalidFieldType {
            field: IdentityStageSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        r_unsup_ver,
        Err(IdentityStageSettingsError::UnsupportedSchemaVersion {
            version_text: "v99".to_owned(),
        })
    );
} // admit_json_value_refuses_structural_unknown_and_schema_errors

/// Covers: XA-01, IW-05, EC-04, LC-13, IW-02, BRANCH-JSON-VALUE-INVALID-FIELD-TYPE-OR-RANGE, BRANCH-JSON-VALUE-INVALID-IDENTIFIER, BRANCH-JSON-VALUE-ARGON2ID-OVERRIDE-REFUSED
/// Contract: admit_json_value refuses wrong field types, integer overflows, unknown identifiers, missing argon2id_override fields, and out-of-bounds overrides.
/// Arrange: JSON objects testing negative/float/overflow top-level and nested integers, unknown preset/policy/tier/submission identifiers, missing override fields, and invalid override bounds.
/// Act: invoke IdentityStageSettings::admit_json_value on each document.
/// Assert: exact InvalidFieldType, InvalidArgon2idFieldType, IntegerOutOfRange, Argon2idIntegerOutOfRange, UnknownIdentifierName, InvalidMinimumRevocationTier, InvalidDefaultSubmissionMode, MissingRequiredArgon2idField, and Argon2idLanesOutOfBounds errors.
#[test]
fn admit_json_value_refuses_type_range_identifier_and_override_errors() {
    // Arrange
    let neg_tau = serde_json::json!({"schema_version": "v1", "tau_soft_freshness_seconds": -5});
    let float_ov = serde_json::json!({
        "schema_version": "v1",
        "argon2id_override": {"memory_kib": 65536.5, "time_cost": 3, "lanes": 4}
    });
    let overflow_u16 = serde_json::json!({"schema_version": "v1", "quorum_endpoint_count": 70000});
    let overflow_ov_u32 = serde_json::json!({
        "schema_version": "v1",
        "argon2id_override": {"memory_kib": 5000000000_u64, "time_cost": 3, "lanes": 4}
    });
    let bad_preset = serde_json::json!({"schema_version": "v1", "argon2id_preset": "tiny"});
    let bad_policy = serde_json::json!({"schema_version": "v1", "custody_upgrade_policy": "free"});
    let bad_tier = serde_json::json!({"schema_version": "v1", "minimum_revocation_tier": "maybe"});
    let bad_sub = serde_json::json!({"schema_version": "v1", "default_submission_mode": "fax"});
    let missing_time = serde_json::json!({
        "schema_version": "v1",
        "argon2id_override": {"memory_kib": 65536, "lanes": 4}
    });
    let bad_lanes = serde_json::json!({
        "schema_version": "v1",
        "argon2id_override": {"memory_kib": 65536, "time_cost": 3, "lanes": 0}
    });

    // Act
    let r_neg_tau = IdentityStageSettings::admit_json_value(&neg_tau);
    let r_float_ov = IdentityStageSettings::admit_json_value(&float_ov);
    let r_overflow_u16 = IdentityStageSettings::admit_json_value(&overflow_u16);
    let r_overflow_ov = IdentityStageSettings::admit_json_value(&overflow_ov_u32);
    let r_bad_preset = IdentityStageSettings::admit_json_value(&bad_preset);
    let r_bad_policy = IdentityStageSettings::admit_json_value(&bad_policy);
    let r_bad_tier = IdentityStageSettings::admit_json_value(&bad_tier);
    let r_bad_sub = IdentityStageSettings::admit_json_value(&bad_sub);
    let r_missing_time = IdentityStageSettings::admit_json_value(&missing_time);
    let r_bad_lanes = IdentityStageSettings::admit_json_value(&bad_lanes);

    // Assert
    assert_eq!(
        r_neg_tau,
        Err(IdentityStageSettingsError::InvalidFieldType {
            field: IdentityStageSettingsField::TauSoftFreshnessSeconds,
        })
    );
    assert_eq!(
        r_float_ov,
        Err(IdentityStageSettingsError::InvalidArgon2idFieldType {
            field: Argon2idOverrideField::MemoryKib,
        })
    );
    assert_eq!(
        r_overflow_u16,
        Err(IdentityStageSettingsError::IntegerOutOfRange {
            field: IdentityStageSettingsField::QuorumEndpointCount,
        })
    );
    assert_eq!(
        r_overflow_ov,
        Err(IdentityStageSettingsError::Argon2idIntegerOutOfRange {
            field: Argon2idOverrideField::MemoryKib,
        })
    );
    assert_eq!(
        r_bad_preset,
        Err(IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::Argon2idPreset,
            unrecognized_name: "tiny".to_owned(),
        })
    );
    assert_eq!(
        r_bad_policy,
        Err(IdentityStageSettingsError::UnknownIdentifierName {
            domain: IdentityStageSettingsDomain::CustodyUpgradePolicy,
            unrecognized_name: "free".to_owned(),
        })
    );
    assert_eq!(
        r_bad_tier,
        Err(IdentityStageSettingsError::InvalidMinimumRevocationTier {
            unrecognized_name: "maybe".to_owned(),
        })
    );
    assert_eq!(
        r_bad_sub,
        Err(IdentityStageSettingsError::InvalidDefaultSubmissionMode {
            unrecognized_name: "fax".to_owned(),
        })
    );
    assert_eq!(
        r_missing_time,
        Err(IdentityStageSettingsError::MissingRequiredArgon2idField {
            field: Argon2idOverrideField::TimeCost,
        })
    );
    assert_eq!(
        r_bad_lanes,
        Err(IdentityStageSettingsError::Argon2idLanesOutOfBounds {
            lanes: 0,
            min_lanes: 1,
            max_lanes: 8,
        })
    );
} // admit_json_value_refuses_type_range_identifier_and_override_errors

/// Covers: XA-01, IW-02, IW-05, EC-04, LC-13, XA-06, NF-M13, BRANCH-JSON-VALUE-ADMITTED
/// Contract: admit_json_value admits a full explicit v1 JSON document with custom argon2id_override and maps every field accurately.
/// Arrange: explicit v1 JSON object overriding all 15 top-level fields and all 3 nested argon2id_override fields.
/// Act: call IdentityStageSettings::admit_json_value on the document.
/// Assert: returns Ok with every accessor matching the explicit JSON values.
#[test]
fn admit_json_value_admits_full_explicit_v1_document() {
    // Arrange
    let full = serde_json::json!({
        "schema_version": "v1",
        "argon2id_preset": "low_ram_19mib",
        "argon2id_override": {
            "memory_kib": 32768,
            "time_cost": 4,
            "lanes": 2
        },
        "tau_soft_freshness_seconds": 600,
        "quorum_endpoint_count": 5,
        "quorum_agreement_threshold": 3,
        "overflow_envelope_chunk_size": 128,
        "max_overflow_envelope_chunks": 8,
        "max_revocation_view_age_seconds": 120,
        "minimum_revocation_tier": "hard",
        "custody_upgrade_policy": "any_strictly_advancing",
        "min_custody_adapter_version": 2,
        "max_target_custody_adapter_version": 32,
        "default_checkpoint_lease_ttl_seconds": 90,
        "default_submission_mode": "relayer_submitted"
    });

    // Act
    let outcome = IdentityStageSettings::admit_json_value(&full);

    // Assert
    assert!(outcome.is_ok());
    if let Ok(settings) = outcome {
        assert_eq!(
            settings.argon2id_preset(),
            Argon2idPresetIdentifier::LowRam19MiB
        );
        assert_eq!(settings.argon2id_params().memory_kib(), 32_768);
        assert_eq!(settings.argon2id_params().time_cost(), 4);
        assert_eq!(settings.argon2id_params().lanes(), 2);
        assert_eq!(settings.tau_soft_freshness_seconds(), 600);
        assert_eq!(settings.quorum_endpoint_count(), 5);
        assert_eq!(settings.quorum_agreement_threshold(), 3);
        assert_eq!(settings.overflow_envelope_chunk_size(), 128);
        assert_eq!(settings.max_overflow_envelope_chunks(), 8);
        assert_eq!(settings.max_revocation_view_age_seconds(), 120);
        assert_eq!(
            settings.minimum_revocation_tier(),
            SettlementTierIdentifier::Hard
        );
        assert_eq!(
            settings.custody_upgrade_policy(),
            CustodyUpgradeVersionPolicy::AnyStrictlyAdvancing
        );
        assert_eq!(settings.min_custody_adapter_version(), 2);
        assert_eq!(settings.max_target_custody_adapter_version(), 32);
        assert_eq!(settings.default_checkpoint_lease_ttl_seconds(), 90);
        assert_eq!(
            settings.default_submission_mode(),
            IdentitySubmissionMode::RelayerSubmitted
        );
    }
} // admit_json_value_admits_full_explicit_v1_document

/// Covers: XA-01, IW-05, XA-06, BRANCH-JSON-BYTES-EXCEED-MAXIMUM, BRANCH-JSON-BYTES-INVALID-UTF8, BRANCH-JSON-BYTES-DEPTH-EXCEEDED, BRANCH-JSON-BYTES-DUPLICATE-KEY
/// Contract: every persisted SettingsRegressionCase replays deterministically to its exact expected refusal error.
/// Arrange: persisted_settings_regression_cases() fixture vector.
/// Act: replay each fixture through IdentityStageSettings::admit_json_bytes.
/// Assert: fixture list is non-empty and every fixture returns Err(case.expected_error).
#[test]
fn persisted_settings_regression_cases_replay_deterministically() {
    // Arrange
    let cases = persisted_settings_regression_cases();

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|case| {
            (
                case.case_name.as_str(),
                IdentityStageSettings::admit_json_bytes(&case.raw_json_bytes),
                &case.expected_error,
            )
        })
        .collect();

    // Assert
    assert!(!results.is_empty());
    for (name, actual, expected) in results {
        assert!(!name.is_empty());
        assert_eq!(actual, Err(expected.clone()));
    }
} // persisted_settings_regression_cases_replay_deterministically

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..ProptestConfig::default()
    })]

    /// Covers: XA-01, IW-02, IW-05, EC-04, LC-13, XA-06, NF-M13, BRANCH-JSON-BYTES-DELEGATE-VALUE, BRANCH-JSON-VALUE-ADMITTED
    /// Contract: every JSON byte document produced by arb_valid_identity_stage_settings_json is admitted cleanly by admit_json_bytes.
    /// Arrange: seeded valid JSON byte document generated by arb_valid_identity_stage_settings_json().
    /// Act: invoke IdentityStageSettings::admit_json_bytes on the generated bytes.
    /// Assert: admit_json_bytes returns Ok(settings) with strict-majority quorum and bounded Argon2id work factor.
    #[test]
    fn proptest_valid_settings_json_always_admits(raw in arb_valid_identity_stage_settings_json()) {
        // Arrange
        let input = raw;

        // Act
        let outcome = IdentityStageSettings::admit_json_bytes(&input);

        // Assert
        assert!(outcome.is_ok());
        if let Ok(settings) = outcome {
            let doubled = settings.quorum_agreement_threshold().checked_mul(2);
            assert!(doubled > Some(settings.quorum_endpoint_count()));
            assert!(settings.argon2id_params().memory_time_product_kib() >= 38_912);
            assert!(settings.argon2id_params().memory_time_product_kib() <= 1_048_576);
        }
    } // proptest_valid_settings_json_always_admits

    /// Covers: XA-01, IW-02, IW-05, XA-06, NF-M13, BRANCH-JSON-BYTES-EXCEED-MAXIMUM, BRANCH-JSON-BYTES-INVALID-UTF8, BRANCH-JSON-BYTES-DEPTH-EXCEEDED, BRANCH-JSON-BYTES-DUPLICATE-KEY, BRANCH-JSON-BYTES-MALFORMED-SYNTAX
    /// Contract: every JSON byte document produced by arb_malformed_identity_stage_settings_json is refused fail-closed by admit_json_bytes.
    /// Arrange: shrinking malformed JSON byte input generated by arb_malformed_identity_stage_settings_json().
    /// Act: invoke IdentityStageSettings::admit_json_bytes on the generated bytes.
    /// Assert: admit_json_bytes returns Err(error) with a non-empty secret-free Display message.
    #[test]
    fn proptest_malformed_settings_json_always_refuses(raw in arb_malformed_identity_stage_settings_json()) {
        // Arrange
        let input = raw;

        // Act
        let outcome = IdentityStageSettings::admit_json_bytes(&input);

        // Assert
        assert!(outcome.is_err());
        if let Err(err) = outcome {
            assert!(!err.to_string().is_empty());
        }
    } // proptest_malformed_settings_json_always_refuses
}
