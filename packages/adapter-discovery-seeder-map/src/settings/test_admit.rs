//! Unit tests for `admit_seeder_map_discovery_settings` covering document intake, unknown keys, field types, schema version, and minimum settlement tier (`XA-01`, `BS16@v2`, `BS20@v2`).

use serde_json::{Map, Number, Value};

use super::{
    AdmitSeederMapDiscoverySettingsDepsOverrides, AdmitSeederMapDiscoverySettingsParamsOverrides,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    SeederMapDiscoverySettingField, SeederMapDiscoverySettingsRefusal,
    admit_seeder_map_discovery_settings, build_admit_seeder_map_discovery_settings_deps,
    build_admit_seeder_map_discovery_settings_params,
};

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE
/// Contract: serialized untrusted JSON payloads exceeding MAX_SETTINGS_DOCUMENT_BYTES (4096) are refused with DocumentExceedsSizeLimit ahead of object traversal.
/// Arrange: an untrusted JSON string payload whose serialized length is 4097 bytes and default deps/params.
/// Act: call admit_seeder_map_discovery_settings with the oversized payload.
/// Assert: returns Err(DocumentExceedsSizeLimit { actual_bytes: 4097, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES }).
#[test]
fn admit_refuses_document_exceeding_max_size_limit() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    // Serialized string adds 2 quote bytes: 4_095 + 2 = 4_097 bytes.
    let payload = Value::String("x".repeat(4_095));

    // Act
    let result = admit_seeder_map_discovery_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            SeederMapDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
                actual_bytes: 4_097,
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            }
        )
    );
} // admit_refuses_document_exceeding_max_size_limit

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-NOT-OBJECT
/// Contract: bounded non-object JSON roots (null, bool, number, string, array) fail closed with DocumentNotObject.
/// Arrange: five bounded non-object serde_json::Value variants and default deps/params.
/// Act: call admit_seeder_map_discovery_settings on each non-object root.
/// Assert: every call returns Err(SeederMapDiscoverySettingsRefusal::DocumentNotObject).
#[test]
fn admit_refuses_non_object_json_roots() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let roots = [
        Value::Null,
        Value::Bool(true),
        Value::from(42_u64),
        Value::String("v1".to_owned()),
        Value::Array(Vec::new()),
    ];

    // Act
    let results: Vec<_> = roots
        .into_iter()
        .map(|root| admit_seeder_map_discovery_settings(&deps, params, root))
        .collect();

    // Assert
    for result in results {
        assert_eq!(
            result,
            Err(SeederMapDiscoverySettingsRefusal::DocumentNotObject)
        );
    }
} // admit_refuses_non_object_json_roots

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS
/// Contract: JSON objects with more than MAX_SETTINGS_DOCUMENT_KEYS (16) top-level keys fail closed with TooManyDocumentKeys.
/// Arrange: a bounded JSON object containing 17 top-level keys and default deps/params.
/// Act: call admit_seeder_map_discovery_settings with the 17-key object.
/// Assert: returns Err(TooManyDocumentKeys { actual_keys: 17, max_keys: MAX_SETTINGS_DOCUMENT_KEYS }).
#[test]
fn admit_refuses_object_with_too_many_keys() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    for idx in 0..=MAX_SETTINGS_DOCUMENT_KEYS {
        map.insert(format!("k{idx}"), Value::from(1_u64));
    }

    // Act
    let result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(SeederMapDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 17,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        })
    );
} // admit_refuses_object_with_too_many_keys

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY
/// Contract: bounded JSON objects containing any unrecognized key fail closed on the first unrecognized key in deterministic BTreeMap order.
/// Arrange: a JSON object holding two unknown keys ("z_unknown" and "a_unknown") alongside a valid key.
/// Act: call admit_seeder_map_discovery_settings with the object.
/// Assert: returns Err(UnknownSettingKey { key: "a_unknown" }).
#[test]
fn admit_refuses_first_unknown_key_in_deterministic_order() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert("z_unknown".to_owned(), Value::Bool(true));
    map.insert("a_unknown".to_owned(), Value::Bool(false));
    map.insert(
        SeederMapDiscoverySettingField::SchemaVersion
            .name()
            .to_owned(),
        Value::String("v1".to_owned()),
    );

    // Act
    let result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(SeederMapDiscoverySettingsRefusal::UnknownSettingKey {
            key: "a_unknown".to_owned(),
        })
    );
} // admit_refuses_first_unknown_key_in_deterministic_order

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
/// Contract: present fields with wrong JSON types or string lengths exceeding MAX_SETTINGS_STRING_BYTES (64) fail closed with InvalidFieldType identifying the offending field.
/// Arrange: single-field objects with non-string/oversized-string values for string fields and negative/float/string/null values for numeric fields.
/// Act: call admit_seeder_map_discovery_settings on each malformed object.
/// Assert: every call returns Err(InvalidFieldType { field }) matching the exact offending SeederMapDiscoverySettingField.
#[test]
fn admit_refuses_wrong_field_types_and_oversized_strings() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let oversized = Value::String("s".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1)));
    let float_value = Number::from_f64(2.5).map_or(Value::Null, Value::Number);
    let cases = [
        (
            SeederMapDiscoverySettingField::SchemaVersion,
            Value::from(1_u64),
        ),
        (
            SeederMapDiscoverySettingField::SchemaVersion,
            oversized.clone(),
        ),
        (
            SeederMapDiscoverySettingField::MinimumSettlementTier,
            Value::Null,
        ),
        (
            SeederMapDiscoverySettingField::MinimumSettlementTier,
            oversized,
        ),
        (
            SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery,
            Value::String("8".to_owned()),
        ),
        (
            SeederMapDiscoverySettingField::MaxCandidatesPerQuery,
            Value::String("64".to_owned()),
        ),
        (
            SeederMapDiscoverySettingField::CallDeadlineMillis,
            Value::from(-10_i64),
        ),
        (
            SeederMapDiscoverySettingField::RetryInitialBackoffMillis,
            float_value,
        ),
        (
            SeederMapDiscoverySettingField::RetryBackoffCeilingMillis,
            Value::Bool(true),
        ),
        (
            SeederMapDiscoverySettingField::MaxRetryAttempts,
            Value::Null,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(field, bad_value)| {
            let mut map = Map::new();
            map.insert(field.name().to_owned(), bad_value);
            (
                field,
                admit_seeder_map_discovery_settings(&deps, params, Value::Object(map)),
            )
        })
        .collect();

    // Assert
    for (expected_field, result) in results {
        assert_eq!(
            result,
            Err(SeederMapDiscoverySettingsRefusal::InvalidFieldType {
                field: expected_field,
            })
        );
    }
} // admit_refuses_wrong_field_types_and_oversized_strings

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION
/// Contract: a bounded schema_version string outside SeederMapDiscoverySettingsSchemaVersion::ALL fails closed with UnsupportedSchemaVersion.
/// Arrange: a JSON object with schema_version set to "v2".
/// Act: call admit_seeder_map_discovery_settings with the object.
/// Assert: returns Err(UnsupportedSchemaVersion { version: "v2" }).
#[test]
fn admit_refuses_unsupported_schema_version() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert(
        SeederMapDiscoverySettingField::SchemaVersion
            .name()
            .to_owned(),
        Value::String("v2".to_owned()),
    );

    // Act
    let result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(
            SeederMapDiscoverySettingsRefusal::UnsupportedSchemaVersion {
                version: "v2".to_owned(),
            }
        )
    );
} // admit_refuses_unsupported_schema_version

/// Covers: BS16@v2, BS20@v2, BRANCH-ADMIT-SETTINGS-UNKNOWN-SETTLEMENT-TIER
/// Contract: a bounded minimum_settlement_tier string outside SettlementTierIdentifier::ALL fails closed with UnknownMinimumSettlementTier.
/// Arrange: a JSON object with minimum_settlement_tier set to "finalized".
/// Act: call admit_seeder_map_discovery_settings with the object.
/// Assert: returns Err(UnknownMinimumSettlementTier { tier: "finalized" }).
#[test]
fn admit_refuses_unknown_minimum_settlement_tier() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert(
        SeederMapDiscoverySettingField::MinimumSettlementTier
            .name()
            .to_owned(),
        Value::String("finalized".to_owned()),
    );

    // Act
    let result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(
            SeederMapDiscoverySettingsRefusal::UnknownMinimumSettlementTier {
                tier: "finalized".to_owned(),
            }
        )
    );
} // admit_refuses_unknown_minimum_settlement_tier
