//! Unit tests for `admit_pex_discovery_settings` covering document-intake, schema-version, observation-bound, and candidate-limit refusals (`XA-01`, `SW-02@v3`).

use discovery_port::declaration::{
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};
use serde_json::{Map, Number, Value};

use super::{
    AdmitPexDiscoverySettingsDepsOverrides, AdmitPexDiscoverySettingsParamsOverrides,
    MAX_MAX_OBSERVATION_ROUNDS, MAX_MAX_PEER_FAN_OUT, MAX_MAX_PEX_MESSAGE_BYTES,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MIN_MAX_OBSERVATION_ROUNDS, MIN_MAX_PEER_FAN_OUT, MIN_MAX_PEX_MESSAGE_BYTES,
    PexDiscoverySettingField, PexDiscoverySettingsRefusal, admit_pex_discovery_settings,
    build_admit_pex_discovery_settings_deps, build_admit_pex_discovery_settings_params,
};

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE
/// Contract: serialized untrusted JSON payloads exceeding MAX_SETTINGS_DOCUMENT_BYTES (4096) are refused with DocumentExceedsSizeLimit ahead of object traversal.
/// Arrange: an untrusted JSON string payload whose serialized length is 4097 bytes and default deps/params.
/// Act: call admit_pex_discovery_settings with the oversized payload.
/// Assert: returns Err(DocumentExceedsSizeLimit { actual_bytes: 4097, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES }).
#[test]
fn admit_refuses_document_exceeding_max_size_limit() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let payload = Value::String("x".repeat(4_095));

    // Act
    let result = admit_pex_discovery_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(PexDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: 4_097,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
} // admit_refuses_document_exceeding_max_size_limit

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-NOT-OBJECT
/// Contract: bounded non-object JSON roots (null, bool, number, string, array) fail closed with DocumentNotObject.
/// Arrange: five bounded non-object serde_json::Value variants and default deps/params.
/// Act: call admit_pex_discovery_settings on each non-object root.
/// Assert: every call returns Err(PexDiscoverySettingsRefusal::DocumentNotObject).
#[test]
fn admit_refuses_non_object_json_roots() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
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
        .map(|root| admit_pex_discovery_settings(&deps, params, root))
        .collect();

    // Assert
    for result in results {
        assert_eq!(result, Err(PexDiscoverySettingsRefusal::DocumentNotObject));
    }
} // admit_refuses_non_object_json_roots

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS
/// Contract: JSON objects with more than MAX_SETTINGS_DOCUMENT_KEYS (16) top-level keys fail closed with TooManyDocumentKeys.
/// Arrange: a bounded JSON object containing 17 top-level keys and default deps/params.
/// Act: call admit_pex_discovery_settings with the 17-key object.
/// Assert: returns Err(TooManyDocumentKeys { actual_keys: 17, max_keys: MAX_SETTINGS_DOCUMENT_KEYS }).
#[test]
fn admit_refuses_object_with_too_many_keys() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    for idx in 0..=MAX_SETTINGS_DOCUMENT_KEYS {
        map.insert(format!("k{idx}"), Value::from(1_u64));
    }

    // Act
    let result = admit_pex_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(PexDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 17,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        })
    );
} // admit_refuses_object_with_too_many_keys

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY
/// Contract: bounded JSON objects containing any unrecognized key fail closed on the first unrecognized key in deterministic BTreeMap order.
/// Arrange: a JSON object holding two unknown keys ("z_unknown" and "a_unknown") alongside a valid key.
/// Act: call admit_pex_discovery_settings with the object.
/// Assert: returns Err(UnknownSettingKey { key: "a_unknown" }).
#[test]
fn admit_refuses_first_unknown_key_in_deterministic_order() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert("z_unknown".to_owned(), Value::Bool(true));
    map.insert("a_unknown".to_owned(), Value::Bool(false));
    map.insert(
        PexDiscoverySettingField::SchemaVersion.name().to_owned(),
        Value::String("v1".to_owned()),
    );

    // Act
    let result = admit_pex_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(PexDiscoverySettingsRefusal::UnknownSettingKey {
            key: "a_unknown".to_owned(),
        })
    );
} // admit_refuses_first_unknown_key_in_deterministic_order

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
/// Contract: present fields with wrong JSON types or string lengths exceeding MAX_SETTINGS_STRING_BYTES (64) fail closed with InvalidFieldType identifying the offending field.
/// Arrange: single-field objects with non-string/oversized-string values for schema_version and non-u64 values for every numeric field.
/// Act: call admit_pex_discovery_settings on each malformed object.
/// Assert: every call returns Err(InvalidFieldType { field }) matching the exact offending PexDiscoverySettingField.
#[test]
fn admit_refuses_wrong_field_types_and_oversized_strings() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let oversized = Value::String("s".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1)));
    let float_value = Number::from_f64(2.5).map_or(Value::Null, Value::Number);
    let cases = [
        (PexDiscoverySettingField::SchemaVersion, Value::from(1_u64)),
        (PexDiscoverySettingField::SchemaVersion, oversized),
        (
            PexDiscoverySettingField::MaxPeerFanOut,
            Value::String("8".to_owned()),
        ),
        (PexDiscoverySettingField::MaxObservationRounds, Value::Null),
        (
            PexDiscoverySettingField::MaxPexMessageBytes,
            Value::Bool(false),
        ),
        (
            PexDiscoverySettingField::MaxCandidatesPerQuery,
            Value::String("64".to_owned()),
        ),
        (
            PexDiscoverySettingField::CallDeadlineMillis,
            Value::from(-10_i64),
        ),
        (
            PexDiscoverySettingField::RetryInitialBackoffMillis,
            float_value,
        ),
        (
            PexDiscoverySettingField::RetryBackoffCeilingMillis,
            Value::Bool(true),
        ),
        (PexDiscoverySettingField::MaxRetryAttempts, Value::Null),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(field, bad_value)| {
            let mut map = Map::new();
            map.insert(field.name().to_owned(), bad_value);
            (
                field,
                admit_pex_discovery_settings(&deps, params, Value::Object(map)),
            )
        })
        .collect();

    // Assert
    for (expected_field, result) in results {
        assert_eq!(
            result,
            Err(PexDiscoverySettingsRefusal::InvalidFieldType {
                field: expected_field,
            })
        );
    }
} // admit_refuses_wrong_field_types_and_oversized_strings

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION
/// Contract: a bounded schema_version string outside PexDiscoverySettingsSchemaVersion::ALL fails closed with UnsupportedSchemaVersion.
/// Arrange: a JSON object with schema_version set to "v2".
/// Act: call admit_pex_discovery_settings with the object.
/// Assert: returns Err(UnsupportedSchemaVersion { version: "v2" }).
#[test]
fn admit_refuses_unsupported_schema_version() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert(
        PexDiscoverySettingField::SchemaVersion.name().to_owned(),
        Value::String("v2".to_owned()),
    );

    // Act
    let result = admit_pex_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(PexDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        })
    );
} // admit_refuses_unsupported_schema_version

/// Covers: SW-02@v3, BRANCH-ADMIT-SETTINGS-OBSERVATION-BOUNDS-OUT-OF-BOUNDS
/// Contract: out-of-range max_peer_fan_out, max_observation_rounds, and max_pex_message_bytes fail closed with their exact bound refusal variants.
/// Arrange: below-min and above-max values for peer fan-out, observation rounds, and PEX message bytes.
/// Act: call admit_pex_discovery_settings on each out-of-bounds object.
/// Assert: every call returns its exact declared out-of-bounds PexDiscoverySettingsRefusal variant.
#[test]
fn admit_refuses_observation_bounds_out_of_bounds() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let cases = [
        (
            PexDiscoverySettingField::MaxPeerFanOut,
            0_u64,
            PexDiscoverySettingsRefusal::MaxPeerFanOutOutOfBounds {
                actual: 0,
                min: MIN_MAX_PEER_FAN_OUT,
                max: MAX_MAX_PEER_FAN_OUT,
            },
        ),
        (
            PexDiscoverySettingField::MaxPeerFanOut,
            33_u64,
            PexDiscoverySettingsRefusal::MaxPeerFanOutOutOfBounds {
                actual: 33,
                min: MIN_MAX_PEER_FAN_OUT,
                max: MAX_MAX_PEER_FAN_OUT,
            },
        ),
        (
            PexDiscoverySettingField::MaxObservationRounds,
            0_u64,
            PexDiscoverySettingsRefusal::MaxObservationRoundsOutOfBounds {
                actual: 0,
                min: MIN_MAX_OBSERVATION_ROUNDS,
                max: MAX_MAX_OBSERVATION_ROUNDS,
            },
        ),
        (
            PexDiscoverySettingField::MaxObservationRounds,
            17_u64,
            PexDiscoverySettingsRefusal::MaxObservationRoundsOutOfBounds {
                actual: 17,
                min: MIN_MAX_OBSERVATION_ROUNDS,
                max: MAX_MAX_OBSERVATION_ROUNDS,
            },
        ),
        (
            PexDiscoverySettingField::MaxPexMessageBytes,
            511_u64,
            PexDiscoverySettingsRefusal::MaxPexMessageBytesOutOfBounds {
                actual: 511,
                min: MIN_MAX_PEX_MESSAGE_BYTES,
                max: MAX_MAX_PEX_MESSAGE_BYTES,
            },
        ),
        (
            PexDiscoverySettingField::MaxPexMessageBytes,
            16_385_u64,
            PexDiscoverySettingsRefusal::MaxPexMessageBytesOutOfBounds {
                actual: 16_385,
                min: MIN_MAX_PEX_MESSAGE_BYTES,
                max: MAX_MAX_PEX_MESSAGE_BYTES,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(field, value, expected)| {
            let mut map = Map::new();
            map.insert(field.name().to_owned(), Value::from(value));
            (
                expected,
                admit_pex_discovery_settings(&deps, params, Value::Object(map)),
            )
        })
        .collect();

    // Assert
    for (expected, result) in results {
        assert_eq!(result, Err(expected));
    }
} // admit_refuses_observation_bounds_out_of_bounds

/// Covers: SW-02@v3, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS
/// Contract: max_candidates_per_query values outside 1..=256 fail closed with MaxCandidatesPerQueryOutOfBounds.
/// Arrange: JSON objects with max_candidates_per_query set to 0 and 257.
/// Act: call admit_pex_discovery_settings on both objects.
/// Assert: both return Err(MaxCandidatesPerQueryOutOfBounds { actual, min: 1, max: 256 }).
#[test]
fn admit_refuses_candidate_limit_out_of_bounds() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let cases = [0_u64, 257_u64];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|actual| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::MaxCandidatesPerQuery
                    .name()
                    .to_owned(),
                Value::from(actual),
            );
            (
                actual,
                admit_pex_discovery_settings(&deps, params, Value::Object(map)),
            )
        })
        .collect();

    // Assert
    for (actual, result) in results {
        assert_eq!(
            result,
            Err(
                PexDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                    actual,
                    min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                    max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
                }
            )
        );
    }
} // admit_refuses_candidate_limit_out_of_bounds
