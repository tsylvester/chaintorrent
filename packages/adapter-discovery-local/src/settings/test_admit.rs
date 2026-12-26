//! Unit tests for `admit_local_discovery_settings` covering every branch contract and boundary edge (`XA-01`, `SW-02@v3`, `XA-10@v3`).

use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, NonZeroU8PerSourceCandidateLimitParams,
};
use serde_json::{Map, Number, Value};

use super::{
    AdmitLocalDiscoverySettingsDepsOverrides, AdmitLocalDiscoverySettingsParamsOverrides,
    LocalDiscoverySettingField, LocalDiscoverySettings, LocalDiscoverySettingsJsonOverrides,
    LocalDiscoverySettingsOverrides, LocalDiscoverySettingsRefusal,
    LocalDiscoverySettingsSchemaVersion, LocalInterfaceScope, MAX_CALL_DEADLINE_MILLIS,
    MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, admit_local_discovery_settings,
    build_admit_local_discovery_settings_deps, build_admit_local_discovery_settings_params,
    build_local_discovery_settings, build_valid_local_discovery_settings_json,
};

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE
/// Contract: serialized untrusted JSON payloads exceeding MAX_SETTINGS_DOCUMENT_BYTES (4096) are refused with DocumentExceedsSizeLimit ahead of object traversal.
/// Arrange: an untrusted JSON string payload whose serialized length is 4097 bytes and default deps/params.
/// Act: call admit_local_discovery_settings with the oversized payload.
/// Assert: returns Err(DocumentExceedsSizeLimit { actual_bytes: 4097, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES }).
#[test]
fn admit_refuses_document_exceeding_max_size_limit() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    // Serialized string adds 2 quote bytes: 4_095 + 2 = 4_097 bytes.
    let payload = Value::String("x".repeat(4_095));

    // Act
    let result = admit_local_discovery_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(LocalDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: 4_097,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
} // admit_refuses_document_exceeding_max_size_limit

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-NOT-OBJECT
/// Contract: bounded non-object JSON roots (null, bool, number, string, array) fail closed with DocumentNotObject.
/// Arrange: five bounded non-object serde_json::Value variants and default deps/params.
/// Act: call admit_local_discovery_settings on each non-object root.
/// Assert: every call returns Err(LocalDiscoverySettingsRefusal::DocumentNotObject).
#[test]
fn admit_refuses_non_object_json_roots() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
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
        .map(|root| admit_local_discovery_settings(&deps, params, root))
        .collect();

    // Assert
    for result in results {
        assert_eq!(
            result,
            Err(LocalDiscoverySettingsRefusal::DocumentNotObject)
        );
    }
} // admit_refuses_non_object_json_roots

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS
/// Contract: JSON objects with more than MAX_SETTINGS_DOCUMENT_KEYS (16) top-level keys fail closed with TooManyDocumentKeys.
/// Arrange: a bounded JSON object containing 17 top-level keys and default deps/params.
/// Act: call admit_local_discovery_settings with the 17-key object.
/// Assert: returns Err(TooManyDocumentKeys { actual_keys: 17, max_keys: MAX_SETTINGS_DOCUMENT_KEYS }).
#[test]
fn admit_refuses_object_with_too_many_keys() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    for idx in 0..=MAX_SETTINGS_DOCUMENT_KEYS {
        map.insert(format!("k{idx}"), Value::from(1_u64));
    }

    // Act
    let result = admit_local_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(LocalDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 17,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        })
    );
} // admit_refuses_object_with_too_many_keys

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY
/// Contract: bounded JSON objects containing any unrecognized key fail closed on the first unrecognized key in deterministic BTreeMap order.
/// Arrange: a JSON object holding two unknown keys ("z_unknown" and "a_unknown") alongside a valid key.
/// Act: call admit_local_discovery_settings with the object.
/// Assert: returns Err(UnknownSettingKey { key: "a_unknown" }).
#[test]
fn admit_refuses_first_unknown_key_in_deterministic_order() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert("z_unknown".to_owned(), Value::Bool(true));
    map.insert("a_unknown".to_owned(), Value::Bool(false));
    map.insert(
        LocalDiscoverySettingField::SchemaVersion.name().to_owned(),
        Value::String("v1".to_owned()),
    );

    // Act
    let result = admit_local_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(LocalDiscoverySettingsRefusal::UnknownSettingKey {
            key: "a_unknown".to_owned(),
        })
    );
} // admit_refuses_first_unknown_key_in_deterministic_order

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE
/// Contract: present fields with wrong JSON types or string lengths exceeding MAX_SETTINGS_STRING_BYTES (64) fail closed with InvalidFieldType identifying the offending field.
/// Arrange: single-field objects with non-string/oversized-string values for string fields and negative/float/string/null values for numeric fields.
/// Act: call admit_local_discovery_settings on each malformed object.
/// Assert: every call returns Err(InvalidFieldType { field }) matching the exact offending LocalDiscoverySettingField.
#[test]
fn admit_refuses_wrong_field_types_and_oversized_strings() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let oversized = Value::String("s".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1)));
    let float_value = Number::from_f64(2.5).map_or(Value::Null, Value::Number);
    let cases = [
        (
            LocalDiscoverySettingField::SchemaVersion,
            Value::from(1_u64),
        ),
        (LocalDiscoverySettingField::SchemaVersion, oversized.clone()),
        (LocalDiscoverySettingField::InterfaceScope, Value::Null),
        (LocalDiscoverySettingField::InterfaceScope, oversized),
        (
            LocalDiscoverySettingField::MaxCandidatesPerQuery,
            Value::String("64".to_owned()),
        ),
        (
            LocalDiscoverySettingField::CallDeadlineMillis,
            Value::from(-10_i64),
        ),
        (
            LocalDiscoverySettingField::RetryInitialBackoffMillis,
            float_value,
        ),
        (
            LocalDiscoverySettingField::RetryBackoffCeilingMillis,
            Value::Bool(true),
        ),
        (LocalDiscoverySettingField::MaxRetryAttempts, Value::Null),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(field, bad_value)| {
            let mut map = Map::new();
            map.insert(field.name().to_owned(), bad_value);
            (
                field,
                admit_local_discovery_settings(&deps, params, Value::Object(map)),
            )
        })
        .collect();

    // Assert
    for (expected_field, result) in results {
        assert_eq!(
            result,
            Err(LocalDiscoverySettingsRefusal::InvalidFieldType {
                field: expected_field,
            })
        );
    }
} // admit_refuses_wrong_field_types_and_oversized_strings

/// Covers: XA-01, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION
/// Contract: a bounded schema_version string outside LocalDiscoverySettingsSchemaVersion::ALL fails closed with UnsupportedSchemaVersion.
/// Arrange: a JSON object with schema_version set to "v2".
/// Act: call admit_local_discovery_settings with the object.
/// Assert: returns Err(UnsupportedSchemaVersion { version: "v2" }).
#[test]
fn admit_refuses_unsupported_schema_version() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert(
        LocalDiscoverySettingField::SchemaVersion.name().to_owned(),
        Value::String("v2".to_owned()),
    );

    // Act
    let result = admit_local_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(LocalDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v2".to_owned(),
        })
    );
} // admit_refuses_unsupported_schema_version

/// Covers: SW-02@v3, BRANCH-ADMIT-SETTINGS-UNKNOWN-INTERFACE-SCOPE
/// Contract: a bounded interface_scope string outside LocalInterfaceScope::ALL fails closed with UnknownInterfaceScope.
/// Arrange: a JSON object with interface_scope set to "public_wan".
/// Act: call admit_local_discovery_settings with the object.
/// Assert: returns Err(UnknownInterfaceScope { scope: "public_wan" }).
#[test]
fn admit_refuses_unknown_interface_scope() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let mut map = Map::new();
    map.insert(
        LocalDiscoverySettingField::InterfaceScope.name().to_owned(),
        Value::String("public_wan".to_owned()),
    );

    // Act
    let result = admit_local_discovery_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(
        result,
        Err(LocalDiscoverySettingsRefusal::UnknownInterfaceScope {
            scope: "public_wan".to_owned(),
        })
    );
} // admit_refuses_unknown_interface_scope

/// Covers: SW-02@v3, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS
/// Contract: max_candidates_per_query values outside 1..=256 fail closed with MaxCandidatesPerQueryOutOfBounds.
/// Arrange: JSON objects with max_candidates_per_query set to 0 and 257.
/// Act: call admit_local_discovery_settings on both objects.
/// Assert: both return Err(MaxCandidatesPerQueryOutOfBounds { actual, min: 1, max: 256 }).
#[test]
fn admit_refuses_candidate_limit_out_of_bounds() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let mut low_map = Map::new();
    low_map.insert(
        LocalDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        Value::from(0_u64),
    );
    let mut high_map = Map::new();
    high_map.insert(
        LocalDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        Value::from(257_u64),
    );

    // Act
    let low_result = admit_local_discovery_settings(&deps, params, Value::Object(low_map));
    let high_result = admit_local_discovery_settings(&deps, params, Value::Object(high_map));

    // Assert
    assert_eq!(
        low_result,
        Err(
            LocalDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual: 0,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            }
        )
    );
    assert_eq!(
        high_result,
        Err(
            LocalDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual: 257,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            }
        )
    );
} // admit_refuses_candidate_limit_out_of_bounds

/// Covers: XA-10@v3, BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS
/// Contract: out-of-range call_deadline_millis, retry_initial_backoff_millis, retry_backoff_ceiling_millis, and max_retry_attempts fail closed with their exact bound refusal variants.
/// Arrange: below-min and above-max values for call deadline, initial backoff, backoff ceiling, and above-max retry attempts.
/// Act: call admit_local_discovery_settings on each out-of-bounds object.
/// Assert: every call returns its exact declared out-of-bounds LocalDiscoverySettingsRefusal variant.
#[test]
fn admit_refuses_deadline_backoff_and_retry_attempts_out_of_bounds() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let cases = [
        (
            LocalDiscoverySettingField::CallDeadlineMillis,
            99_u64,
            LocalDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis: 99,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            LocalDiscoverySettingField::CallDeadlineMillis,
            30_001_u64,
            LocalDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis: 30_001,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            LocalDiscoverySettingField::RetryInitialBackoffMillis,
            49_u64,
            LocalDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: 49,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            LocalDiscoverySettingField::RetryInitialBackoffMillis,
            10_001_u64,
            LocalDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: 10_001,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            LocalDiscoverySettingField::RetryBackoffCeilingMillis,
            99_u64,
            LocalDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: 99,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            LocalDiscoverySettingField::RetryBackoffCeilingMillis,
            60_001_u64,
            LocalDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: 60_001,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            LocalDiscoverySettingField::MaxRetryAttempts,
            9_u64,
            LocalDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
                actual: 9,
                min: MIN_MAX_RETRY_ATTEMPTS,
                max: MAX_MAX_RETRY_ATTEMPTS,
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
                admit_local_discovery_settings(&deps, params, Value::Object(map)),
            )
        })
        .collect();

    // Assert
    for (expected, result) in results {
        assert_eq!(result, Err(expected));
    }
} // admit_refuses_deadline_backoff_and_retry_attempts_out_of_bounds

/// Covers: XA-10@v3, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL
/// Contract: when individual bounds pass but retry_backoff_ceiling_millis < retry_initial_backoff_millis, admission fails closed with BackoffCeilingBelowInitialDelay.
/// Arrange: an explicit inverted pair (500, 499) and an explicit initial backoff (6000) exceeding the omitted default ceiling (5000).
/// Act: call admit_local_discovery_settings on both payloads.
/// Assert: both return Err(BackoffCeilingBelowInitialDelay) with the exact initial and ceiling millisecond values.
#[test]
fn admit_refuses_backoff_ceiling_below_initial_delay() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let mut explicit_map = Map::new();
    explicit_map.insert(
        LocalDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(500_u64),
    );
    explicit_map.insert(
        LocalDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        Value::from(499_u64),
    );
    let mut default_ceiling_map = Map::new();
    default_ceiling_map.insert(
        LocalDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(6_000_u64),
    );

    // Act
    let explicit_result =
        admit_local_discovery_settings(&deps, params, Value::Object(explicit_map));
    let default_ceiling_result =
        admit_local_discovery_settings(&deps, params, Value::Object(default_ceiling_map));

    // Assert
    assert_eq!(
        explicit_result,
        Err(
            LocalDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 500,
                ceiling_millis: 499,
            }
        )
    );
    assert_eq!(
        default_ceiling_result,
        Err(
            LocalDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 6_000,
                ceiling_millis: 5_000,
            }
        )
    );
} // admit_refuses_backoff_ceiling_below_initial_delay

/// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
/// Contract: empty JSON objects admit declared defaults, and explicit boundary documents across 1/255/256 candidates, min/max deadlines, equal/max backoff windows, and 0/8 retries admit exact LocalDiscoverySettings.
/// Arrange: an empty object, a lower-bound document (1 candidate, 100ms deadline, 50/100ms backoff, 0 retries, loopback_only), and an upper-bound document (256 candidates, 30000ms deadline, 10000/60000ms backoff, 8 retries, all_local_interfaces).
/// Act: call admit_local_discovery_settings on all three payloads.
/// Assert: each returns Ok(LocalDiscoverySettings) matching the expected built settings and bound to DiscoveryIdentifier::Local.
#[test]
fn admit_accepts_defaults_and_inclusive_boundary_settings() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let empty_doc = Value::Object(Map::new());
    let min_limit = DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
        NonZeroU8PerSourceCandidateLimitParams {
            limit: NonZeroU8::MIN,
        },
    );
    let low_doc = build_valid_local_discovery_settings_json(LocalDiscoverySettingsJsonOverrides {
        schema_version: Some(LocalDiscoverySettingsSchemaVersion::V1),
        interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
        max_candidates_per_query: Some(min_limit),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
    });
    let high_doc = build_valid_local_discovery_settings_json(LocalDiscoverySettingsJsonOverrides {
        schema_version: Some(LocalDiscoverySettingsSchemaVersion::V1),
        interface_scope: Some(LocalInterfaceScope::AllLocalInterfaces),
        max_candidates_per_query: Some(DiscoveryPerSourceCandidateLimit::MAX),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS),
    });

    // Act
    let empty_admitted = admit_local_discovery_settings(&deps, params, empty_doc);
    let low_admitted = admit_local_discovery_settings(&deps, params, low_doc);
    let high_admitted = admit_local_discovery_settings(&deps, params, high_doc);

    // Assert
    assert_eq!(empty_admitted, Ok(LocalDiscoverySettings::defaults()));
    let expected_low = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        schema_version: Some(LocalDiscoverySettingsSchemaVersion::V1),
        interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
        max_candidates_per_query: Some(min_limit),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
    });
    let expected_high = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        schema_version: Some(LocalDiscoverySettingsSchemaVersion::V1),
        interface_scope: Some(LocalInterfaceScope::AllLocalInterfaces),
        max_candidates_per_query: Some(DiscoveryPerSourceCandidateLimit::MAX),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS),
    });
    assert_eq!(low_admitted, Ok(expected_low));
    assert_eq!(high_admitted, Ok(expected_high));
    assert_eq!(
        expected_high.member_identifier(),
        DiscoveryIdentifier::Local
    );
} // admit_accepts_defaults_and_inclusive_boundary_settings
