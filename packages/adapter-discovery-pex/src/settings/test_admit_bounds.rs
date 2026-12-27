//! Unit tests for `admit_pex_discovery_settings` covering deadline/backoff/retry refusals, inverted backoff windows, and admitted defaults/boundary documents (`XA-01`, `SW-02@v3`, `XA-10@v3`).

use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryPerSourceCandidateLimitOverrides,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
    build_discovery_per_source_candidate_limit,
};
use serde_json::{Map, Value};

use super::{
    AdmitPexDiscoverySettingsDepsOverrides, AdmitPexDiscoverySettingsParamsOverrides,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_OBSERVATION_ROUNDS, MAX_MAX_PEER_FAN_OUT,
    MAX_MAX_PEX_MESSAGE_BYTES, MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_OBSERVATION_ROUNDS,
    MIN_MAX_PEER_FAN_OUT, MIN_MAX_PEX_MESSAGE_BYTES, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, PexDiscoverySettingField,
    PexDiscoverySettings, PexDiscoverySettingsJsonOverrides, PexDiscoverySettingsOverrides,
    PexDiscoverySettingsRefusal, PexDiscoverySettingsSchemaVersion, admit_pex_discovery_settings,
    build_admit_pex_discovery_settings_deps, build_admit_pex_discovery_settings_params,
    build_pex_discovery_settings, build_valid_pex_discovery_settings_json,
};

/// Covers: XA-10@v3, BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS
/// Contract: out-of-range call_deadline_millis, retry_initial_backoff_millis, retry_backoff_ceiling_millis, and max_retry_attempts fail closed with their exact bound refusal variants.
/// Arrange: below-min and above-max values for call deadline, initial backoff, backoff ceiling, and above-max retry attempts.
/// Act: call admit_pex_discovery_settings on each out-of-bounds object.
/// Assert: every call returns its exact declared out-of-bounds PexDiscoverySettingsRefusal variant.
#[test]
fn admit_refuses_deadline_backoff_and_retry_attempts_out_of_bounds() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let cases = [
        (
            PexDiscoverySettingField::CallDeadlineMillis,
            99_u64,
            PexDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis: 99,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            PexDiscoverySettingField::CallDeadlineMillis,
            60_001_u64,
            PexDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis: 60_001,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            PexDiscoverySettingField::RetryInitialBackoffMillis,
            49_u64,
            PexDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: 49,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            PexDiscoverySettingField::RetryInitialBackoffMillis,
            10_001_u64,
            PexDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: 10_001,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            PexDiscoverySettingField::RetryBackoffCeilingMillis,
            99_u64,
            PexDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: 99,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            PexDiscoverySettingField::RetryBackoffCeilingMillis,
            60_001_u64,
            PexDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: 60_001,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            PexDiscoverySettingField::MaxRetryAttempts,
            9_u64,
            PexDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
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
                admit_pex_discovery_settings(&deps, params, Value::Object(map)),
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
/// Act: call admit_pex_discovery_settings on both payloads.
/// Assert: both return Err(BackoffCeilingBelowInitialDelay) with the exact initial and ceiling millisecond values.
#[test]
fn admit_refuses_backoff_ceiling_below_initial_delay() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let mut explicit_map = Map::new();
    explicit_map.insert(
        PexDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(500_u64),
    );
    explicit_map.insert(
        PexDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        Value::from(499_u64),
    );
    let mut default_ceiling_map = Map::new();
    default_ceiling_map.insert(
        PexDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(6_000_u64),
    );

    // Act
    let explicit_result = admit_pex_discovery_settings(&deps, params, Value::Object(explicit_map));
    let default_ceiling_result =
        admit_pex_discovery_settings(&deps, params, Value::Object(default_ceiling_map));

    // Assert
    assert_eq!(
        explicit_result,
        Err(
            PexDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 500,
                ceiling_millis: 499,
            }
        )
    );
    assert_eq!(
        default_ceiling_result,
        Err(
            PexDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 6_000,
                ceiling_millis: 5_000,
            }
        )
    );
} // admit_refuses_backoff_ceiling_below_initial_delay

/// Covers: XA-01, SW-02@v3, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
/// Contract: empty JSON objects admit declared defaults, and explicit inclusive lower/upper boundary documents admit exact PexDiscoverySettings bound to DiscoveryIdentifier::Pex.
/// Arrange: an empty object, a lower-bound document, and an upper-bound document built via discovery_port::declaration and settings builders.
/// Act: call admit_pex_discovery_settings on all three payloads.
/// Assert: each returns Ok(PexDiscoverySettings) matching the expected built settings and bound to DiscoveryIdentifier::Pex.
#[test]
fn admit_accepts_defaults_and_inclusive_boundary_settings() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let empty_doc = Value::Object(Map::new());
    let min_limit =
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(MIN_CANDIDATES_PER_SOURCE_LIMIT),
        });
    let max_limit =
        build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
            limit: Some(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        });
    let low_doc = build_valid_pex_discovery_settings_json(PexDiscoverySettingsJsonOverrides {
        schema_version: Some(PexDiscoverySettingsSchemaVersion::V1),
        max_peer_fan_out: Some(MIN_MAX_PEER_FAN_OUT),
        max_observation_rounds: Some(MIN_MAX_OBSERVATION_ROUNDS),
        max_pex_message_bytes: Some(MIN_MAX_PEX_MESSAGE_BYTES),
        max_candidates_per_query: Some(min_limit),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
    });
    let high_doc = build_valid_pex_discovery_settings_json(PexDiscoverySettingsJsonOverrides {
        schema_version: Some(PexDiscoverySettingsSchemaVersion::V1),
        max_peer_fan_out: Some(MAX_MAX_PEER_FAN_OUT),
        max_observation_rounds: Some(MAX_MAX_OBSERVATION_ROUNDS),
        max_pex_message_bytes: Some(MAX_MAX_PEX_MESSAGE_BYTES),
        max_candidates_per_query: Some(max_limit),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS),
    });

    // Act
    let empty_admitted = admit_pex_discovery_settings(&deps, params, empty_doc);
    let low_admitted = admit_pex_discovery_settings(&deps, params, low_doc);
    let high_admitted = admit_pex_discovery_settings(&deps, params, high_doc);

    // Assert
    assert_eq!(empty_admitted, Ok(PexDiscoverySettings::defaults()));
    let expected_low = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
        schema_version: Some(PexDiscoverySettingsSchemaVersion::V1),
        max_peer_fan_out: Some(MIN_MAX_PEER_FAN_OUT),
        max_observation_rounds: Some(MIN_MAX_OBSERVATION_ROUNDS),
        max_pex_message_bytes: Some(MIN_MAX_PEX_MESSAGE_BYTES),
        max_candidates_per_query: Some(min_limit),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
    });
    let expected_high = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
        schema_version: Some(PexDiscoverySettingsSchemaVersion::V1),
        max_peer_fan_out: Some(MAX_MAX_PEER_FAN_OUT),
        max_observation_rounds: Some(MAX_MAX_OBSERVATION_ROUNDS),
        max_pex_message_bytes: Some(MAX_MAX_PEX_MESSAGE_BYTES),
        max_candidates_per_query: Some(max_limit),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS),
    });
    assert_eq!(low_admitted, Ok(expected_low));
    assert_eq!(high_admitted, Ok(expected_high));
    assert_eq!(expected_high.member_identifier(), DiscoveryIdentifier::Pex);
} // admit_accepts_defaults_and_inclusive_boundary_settings
