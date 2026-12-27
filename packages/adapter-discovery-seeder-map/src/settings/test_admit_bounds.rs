//! Unit tests for `admit_seeder_map_discovery_settings` covering operational bounds, monotonic backoff windows, defaults, and inclusive admission boundaries (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).

use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, NonZeroU8PerSourceCandidateLimitParams,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use serde_json::{Map, Value};

use super::{
    AdmitSeederMapDiscoverySettingsDepsOverrides, AdmitSeederMapDiscoverySettingsParamsOverrides,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS, MIN_CALL_DEADLINE_MILLIS,
    MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    SeederMapDiscoverySettingField, SeederMapDiscoverySettings,
    SeederMapDiscoverySettingsJsonOverrides, SeederMapDiscoverySettingsOverrides,
    SeederMapDiscoverySettingsRefusal, SeederMapDiscoverySettingsSchemaVersion,
    admit_seeder_map_discovery_settings, build_admit_seeder_map_discovery_settings_deps,
    build_admit_seeder_map_discovery_settings_params, build_seeder_map_discovery_settings,
    build_valid_seeder_map_discovery_settings_json,
};

/// Covers: SW-02@v3, BS20@v2, BRANCH-ADMIT-SETTINGS-DEPLOYMENT-LOCATOR-LIMIT-OUT-OF-BOUNDS
/// Contract: max_deployment_locators_per_query values outside 1..=16 fail closed with MaxDeploymentLocatorsPerQueryOutOfBounds.
/// Arrange: JSON objects with max_deployment_locators_per_query set to 0 and 17.
/// Act: call admit_seeder_map_discovery_settings on both objects.
/// Assert: both return Err(MaxDeploymentLocatorsPerQueryOutOfBounds { actual, min: 1, max: 16 }).
#[test]
fn admit_refuses_deployment_locator_limit_out_of_bounds() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let mut low_map = Map::new();
    low_map.insert(
        SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery
            .name()
            .to_owned(),
        Value::from(0_u64),
    );
    let mut high_map = Map::new();
    high_map.insert(
        SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery
            .name()
            .to_owned(),
        Value::from(17_u64),
    );

    // Act
    let low_result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(low_map));
    let high_result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(high_map));

    // Assert
    assert_eq!(
        low_result,
        Err(
            SeederMapDiscoverySettingsRefusal::MaxDeploymentLocatorsPerQueryOutOfBounds {
                actual: 0,
                min: MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
                max: MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
            }
        )
    );
    assert_eq!(
        high_result,
        Err(
            SeederMapDiscoverySettingsRefusal::MaxDeploymentLocatorsPerQueryOutOfBounds {
                actual: 17,
                min: MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
                max: MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
            }
        )
    );
} // admit_refuses_deployment_locator_limit_out_of_bounds

/// Covers: SW-02@v3, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS
/// Contract: max_candidates_per_query values outside 1..=256 fail closed with MaxCandidatesPerQueryOutOfBounds.
/// Arrange: JSON objects with max_candidates_per_query set to 0 and 257.
/// Act: call admit_seeder_map_discovery_settings on both objects.
/// Assert: both return Err(MaxCandidatesPerQueryOutOfBounds { actual, min: 1, max: 256 }).
#[test]
fn admit_refuses_candidate_limit_out_of_bounds() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let mut low_map = Map::new();
    low_map.insert(
        SeederMapDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        Value::from(0_u64),
    );
    let mut high_map = Map::new();
    high_map.insert(
        SeederMapDiscoverySettingField::MaxCandidatesPerQuery
            .name()
            .to_owned(),
        Value::from(257_u64),
    );

    // Act
    let low_result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(low_map));
    let high_result = admit_seeder_map_discovery_settings(&deps, params, Value::Object(high_map));

    // Assert
    assert_eq!(
        low_result,
        Err(
            SeederMapDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
                actual: 0,
                min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
                max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
            }
        )
    );
    assert_eq!(
        high_result,
        Err(
            SeederMapDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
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
/// Act: call admit_seeder_map_discovery_settings on each out-of-bounds object.
/// Assert: every call returns its exact declared out-of-bounds SeederMapDiscoverySettingsRefusal variant.
#[test]
fn admit_refuses_deadline_backoff_and_retry_attempts_out_of_bounds() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let cases = [
        (
            SeederMapDiscoverySettingField::CallDeadlineMillis,
            99_u64,
            SeederMapDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis: 99,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            SeederMapDiscoverySettingField::CallDeadlineMillis,
            60_001_u64,
            SeederMapDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
                actual_millis: 60_001,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            SeederMapDiscoverySettingField::RetryInitialBackoffMillis,
            49_u64,
            SeederMapDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: 49,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            SeederMapDiscoverySettingField::RetryInitialBackoffMillis,
            10_001_u64,
            SeederMapDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
                actual_millis: 10_001,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            },
        ),
        (
            SeederMapDiscoverySettingField::RetryBackoffCeilingMillis,
            99_u64,
            SeederMapDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: 99,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            SeederMapDiscoverySettingField::RetryBackoffCeilingMillis,
            60_001_u64,
            SeederMapDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
                actual_millis: 60_001,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            },
        ),
        (
            SeederMapDiscoverySettingField::MaxRetryAttempts,
            9_u64,
            SeederMapDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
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
                admit_seeder_map_discovery_settings(&deps, params, Value::Object(map)),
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
/// Act: call admit_seeder_map_discovery_settings on both payloads.
/// Assert: both return Err(BackoffCeilingBelowInitialDelay) with the exact initial and ceiling millisecond values.
#[test]
fn admit_refuses_backoff_ceiling_below_initial_delay() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let mut explicit_map = Map::new();
    explicit_map.insert(
        SeederMapDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(500_u64),
    );
    explicit_map.insert(
        SeederMapDiscoverySettingField::RetryBackoffCeilingMillis
            .name()
            .to_owned(),
        Value::from(499_u64),
    );
    let mut default_ceiling_map = Map::new();
    default_ceiling_map.insert(
        SeederMapDiscoverySettingField::RetryInitialBackoffMillis
            .name()
            .to_owned(),
        Value::from(6_000_u64),
    );

    // Act
    let explicit_result =
        admit_seeder_map_discovery_settings(&deps, params, Value::Object(explicit_map));
    let default_ceiling_result =
        admit_seeder_map_discovery_settings(&deps, params, Value::Object(default_ceiling_map));

    // Assert
    assert_eq!(
        explicit_result,
        Err(
            SeederMapDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 500,
                ceiling_millis: 499,
            }
        )
    );
    assert_eq!(
        default_ceiling_result,
        Err(
            SeederMapDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
                initial_millis: 6_000,
                ceiling_millis: 5_000,
            }
        )
    );
} // admit_refuses_backoff_ceiling_below_initial_delay

/// Covers: XA-01, SW-02@v3, BS16@v2, BS20@v2, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
/// Contract: empty JSON objects admit declared defaults, and explicit boundary documents across 1/16 locators, Included/Settled tiers, 1/256 candidates, min/max deadlines, equal/max backoff windows, and 0/8 retries admit exact SeederMapDiscoverySettings.
/// Arrange: an empty object, a lower-bound document (1 locator, Included tier, 1 candidate, 100ms deadline, 50/100ms backoff, 0 retries), and an upper-bound document (16 locators, Settled tier, 256 candidates, 60000ms deadline, 10000/60000ms backoff, 8 retries).
/// Act: call admit_seeder_map_discovery_settings on all three payloads.
/// Assert: each returns Ok(SeederMapDiscoverySettings) matching the expected built settings and bound to DiscoveryIdentifier::SeederMap.
#[test]
fn admit_accepts_defaults_and_inclusive_boundary_settings() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let empty_doc = Value::Object(Map::new());
    let min_limit = DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
        NonZeroU8PerSourceCandidateLimitParams {
            limit: NonZeroU8::MIN,
        },
    );
    let low_doc =
        build_valid_seeder_map_discovery_settings_json(SeederMapDiscoverySettingsJsonOverrides {
            schema_version: Some(SeederMapDiscoverySettingsSchemaVersion::V1),
            max_deployment_locators_per_query: Some(MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
            max_candidates_per_query: Some(min_limit),
            call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
            retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
            retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
            max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
        });
    let high_doc =
        build_valid_seeder_map_discovery_settings_json(SeederMapDiscoverySettingsJsonOverrides {
            schema_version: Some(SeederMapDiscoverySettingsSchemaVersion::V1),
            max_deployment_locators_per_query: Some(MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Settled),
            max_candidates_per_query: Some(DiscoveryPerSourceCandidateLimit::MAX),
            call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
            retry_initial_backoff_millis: Some(MAX_RETRY_INITIAL_BACKOFF_MILLIS),
            retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS),
            max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS),
        });

    // Act
    let empty_admitted = admit_seeder_map_discovery_settings(&deps, params, empty_doc);
    let low_admitted = admit_seeder_map_discovery_settings(&deps, params, low_doc);
    let high_admitted = admit_seeder_map_discovery_settings(&deps, params, high_doc);

    // Assert
    assert_eq!(empty_admitted, Ok(SeederMapDiscoverySettings::defaults()));
    let expected_low = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        schema_version: Some(SeederMapDiscoverySettingsSchemaVersion::V1),
        max_deployment_locators_per_query: Some(MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY),
        minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
        max_candidates_per_query: Some(min_limit),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        retry_initial_backoff_millis: Some(MIN_RETRY_INITIAL_BACKOFF_MILLIS),
        retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS),
        max_retry_attempts: Some(MIN_MAX_RETRY_ATTEMPTS),
    });
    let expected_high = build_seeder_map_discovery_settings(SeederMapDiscoverySettingsOverrides {
        schema_version: Some(SeederMapDiscoverySettingsSchemaVersion::V1),
        max_deployment_locators_per_query: Some(MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY),
        minimum_settlement_tier: Some(SettlementTierIdentifier::Settled),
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
        DiscoveryIdentifier::SeederMap
    );
} // admit_accepts_defaults_and_inclusive_boundary_settings
