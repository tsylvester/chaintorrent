//! Unit tests for closed setting identifiers, `SeederMapDiscoverySettings::defaults`, function-mock contract, and `SeederMapDiscoverySettingsRefusal` error formatting (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).

use std::error::Error;

use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

use super::{
    AdmitSeederMapDiscoverySettingsDepsOverrides, AdmitSeederMapDiscoverySettingsFn,
    AdmitSeederMapDiscoverySettingsParamsOverrides, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
    DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_MINIMUM_SETTLEMENT_TIER,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MIN_CALL_DEADLINE_MILLIS,
    MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    SeederMapDiscoverySettingField, SeederMapDiscoverySettings,
    SeederMapDiscoverySettingsJsonOverrides, SeederMapDiscoverySettingsRefusal,
    SeederMapDiscoverySettingsSchemaVersion, admit_seeder_map_discovery_settings,
    build_admit_seeder_map_discovery_settings_deps,
    build_admit_seeder_map_discovery_settings_params,
    build_valid_seeder_map_discovery_settings_json, mock_admit_seeder_map_discovery_settings,
};

/// Covers: XA-01, SW-02@v3, BS16@v2, BS20@v2, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN
/// Contract: every closed variant of SeederMapDiscoverySettingsSchemaVersion and SeederMapDiscoverySettingField exposes its distinct canonical snake-case spelling and round-trips via try_from_name and TryFrom<&str>.
/// Arrange: the complete ALL slices of both closed setting identifier enums.
/// Act: project name() and admit each spelling through try_from_name and TryFrom<&str>.
/// Assert: every variant matches its declared spelling, round-trips cleanly, and ALL slices are strictly ascending under Ord.
#[test]
fn closed_setting_identifiers_expose_canonical_spellings_and_round_trip() {
    // Arrange
    let expected_versions = [(SeederMapDiscoverySettingsSchemaVersion::V1, "v1")];
    let expected_fields = [
        (
            SeederMapDiscoverySettingField::SchemaVersion,
            "schema_version",
        ),
        (
            SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery,
            "max_deployment_locators_per_query",
        ),
        (
            SeederMapDiscoverySettingField::MinimumSettlementTier,
            "minimum_settlement_tier",
        ),
        (
            SeederMapDiscoverySettingField::MaxCandidatesPerQuery,
            "max_candidates_per_query",
        ),
        (
            SeederMapDiscoverySettingField::CallDeadlineMillis,
            "call_deadline_millis",
        ),
        (
            SeederMapDiscoverySettingField::RetryInitialBackoffMillis,
            "retry_initial_backoff_millis",
        ),
        (
            SeederMapDiscoverySettingField::RetryBackoffCeilingMillis,
            "retry_backoff_ceiling_millis",
        ),
        (
            SeederMapDiscoverySettingField::MaxRetryAttempts,
            "max_retry_attempts",
        ),
    ];

    // Act
    let version_pairs: Vec<(SeederMapDiscoverySettingsSchemaVersion, &str)> =
        SeederMapDiscoverySettingsSchemaVersion::ALL
            .iter()
            .map(|&variant| (variant, variant.name()))
            .collect();
    let field_pairs: Vec<(SeederMapDiscoverySettingField, &str)> =
        SeederMapDiscoverySettingField::ALL
            .iter()
            .map(|&variant| (variant, variant.name()))
            .collect();

    // Assert
    assert_eq!(version_pairs.as_slice(), &expected_versions);
    assert_eq!(field_pairs.as_slice(), &expected_fields);

    for &(variant, spelling) in &expected_versions {
        assert_eq!(
            SeederMapDiscoverySettingsSchemaVersion::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(
            SeederMapDiscoverySettingsSchemaVersion::try_from(spelling),
            Ok(variant)
        );
    }
    for &(variant, spelling) in &expected_fields {
        assert_eq!(
            SeederMapDiscoverySettingField::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(
            SeederMapDiscoverySettingField::try_from(spelling),
            Ok(variant)
        );
    }
    assert!(
        SeederMapDiscoverySettingField::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
} // closed_setting_identifiers_expose_canonical_spellings_and_round_trip

/// Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: unknown spellings fail closed on try_from_name and TryFrom<&str> for every closed setting identifier enum with the matching SeederMapDiscoverySettingsRefusal variant.
/// Arrange: unknown spellings for schema version and setting field.
/// Act: invoke try_from_name and TryFrom<&str> on each closed enum with its unknown input.
/// Assert: each call returns the exact expected refusal variant holding the rejected spelling.
#[test]
fn closed_setting_identifiers_refuse_unknown_spellings_fail_closed() {
    // Arrange
    let bad_version = "v2";
    let bad_field = "mystery_setting";

    // Act
    let version_err = SeederMapDiscoverySettingsSchemaVersion::try_from_name(bad_version);
    let version_try_from_err = SeederMapDiscoverySettingsSchemaVersion::try_from(bad_version);
    let field_err = SeederMapDiscoverySettingField::try_from_name(bad_field);
    let field_try_from_err = SeederMapDiscoverySettingField::try_from(bad_field);

    // Assert
    assert_eq!(
        version_err,
        Err(
            SeederMapDiscoverySettingsRefusal::UnsupportedSchemaVersion {
                version: bad_version.to_owned(),
            }
        )
    );
    assert_eq!(version_try_from_err, version_err);
    assert_eq!(
        field_err,
        Err(SeederMapDiscoverySettingsRefusal::UnknownSettingKey {
            key: bad_field.to_owned(),
        })
    );
    assert_eq!(field_try_from_err, field_err);
} // closed_setting_identifiers_refuse_unknown_spellings_fail_closed

/// Covers: SW-02@v3, BS16@v2, BS20@v2, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
/// Contract: SeederMapDiscoverySettings::defaults() constructs the canonical admitted default configuration bound to DiscoveryIdentifier::SeederMap and matches the standalone function mock surface.
/// Arrange: default deps, params, and a valid settings JSON document built from builders.
/// Act: call SeederMapDiscoverySettings::defaults() and invoke both production and mock AdmitSeederMapDiscoverySettingsFn pointers.
/// Assert: every accessor matches its declared default constant, member_identifier() is SeederMap, and the function mock equals defaults.
#[test]
fn settings_defaults_match_declared_constants_and_function_pointer_surface() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let payload = build_valid_seeder_map_discovery_settings_json(
        SeederMapDiscoverySettingsJsonOverrides::default(),
    );
    let prod_fn: AdmitSeederMapDiscoverySettingsFn = admit_seeder_map_discovery_settings;
    let mock_fn: AdmitSeederMapDiscoverySettingsFn = mock_admit_seeder_map_discovery_settings;

    // Act
    let defaults = SeederMapDiscoverySettings::defaults();
    let mock_result = mock_fn(&deps, params, payload.clone());
    let prod_result = prod_fn(&deps, params, payload);

    // Assert
    assert_eq!(defaults.member_identifier(), DiscoveryIdentifier::SeederMap);
    assert_eq!(
        defaults.schema_version(),
        SeederMapDiscoverySettingsSchemaVersion::V1
    );
    assert_eq!(
        defaults.max_deployment_locators_per_query(),
        DEFAULT_MAX_DEPLOYMENT_LOCATORS_PER_QUERY
    );
    assert_eq!(
        defaults.minimum_settlement_tier(),
        DEFAULT_MINIMUM_SETTLEMENT_TIER
    );
    assert_eq!(
        defaults.max_candidates_per_query().get(),
        DEFAULT_MAX_CANDIDATES_PER_QUERY
    );
    assert_eq!(
        defaults.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.retry_initial_backoff_millis(),
        DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS
    );
    assert_eq!(
        defaults.retry_backoff_ceiling_millis(),
        DEFAULT_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(defaults.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
    assert_eq!(mock_result, Ok(defaults));
    assert_eq!(prod_result, Ok(defaults));
} // settings_defaults_match_declared_constants_and_function_pointer_surface

/// Covers: XA-01, SW-02@v3, BS16@v2, BS20@v2, XA-10@v3
/// Contract: every SeederMapDiscoverySettingsRefusal variant is Send + Sync + 'static, formats a non-empty diagnostic via Display, and returns None from std::error::Error::source.
/// Arrange: one representative instance of each of the 14 SeederMapDiscoverySettingsRefusal variants.
/// Act: verify Send + Sync + 'static bounds, format each via Display, and query Error::source().
/// Assert: every variant produces a non-empty Display string and returns None from source().
#[test]
fn settings_refusal_variants_display_non_empty_and_return_no_source() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<SeederMapDiscoverySettingsRefusal>();

    let variants = [
        SeederMapDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: 5_000,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        },
        SeederMapDiscoverySettingsRefusal::DocumentNotObject,
        SeederMapDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 20,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        },
        SeederMapDiscoverySettingsRefusal::UnknownSettingKey {
            key: "extra_key".to_owned(),
        },
        SeederMapDiscoverySettingsRefusal::InvalidFieldType {
            field: SeederMapDiscoverySettingField::CallDeadlineMillis,
        },
        SeederMapDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v9".to_owned(),
        },
        SeederMapDiscoverySettingsRefusal::UnknownMinimumSettlementTier {
            tier: "finalized".to_owned(),
        },
        SeederMapDiscoverySettingsRefusal::MaxDeploymentLocatorsPerQueryOutOfBounds {
            actual: 0,
            min: MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
            max: MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
        },
        SeederMapDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
            actual: 0,
            min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        },
        SeederMapDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: 50,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        SeederMapDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
            actual_millis: 10,
            min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        },
        SeederMapDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
            actual_millis: 99,
            min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        },
        SeederMapDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
            initial_millis: 500,
            ceiling_millis: 400,
        },
        SeederMapDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
            actual: 9,
            min: MIN_MAX_RETRY_ATTEMPTS,
            max: MAX_MAX_RETRY_ATTEMPTS,
        },
    ];

    // Act
    let rendered: Vec<(String, bool)> = variants
        .iter()
        .map(|refusal| (refusal.to_string(), refusal.source().is_none()))
        .collect();

    // Assert
    for (message, has_no_source) in rendered {
        assert!(!message.is_empty());
        assert!(has_no_source);
    }
} // settings_refusal_variants_display_non_empty_and_return_no_source
