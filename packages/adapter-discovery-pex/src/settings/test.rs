//! Unit tests for closed setting identifiers, `PexDiscoverySettings::defaults`, function-mock contract, and `PexDiscoverySettingsRefusal` error formatting (`XA-01`, `SW-02@v3`, `XA-10@v3`).

use std::error::Error;

use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

use super::{
    AdmitPexDiscoverySettingsDepsOverrides, AdmitPexDiscoverySettingsFn,
    AdmitPexDiscoverySettingsParamsOverrides, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_OBSERVATION_ROUNDS, DEFAULT_MAX_PEER_FAN_OUT,
    DEFAULT_MAX_PEX_MESSAGE_BYTES, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_OBSERVATION_ROUNDS, MAX_MAX_PEER_FAN_OUT,
    MAX_MAX_PEX_MESSAGE_BYTES, MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_OBSERVATION_ROUNDS, MIN_MAX_PEER_FAN_OUT,
    MIN_MAX_PEX_MESSAGE_BYTES, MIN_MAX_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, PexDiscoverySettingField, PexDiscoverySettings,
    PexDiscoverySettingsJsonOverrides, PexDiscoverySettingsRefusal,
    PexDiscoverySettingsSchemaVersion, admit_pex_discovery_settings,
    build_admit_pex_discovery_settings_deps, build_admit_pex_discovery_settings_params,
    build_valid_pex_discovery_settings_json, mock_admit_pex_discovery_settings,
};

/// Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN
/// Contract: every closed variant of PexDiscoverySettingsSchemaVersion and PexDiscoverySettingField exposes its distinct canonical snake-case spelling and round-trips via try_from_name and TryFrom<&str>.
/// Arrange: the complete ALL slices of both closed setting identifier enums.
/// Act: project name() and admit each spelling through try_from_name and TryFrom<&str>.
/// Assert: every variant matches its declared spelling, round-trips cleanly, and ALL slices are strictly ascending under Ord.
#[test]
fn closed_setting_identifiers_expose_canonical_spellings_and_round_trip() {
    // Arrange
    let expected_versions = [(PexDiscoverySettingsSchemaVersion::V1, "v1")];
    let expected_fields = [
        (PexDiscoverySettingField::SchemaVersion, "schema_version"),
        (PexDiscoverySettingField::MaxPeerFanOut, "max_peer_fan_out"),
        (
            PexDiscoverySettingField::MaxObservationRounds,
            "max_observation_rounds",
        ),
        (
            PexDiscoverySettingField::MaxPexMessageBytes,
            "max_pex_message_bytes",
        ),
        (
            PexDiscoverySettingField::MaxCandidatesPerQuery,
            "max_candidates_per_query",
        ),
        (
            PexDiscoverySettingField::CallDeadlineMillis,
            "call_deadline_millis",
        ),
        (
            PexDiscoverySettingField::RetryInitialBackoffMillis,
            "retry_initial_backoff_millis",
        ),
        (
            PexDiscoverySettingField::RetryBackoffCeilingMillis,
            "retry_backoff_ceiling_millis",
        ),
        (
            PexDiscoverySettingField::MaxRetryAttempts,
            "max_retry_attempts",
        ),
    ];

    // Act
    let version_pairs: Vec<(PexDiscoverySettingsSchemaVersion, &str)> =
        PexDiscoverySettingsSchemaVersion::ALL
            .iter()
            .map(|&variant| (variant, variant.name()))
            .collect();
    let field_pairs: Vec<(PexDiscoverySettingField, &str)> = PexDiscoverySettingField::ALL
        .iter()
        .map(|&variant| (variant, variant.name()))
        .collect();

    // Assert
    assert_eq!(version_pairs.as_slice(), &expected_versions);
    assert_eq!(field_pairs.as_slice(), &expected_fields);

    for &(variant, spelling) in &expected_versions {
        assert_eq!(
            PexDiscoverySettingsSchemaVersion::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(
            PexDiscoverySettingsSchemaVersion::try_from(spelling),
            Ok(variant)
        );
    }
    for &(variant, spelling) in &expected_fields {
        assert_eq!(
            PexDiscoverySettingField::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(PexDiscoverySettingField::try_from(spelling), Ok(variant));
    }
    assert!(
        PexDiscoverySettingField::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
} // closed_setting_identifiers_expose_canonical_spellings_and_round_trip

/// Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: unknown spellings fail closed on try_from_name and TryFrom<&str> for every closed setting identifier enum with the matching PexDiscoverySettingsRefusal variant.
/// Arrange: unknown spellings for schema version and setting field.
/// Act: invoke try_from_name and TryFrom<&str> on each closed enum with its unknown input.
/// Assert: each call returns the exact expected refusal variant holding the rejected spelling.
#[test]
fn closed_setting_identifiers_refuse_unknown_spellings_fail_closed() {
    // Arrange
    let bad_version = "v2";
    let bad_field = "mystery_setting";

    // Act
    let version_err = PexDiscoverySettingsSchemaVersion::try_from_name(bad_version);
    let version_try_from_err = PexDiscoverySettingsSchemaVersion::try_from(bad_version);
    let field_err = PexDiscoverySettingField::try_from_name(bad_field);
    let field_try_from_err = PexDiscoverySettingField::try_from(bad_field);

    // Assert
    assert_eq!(
        version_err,
        Err(PexDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: bad_version.to_owned(),
        })
    );
    assert_eq!(version_try_from_err, version_err);
    assert_eq!(
        field_err,
        Err(PexDiscoverySettingsRefusal::UnknownSettingKey {
            key: bad_field.to_owned(),
        })
    );
    assert_eq!(field_try_from_err, field_err);
} // closed_setting_identifiers_refuse_unknown_spellings_fail_closed

/// Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
/// Contract: PexDiscoverySettings::defaults() constructs the canonical admitted default configuration bound to DiscoveryIdentifier::Pex and matches the standalone function mock surface.
/// Arrange: default deps, params, and a valid settings JSON document built from builders.
/// Act: call PexDiscoverySettings::defaults() and invoke both production and mock AdmitPexDiscoverySettingsFn pointers.
/// Assert: every accessor matches its declared default constant, member_identifier() is Pex, and the function mock equals defaults.
#[test]
fn settings_defaults_match_declared_constants_and_function_pointer_surface() {
    // Arrange
    let deps =
        build_admit_pex_discovery_settings_deps(AdmitPexDiscoverySettingsDepsOverrides::default());
    let params = build_admit_pex_discovery_settings_params(
        AdmitPexDiscoverySettingsParamsOverrides::default(),
    );
    let payload =
        build_valid_pex_discovery_settings_json(PexDiscoverySettingsJsonOverrides::default());
    let prod_fn: AdmitPexDiscoverySettingsFn = admit_pex_discovery_settings;
    let mock_fn: AdmitPexDiscoverySettingsFn = mock_admit_pex_discovery_settings;

    // Act
    let defaults = PexDiscoverySettings::defaults();
    let mock_result = mock_fn(&deps, params, payload.clone());
    let prod_result = prod_fn(&deps, params, payload);

    // Assert
    assert_eq!(defaults.member_identifier(), DiscoveryIdentifier::Pex);
    assert_eq!(
        defaults.schema_version(),
        PexDiscoverySettingsSchemaVersion::V1
    );
    assert_eq!(defaults.max_peer_fan_out(), DEFAULT_MAX_PEER_FAN_OUT);
    assert_eq!(
        defaults.max_observation_rounds(),
        DEFAULT_MAX_OBSERVATION_ROUNDS
    );
    assert_eq!(
        defaults.max_pex_message_bytes(),
        DEFAULT_MAX_PEX_MESSAGE_BYTES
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

/// Covers: XA-01, SW-02@v3, XA-10@v3
/// Contract: every PexDiscoverySettingsRefusal variant is Send + Sync + 'static, formats a non-empty diagnostic via Display, and returns None from std::error::Error::source.
/// Arrange: one representative instance of each of the 15 PexDiscoverySettingsRefusal variants.
/// Act: verify Send + Sync + 'static bounds, format each via Display, and query Error::source().
/// Assert: every variant produces a non-empty Display string and returns None from source().
#[test]
fn settings_refusal_variants_display_non_empty_and_return_no_source() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<PexDiscoverySettingsRefusal>();

    let variants = [
        PexDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: 5_000,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        },
        PexDiscoverySettingsRefusal::DocumentNotObject,
        PexDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 20,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        },
        PexDiscoverySettingsRefusal::UnknownSettingKey {
            key: "extra_key".to_owned(),
        },
        PexDiscoverySettingsRefusal::InvalidFieldType {
            field: PexDiscoverySettingField::CallDeadlineMillis,
        },
        PexDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v9".to_owned(),
        },
        PexDiscoverySettingsRefusal::MaxPeerFanOutOutOfBounds {
            actual: 0,
            min: MIN_MAX_PEER_FAN_OUT,
            max: MAX_MAX_PEER_FAN_OUT,
        },
        PexDiscoverySettingsRefusal::MaxObservationRoundsOutOfBounds {
            actual: 17,
            min: MIN_MAX_OBSERVATION_ROUNDS,
            max: MAX_MAX_OBSERVATION_ROUNDS,
        },
        PexDiscoverySettingsRefusal::MaxPexMessageBytesOutOfBounds {
            actual: 256,
            min: MIN_MAX_PEX_MESSAGE_BYTES,
            max: MAX_MAX_PEX_MESSAGE_BYTES,
        },
        PexDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
            actual: 0,
            min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        },
        PexDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: 50,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        PexDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
            actual_millis: 10,
            min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        },
        PexDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
            actual_millis: 99,
            min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        },
        PexDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
            initial_millis: 500,
            ceiling_millis: 400,
        },
        PexDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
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
