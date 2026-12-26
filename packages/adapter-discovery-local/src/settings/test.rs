//! Unit tests for closed setting identifiers, `LocalDiscoverySettings::defaults`, function-mock contract, and `LocalDiscoverySettingsRefusal` error formatting (`XA-01`, `SW-02@v3`, `XA-10@v3`).

use std::error::Error;

use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};

use super::{
    AdmitLocalDiscoverySettingsDepsOverrides, AdmitLocalDiscoverySettingsFn,
    AdmitLocalDiscoverySettingsParamsOverrides, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_MAX_CANDIDATES_PER_QUERY, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BACKOFF_CEILING_MILLIS, DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS,
    LocalDiscoverySettingField, LocalDiscoverySettings, LocalDiscoverySettingsJsonOverrides,
    LocalDiscoverySettingsRefusal, LocalDiscoverySettingsSchemaVersion, LocalInterfaceScope,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, admit_local_discovery_settings,
    build_admit_local_discovery_settings_deps, build_admit_local_discovery_settings_params,
    build_valid_local_discovery_settings_json, mock_admit_local_discovery_settings,
};

/// Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-SPELLING, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN
/// Contract: every closed variant of LocalDiscoverySettingsSchemaVersion, LocalInterfaceScope, and LocalDiscoverySettingField exposes its distinct canonical snake-case spelling and round-trips via try_from_name and TryFrom<&str>.
/// Arrange: the complete ALL slices of all three closed setting identifier enums.
/// Act: project name() and admit each spelling through try_from_name and TryFrom<&str>.
/// Assert: every variant matches its declared spelling, round-trips cleanly, and ALL slices are strictly ascending under Ord.
#[test]
fn closed_setting_identifiers_expose_canonical_spellings_and_round_trip() {
    // Arrange
    let expected_versions = [(LocalDiscoverySettingsSchemaVersion::V1, "v1")];
    let expected_scopes = [
        (LocalInterfaceScope::LoopbackOnly, "loopback_only"),
        (
            LocalInterfaceScope::PrivateLanInterfaces,
            "private_lan_interfaces",
        ),
        (
            LocalInterfaceScope::AllLocalInterfaces,
            "all_local_interfaces",
        ),
    ];
    let expected_fields = [
        (LocalDiscoverySettingField::SchemaVersion, "schema_version"),
        (
            LocalDiscoverySettingField::InterfaceScope,
            "interface_scope",
        ),
        (
            LocalDiscoverySettingField::MaxCandidatesPerQuery,
            "max_candidates_per_query",
        ),
        (
            LocalDiscoverySettingField::CallDeadlineMillis,
            "call_deadline_millis",
        ),
        (
            LocalDiscoverySettingField::RetryInitialBackoffMillis,
            "retry_initial_backoff_millis",
        ),
        (
            LocalDiscoverySettingField::RetryBackoffCeilingMillis,
            "retry_backoff_ceiling_millis",
        ),
        (
            LocalDiscoverySettingField::MaxRetryAttempts,
            "max_retry_attempts",
        ),
    ];

    // Act
    let version_pairs: Vec<(LocalDiscoverySettingsSchemaVersion, &str)> =
        LocalDiscoverySettingsSchemaVersion::ALL
            .iter()
            .map(|&variant| (variant, variant.name()))
            .collect();
    let scope_pairs: Vec<(LocalInterfaceScope, &str)> = LocalInterfaceScope::ALL
        .iter()
        .map(|&variant| (variant, variant.name()))
        .collect();
    let field_pairs: Vec<(LocalDiscoverySettingField, &str)> = LocalDiscoverySettingField::ALL
        .iter()
        .map(|&variant| (variant, variant.name()))
        .collect();

    // Assert
    assert_eq!(version_pairs.as_slice(), &expected_versions);
    assert_eq!(scope_pairs.as_slice(), &expected_scopes);
    assert_eq!(field_pairs.as_slice(), &expected_fields);

    for &(variant, spelling) in &expected_versions {
        assert_eq!(
            LocalDiscoverySettingsSchemaVersion::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(
            LocalDiscoverySettingsSchemaVersion::try_from(spelling),
            Ok(variant)
        );
    }
    for &(variant, spelling) in &expected_scopes {
        assert_eq!(LocalInterfaceScope::try_from_name(spelling), Ok(variant));
        assert_eq!(LocalInterfaceScope::try_from(spelling), Ok(variant));
    }
    for &(variant, spelling) in &expected_fields {
        assert_eq!(
            LocalDiscoverySettingField::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(LocalDiscoverySettingField::try_from(spelling), Ok(variant));
    }
    assert!(
        LocalInterfaceScope::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        LocalDiscoverySettingField::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
} // closed_setting_identifiers_expose_canonical_spellings_and_round_trip

/// Covers: XA-01, SW-02@v3, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: unknown spellings fail closed on try_from_name and TryFrom<&str> for every closed setting identifier enum with the matching LocalDiscoverySettingsRefusal variant.
/// Arrange: unknown spellings for schema version, interface scope, and setting field.
/// Act: invoke try_from_name and TryFrom<&str> on each closed enum with its unknown input.
/// Assert: each call returns the exact expected refusal variant holding the rejected spelling.
#[test]
fn closed_setting_identifiers_refuse_unknown_spellings_fail_closed() {
    // Arrange
    let bad_version = "v2";
    let bad_scope = "public_internet";
    let bad_field = "mystery_setting";

    // Act
    let version_err = LocalDiscoverySettingsSchemaVersion::try_from_name(bad_version);
    let version_try_from_err = LocalDiscoverySettingsSchemaVersion::try_from(bad_version);
    let scope_err = LocalInterfaceScope::try_from_name(bad_scope);
    let scope_try_from_err = LocalInterfaceScope::try_from(bad_scope);
    let field_err = LocalDiscoverySettingField::try_from_name(bad_field);
    let field_try_from_err = LocalDiscoverySettingField::try_from(bad_field);

    // Assert
    assert_eq!(
        version_err,
        Err(LocalDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: bad_version.to_owned(),
        })
    );
    assert_eq!(version_try_from_err, version_err);
    assert_eq!(
        scope_err,
        Err(LocalDiscoverySettingsRefusal::UnknownInterfaceScope {
            scope: bad_scope.to_owned(),
        })
    );
    assert_eq!(scope_try_from_err, scope_err);
    assert_eq!(
        field_err,
        Err(LocalDiscoverySettingsRefusal::UnknownSettingKey {
            key: bad_field.to_owned(),
        })
    );
    assert_eq!(field_try_from_err, field_err);
} // closed_setting_identifiers_refuse_unknown_spellings_fail_closed

/// Covers: SW-02@v3, XA-10@v3, BRANCH-SETTINGS-DEFAULTS
/// Contract: LocalDiscoverySettings::defaults() constructs the canonical admitted default configuration bound to DiscoveryIdentifier::Local and matches the standalone function mock surface.
/// Arrange: default deps, params, and a valid settings JSON document built from builders.
/// Act: call LocalDiscoverySettings::defaults() and invoke both production and mock AdmitLocalDiscoverySettingsFn pointers.
/// Assert: every accessor matches its declared default constant, member_identifier() is Local, and the function mock equals defaults.
#[test]
fn settings_defaults_match_declared_constants_and_function_pointer_surface() {
    // Arrange
    let deps = build_admit_local_discovery_settings_deps(
        AdmitLocalDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_local_discovery_settings_params(
        AdmitLocalDiscoverySettingsParamsOverrides::default(),
    );
    let payload =
        build_valid_local_discovery_settings_json(LocalDiscoverySettingsJsonOverrides::default());
    let prod_fn: AdmitLocalDiscoverySettingsFn = admit_local_discovery_settings;
    let mock_fn: AdmitLocalDiscoverySettingsFn = mock_admit_local_discovery_settings;

    // Act
    let defaults = LocalDiscoverySettings::defaults();
    let mock_result = mock_fn(&deps, params, payload.clone());
    let prod_result = prod_fn(&deps, params, payload);

    // Assert
    assert_eq!(defaults.member_identifier(), DiscoveryIdentifier::Local);
    assert_eq!(
        defaults.schema_version(),
        LocalDiscoverySettingsSchemaVersion::V1
    );
    assert_eq!(
        defaults.interface_scope(),
        LocalInterfaceScope::PrivateLanInterfaces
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
/// Contract: every LocalDiscoverySettingsRefusal variant is Send + Sync + 'static, formats a non-empty diagnostic via Display, and returns None from std::error::Error::source.
/// Arrange: one representative instance of each of the 13 LocalDiscoverySettingsRefusal variants.
/// Act: verify Send + Sync + 'static bounds, format each via Display, and query Error::source().
/// Assert: every variant produces a non-empty Display string and returns None from source().
#[test]
fn settings_refusal_variants_display_non_empty_and_return_no_source() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<LocalDiscoverySettingsRefusal>();

    let variants = [
        LocalDiscoverySettingsRefusal::DocumentExceedsSizeLimit {
            actual_bytes: 5_000,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        },
        LocalDiscoverySettingsRefusal::DocumentNotObject,
        LocalDiscoverySettingsRefusal::TooManyDocumentKeys {
            actual_keys: 20,
            max_keys: MAX_SETTINGS_DOCUMENT_KEYS,
        },
        LocalDiscoverySettingsRefusal::UnknownSettingKey {
            key: "extra_key".to_owned(),
        },
        LocalDiscoverySettingsRefusal::InvalidFieldType {
            field: LocalDiscoverySettingField::CallDeadlineMillis,
        },
        LocalDiscoverySettingsRefusal::UnsupportedSchemaVersion {
            version: "v9".to_owned(),
        },
        LocalDiscoverySettingsRefusal::UnknownInterfaceScope {
            scope: "public_wan".to_owned(),
        },
        LocalDiscoverySettingsRefusal::MaxCandidatesPerQueryOutOfBounds {
            actual: 0,
            min: MIN_CANDIDATES_PER_SOURCE_LIMIT,
            max: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        },
        LocalDiscoverySettingsRefusal::CallDeadlineOutOfBounds {
            actual_millis: 50,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        LocalDiscoverySettingsRefusal::RetryInitialBackoffOutOfBounds {
            actual_millis: 10,
            min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        },
        LocalDiscoverySettingsRefusal::RetryBackoffCeilingOutOfBounds {
            actual_millis: 99,
            min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        },
        LocalDiscoverySettingsRefusal::BackoffCeilingBelowInitialDelay {
            initial_millis: 500,
            ceiling_millis: 400,
        },
        LocalDiscoverySettingsRefusal::MaxRetryAttemptsOutOfBounds {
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
