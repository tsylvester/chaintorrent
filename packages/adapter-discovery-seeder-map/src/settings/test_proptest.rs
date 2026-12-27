//! Persisted regression fixture replay and seeded `proptest` property tests for `admit_seeder_map_discovery_settings` (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).

use discovery_port::declaration::DiscoveryIdentifier;
use proptest::prelude::*;
use proptest::test_runner::{Config, FileFailurePersistence};
use serde_json::Value;

use super::{
    AdmitSeederMapDiscoverySettingsDepsOverrides, AdmitSeederMapDiscoverySettingsParamsOverrides,
    admit_seeder_map_discovery_settings, arb_malformed_seeder_map_discovery_settings_json,
    arb_valid_seeder_map_discovery_settings_json, build_admit_seeder_map_discovery_settings_deps,
    build_admit_seeder_map_discovery_settings_params,
    seeder_map_discovery_settings_regression_cases,
};

/// Covers: XA-01, SW-02@v3, BS16@v2, BS20@v2, XA-10@v3, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE, BRANCH-ADMIT-SETTINGS-NOT-OBJECT, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-SETTINGS-UNKNOWN-SETTLEMENT-TIER, BRANCH-ADMIT-SETTINGS-DEPLOYMENT-LOCATOR-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL
/// Contract: every persisted regression fixture in seeder_map_discovery_settings_regression_cases() parses as JSON and is refused by admit_seeder_map_discovery_settings.
/// Arrange: the complete persisted regression fixture list and default deps/params.
/// Act: deserialize each fixture's raw_json_bytes and call admit_seeder_map_discovery_settings.
/// Assert: every fixture is valid JSON and returns Err(_).
#[test]
fn persisted_regression_cases_are_refused() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let cases = seeder_map_discovery_settings_regression_cases();

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|case| {
            let parsed = serde_json::from_slice::<Value>(&case.raw_json_bytes);
            (
                case.name,
                parsed.map(|doc| admit_seeder_map_discovery_settings(&deps, params, doc)),
            )
        })
        .collect();

    // Assert
    assert!(!outcomes.is_empty());
    for (case_name, parsed_outcome) in outcomes {
        match parsed_outcome {
            Ok(admit_result) => {
                assert!(
                    admit_result.is_err(),
                    "regression case {case_name} must be refused"
                );
            }
            Err(parse_err) => {
                assert!(
                    parse_err.to_string().is_empty(),
                    "regression case {case_name} must be valid JSON: {parse_err}"
                );
            }
        }
    }
} // persisted_regression_cases_are_refused

/// Covers: XA-01, SW-02@v3, BS16@v2, BS20@v2, XA-10@v3, BRANCH-ADMIT-SETTINGS-ADMITTED
/// Contract: every document emitted by arb_valid_seeder_map_discovery_settings_json is admitted by admit_seeder_map_discovery_settings with invariants preserved.
/// Arrange: deterministic proptest runner configured with SourceParallel persistence and arb_valid_seeder_map_discovery_settings_json.
/// Act: run admit_seeder_map_discovery_settings across 64 generated valid JSON documents.
/// Assert: every document returns Ok(settings) with member_identifier SeederMap and ceiling >= initial backoff.
#[test]
fn proptest_valid_settings_documents_are_admitted() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let config = Config {
        cases: 64,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);

    // Act
    let run_result = runner.run(&arb_valid_seeder_map_discovery_settings_json(), |doc| {
        let outcome = admit_seeder_map_discovery_settings(&deps, params, doc);
        match outcome {
            Ok(settings) => {
                prop_assert_eq!(settings.member_identifier(), DiscoveryIdentifier::SeederMap);
                prop_assert!(
                    settings.retry_backoff_ceiling_millis()
                        >= settings.retry_initial_backoff_millis()
                );
                Ok(())
            }
            Err(err) => Err(TestCaseError::fail(format!(
                "valid settings document was refused: {err}"
            ))),
        }
    });

    // Assert
    assert!(run_result.is_ok(), "proptest failed: {run_result:?}");
} // proptest_valid_settings_documents_are_admitted

/// Covers: XA-01, SW-02@v3, BS16@v2, BS20@v2, XA-10@v3, BRANCH-ADMIT-SETTINGS-DOCUMENT-TOO-LARGE, BRANCH-ADMIT-SETTINGS-NOT-OBJECT, BRANCH-ADMIT-SETTINGS-TOO-MANY-KEYS, BRANCH-ADMIT-SETTINGS-UNKNOWN-KEY, BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE, BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-VERSION, BRANCH-ADMIT-SETTINGS-UNKNOWN-SETTLEMENT-TIER, BRANCH-ADMIT-SETTINGS-DEPLOYMENT-LOCATOR-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-CANDIDATE-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-DEADLINE-OR-BACKOFF-OUT-OF-BOUNDS, BRANCH-ADMIT-SETTINGS-BACKOFF-CEILING-BELOW-INITIAL
/// Contract: every document emitted by arb_malformed_seeder_map_discovery_settings_json is refused by admit_seeder_map_discovery_settings.
/// Arrange: deterministic proptest runner configured with SourceParallel persistence and arb_malformed_seeder_map_discovery_settings_json.
/// Act: run admit_seeder_map_discovery_settings across 64 generated malformed JSON documents.
/// Assert: every document returns Err(_).
#[test]
fn proptest_malformed_settings_documents_are_refused() {
    // Arrange
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    let config = Config {
        cases: 64,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);

    // Act
    let run_result = runner.run(&arb_malformed_seeder_map_discovery_settings_json(), |doc| {
        let outcome = admit_seeder_map_discovery_settings(&deps, params, doc);
        prop_assert!(outcome.is_err());
        Ok(())
    });

    // Assert
    assert!(run_result.is_ok(), "proptest failed: {run_result:?}");
} // proptest_malformed_settings_documents_are_refused
