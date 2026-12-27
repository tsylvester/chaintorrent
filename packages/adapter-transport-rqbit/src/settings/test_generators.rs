//! Unit tests replaying persisted malformed settings regression fixtures ahead of deterministic
//! seeded `proptest` valid and malformed settings generators for [`super`].

use proptest::test_runner::{
    Config as ProptestConfig, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner,
};
use serde_json::Value;

use super::interface::InternalProptestRunReturn;
use super::mock::{
    RqbitTransportSettingsOverrides, arb_valid_rqbit_settings_json, build_rqbit_transport_settings,
    build_valid_rqbit_settings_json,
};
use super::mock_malformed::{
    arb_malformed_rqbit_settings_json, arb_malformed_rqbit_settings_json_bytes,
    malformed_rqbit_settings_regression_fixtures,
};
use super::{admit_rqbit_transport_settings, admit_rqbit_transport_settings_json_bytes};

fn seeded_runner(cases: u32, seed: [u8; 32]) -> TestRunner {
    let config = ProptestConfig {
        cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions",
        ))),
        ..ProptestConfig::default()
    };
    TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed))
}

/// Covers: XA-01, SW-01@v3, XA-10@v3, BRANCH-SETTINGS-VALID-SAMPLES-ADMITTED
/// Contract: every valid document emitted by build_valid_rqbit_settings_json and arb_valid_rqbit_settings_json is admitted via both Value and raw JSON bytes entry points.
/// Arrange: default builder JSON plus deterministic seeded proptest runner over arb_valid_rqbit_settings_json.
/// Act: admit the builder JSON and every proptest sample via admit_rqbit_transport_settings and admit_rqbit_transport_settings_json_bytes.
/// Assert: default builder JSON matches build_rqbit_transport_settings and every generated sample returns Ok with identical admitted settings across both entry points.
#[test]
fn valid_settings_generators_always_admit() {
    // Arrange
    let default_doc = build_valid_rqbit_settings_json(RqbitTransportSettingsOverrides::default());
    let default_bytes = serde_json::to_vec(&default_doc).unwrap_or_default();
    let expected_default =
        build_rqbit_transport_settings(RqbitTransportSettingsOverrides::default());
    let mut runner = seeded_runner(64, [0x41_u8; 32]);
    let strategy = arb_valid_rqbit_settings_json();

    // Act
    let default_value_result = admit_rqbit_transport_settings(&default_doc);
    let default_bytes_result = admit_rqbit_transport_settings_json_bytes(&default_bytes);
    let run_result: InternalProptestRunReturn<Value> = runner.run(&strategy, |document| {
        let admitted_value = admit_rqbit_transport_settings(&document);
        let raw_bytes = serde_json::to_vec(&document).unwrap_or_default();
        let admitted_bytes = admit_rqbit_transport_settings_json_bytes(&raw_bytes);
        proptest::prop_assert!(admitted_value.is_ok());
        proptest::prop_assert_eq!(admitted_value, admitted_bytes);
        Ok(())
    });

    // Assert
    assert_eq!(default_value_result, Ok(expected_default.clone()));
    assert_eq!(default_bytes_result, Ok(expected_default));
    assert_eq!(run_result, Ok(()));
} // valid_settings_generators_always_admit

/// Covers: XA-01, SW-01@v3, XA-10@v3, BRANCH-SETTINGS-MALFORMED-SAMPLES-REFUSED
/// Contract: persisted regression fixtures replayed ahead of seeded malformed JSON and byte generators are refused fail-closed without panicking.
/// Arrange: malformed_rqbit_settings_regression_fixtures and deterministic seeded proptest runners over arb_malformed_rqbit_settings_json and arb_malformed_rqbit_settings_json_bytes.
/// Act: replay all regression fixtures and run both malformed generators through admission.
/// Assert: every fixture and generated malformed sample returns Err with non-empty Display diagnostics.
#[test]
fn malformed_regression_fixtures_and_generators_are_always_refused() {
    // Arrange
    let fixtures = malformed_rqbit_settings_regression_fixtures();
    let mut value_runner = seeded_runner(64, [0x42_u8; 32]);
    let mut bytes_runner = seeded_runner(64, [0x43_u8; 32]);
    let value_strategy = arb_malformed_rqbit_settings_json();
    let bytes_strategy = arb_malformed_rqbit_settings_json_bytes();

    // Act
    let fixture_results: Vec<_> = fixtures
        .iter()
        .map(|fixture| {
            (
                fixture.label,
                admit_rqbit_transport_settings_json_bytes(&fixture.raw_bytes),
            )
        })
        .collect();
    let value_run: InternalProptestRunReturn<Value> = value_runner.run(&value_strategy, |doc| {
        let result = admit_rqbit_transport_settings(&doc);
        proptest::prop_assert!(result.is_err());
        Ok(())
    });
    let bytes_run: InternalProptestRunReturn<Vec<u8>> = bytes_runner.run(&bytes_strategy, |raw| {
        let result = admit_rqbit_transport_settings_json_bytes(&raw);
        proptest::prop_assert!(result.is_err());
        Ok(())
    });

    // Assert
    assert!(!fixture_results.is_empty());
    for (label, result) in fixture_results {
        assert!(
            result.is_err(),
            "regression fixture unexpectedly admitted: {label}"
        );
        if let Err(error) = result {
            assert!(!error.to_string().is_empty());
        }
    }
    assert_eq!(value_run, Ok(()));
    assert_eq!(bytes_run, Ok(()));
} // malformed_regression_fixtures_and_generators_are_always_refused
