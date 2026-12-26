//! Property-based tests and persisted regression-fixture replay for [`super`].

use std::error::Error;

use proptest::test_runner::TestRunner;
use storage_port::declaration::{StorageDeclarationError, StorageIdentifier};

use super::admit_redb_storage_settings;
use super::interface::{
    AdmitRedbStorageSettingsReturn, MAX_DATABASE_PATH_BYTES, MAX_REDB_CACHE_SIZE_BYTES,
    MAX_REDB_CALL_DEADLINE_MILLIS, MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS,
    RedbStorageSettingsError,
};
use super::mock::{
    build_admit_redb_storage_settings_deps, build_admit_redb_storage_settings_params,
    persisted_redb_storage_settings_regression_cases,
};
use super::mock_proptest::{
    arb_malformed_redb_storage_settings_json, arb_valid_redb_storage_settings_json,
    build_redb_storage_settings_fuzz_seed_corpus, settings_proptest_config,
};

fn assert_error_source_contract(error: &RedbStorageSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        RedbStorageSettingsError::StorageDeclaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<StorageDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        RedbStorageSettingsError::DocumentExceedsMaximumBytes { .. }
        | RedbStorageSettingsError::ExpectedJsonObject
        | RedbStorageSettingsError::UnknownSettingKey { .. }
        | RedbStorageSettingsError::MissingRequiredSetting { .. }
        | RedbStorageSettingsError::InvalidSettingType { .. }
        | RedbStorageSettingsError::EmptyScopedStoreRoots
        | RedbStorageSettingsError::ScopedStoreRootsExceedMaximum { .. }
        | RedbStorageSettingsError::DuplicateScopedStoreRoot { .. }
        | RedbStorageSettingsError::InvalidDatabasePath { .. }
        | RedbStorageSettingsError::SettingOutOfBounds { .. } => {
            assert!(error.source().is_none());
        }
    }
}

/// Covers: XA-01, XA-03@v2, ST-02, BRANCH-ADMIT-VALID-WITH-DEFAULTS, BRANCH-ADMIT-VALID-EXPLICIT, BRANCH-DOCUMENT-EXCEEDS-MAX-BYTES, BRANCH-NON-OBJECT-PAYLOAD, BRANCH-UNKNOWN-SETTING-KEY, BRANCH-MISSING-REQUIRED-SETTING, BRANCH-INVALID-SCOPED-STORE-ROOTS, BRANCH-INVALID-DATABASE-PATH, BRANCH-INVALID-CACHE-SIZE, BRANCH-INVALID-CALL-DEADLINE
/// Contract: every persisted RedbStorageSettingsRegressionCase and deterministic fuzz seed corpus entry matches its declared expected_valid outcome and error-source invariants.
/// Arrange: deps, params, persisted_redb_storage_settings_regression_cases(), and build_redb_storage_settings_fuzz_seed_corpus().
/// Act: replay every persisted regression case and fuzz seed entry through admit_redb_storage_settings.
/// Assert: every valid case admits within declared bounds and every malformed case fails with intact Display and Error::source().
#[test]
fn persisted_regression_cases_and_fuzz_seed_corpus_replay_cleanly() {
    // Arrange
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());
    let cases = persisted_redb_storage_settings_regression_cases();
    let corpus = build_redb_storage_settings_fuzz_seed_corpus();

    // Act
    let case_results: Vec<(&'static str, bool, AdmitRedbStorageSettingsReturn)> = cases
        .into_iter()
        .map(|case| {
            (
                case.label,
                case.expected_valid,
                admit_redb_storage_settings(&deps, params, case.payload),
            )
        })
        .collect();
    let corpus_results: Vec<(
        &'static str,
        bool,
        Result<AdmitRedbStorageSettingsReturn, serde_json::Error>,
    )> = corpus
        .into_iter()
        .map(|entry| {
            let outcome = serde_json::from_slice::<serde_json::Value>(&entry.raw_bytes)
                .map(|document| admit_redb_storage_settings(&deps, params, document));
            (entry.label, entry.expected_valid, outcome)
        })
        .collect();

    // Assert
    assert!(!case_results.is_empty());
    for (label, expected_valid, result) in case_results {
        assert_eq!(result.is_ok(), expected_valid, "case={label}");
        match result {
            Ok(outcome) => {
                assert_eq!(outcome.settings.member_id(), StorageIdentifier::Redb);
                assert!(!outcome.settings.scoped_store_roots().is_empty());
                assert!(outcome.settings.database_path().len() <= MAX_DATABASE_PATH_BYTES);
                assert!(
                    (MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES)
                        .contains(&outcome.settings.cache_size_bytes())
                );
                assert!(
                    (MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS)
                        .contains(&outcome.settings.call_deadline_millis())
                );
            }
            Err(refusal) => assert_error_source_contract(&refusal),
        }
    }

    assert!(!corpus_results.is_empty());
    for (label, expected_valid, parsed) in corpus_results {
        assert!(parsed.is_ok(), "corpus entry {label} must be valid JSON");
        if let Ok(result) = parsed {
            assert_eq!(result.is_ok(), expected_valid, "corpus entry={label}");
            if let Err(refusal) = result {
                assert_error_source_contract(&refusal);
            }
        }
    }
} // persisted_regression_cases_and_fuzz_seed_corpus_replay_cleanly

/// Covers: XA-01, XA-03@v2, ST-02, BRANCH-ADMIT-VALID-WITH-DEFAULTS, BRANCH-ADMIT-VALID-EXPLICIT
/// Contract: every document produced by arb_valid_redb_storage_settings_json is admitted by admit_redb_storage_settings with valid bounds and StorageIdentifier::Redb.
/// Arrange: deterministic TestRunner over arb_valid_redb_storage_settings_json.
/// Act: run proptest over valid settings JSON documents.
/// Assert: every generated document is admitted with non-empty roots, bounded path, and in-range cache and call-deadline values.
#[test]
fn proptest_valid_settings_json_always_admits() {
    // Arrange
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());
    let mut runner = TestRunner::new(settings_proptest_config(file!()));

    // Act
    let run_result = runner.run(&arb_valid_redb_storage_settings_json(), |document| {
        let admitted = admit_redb_storage_settings(&deps, params, document);
        match admitted {
            Ok(outcome) => {
                proptest::prop_assert_eq!(outcome.settings.member_id(), StorageIdentifier::Redb);
                proptest::prop_assert!(!outcome.settings.scoped_store_roots().is_empty());
                proptest::prop_assert!(
                    outcome.settings.database_path().len() <= MAX_DATABASE_PATH_BYTES
                );
                proptest::prop_assert!(
                    (MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES)
                        .contains(&outcome.settings.cache_size_bytes())
                );
                proptest::prop_assert!(
                    (MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS)
                        .contains(&outcome.settings.call_deadline_millis())
                );
                Ok(())
            }
            Err(err) => Err(proptest::test_runner::TestCaseError::fail(format!(
                "valid settings JSON was unexpectedly refused: {err}"
            ))),
        }
    });

    // Assert
    assert_eq!(run_result, Ok(()));
} // proptest_valid_settings_json_always_admits

/// Covers: XA-01, XA-03@v2, ST-02, BRANCH-DOCUMENT-EXCEEDS-MAX-BYTES, BRANCH-NON-OBJECT-PAYLOAD, BRANCH-UNKNOWN-SETTING-KEY, BRANCH-MISSING-REQUIRED-SETTING, BRANCH-INVALID-SCOPED-STORE-ROOTS, BRANCH-INVALID-DATABASE-PATH, BRANCH-INVALID-CACHE-SIZE, BRANCH-INVALID-CALL-DEADLINE
/// Contract: every document produced by arb_malformed_redb_storage_settings_json is refused by admit_redb_storage_settings with intact Display and Error::source() invariants.
/// Arrange: deterministic TestRunner over arb_malformed_redb_storage_settings_json.
/// Act: run proptest over malformed settings JSON documents.
/// Assert: every generated malformed document returns Err satisfying assert_error_source_contract.
#[test]
fn proptest_malformed_settings_json_always_refuses() {
    // Arrange
    let deps = build_admit_redb_storage_settings_deps(Default::default());
    let params = build_admit_redb_storage_settings_params(Default::default());
    let mut runner = TestRunner::new(settings_proptest_config(file!()));

    // Act
    let run_result = runner.run(&arb_malformed_redb_storage_settings_json(), |document| {
        let refused = admit_redb_storage_settings(&deps, params, document);
        match refused {
            Ok(outcome) => Err(proptest::test_runner::TestCaseError::fail(format!(
                "malformed settings JSON was unexpectedly admitted: {outcome:?}"
            ))),
            Err(err) => {
                assert_error_source_contract(&err);
                Ok(())
            }
        }
    });

    // Assert
    assert_eq!(run_result, Ok(()));
} // proptest_malformed_settings_json_always_refuses
