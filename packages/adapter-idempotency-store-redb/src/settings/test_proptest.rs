//! Multi-sample `proptest` valid/malformed admission tests and persisted regression-fixture replay for [`super`].

use std::error::Error;

use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, MAX_SCAN_BATCH_RECORDS,
};
use proptest::test_runner::TestRunner;

use super::admit_redb_idempotency_store_settings;
use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MIN_CALL_DEADLINE_MILLIS, MIN_SCAN_BATCH_RECORDS,
    RedbSettingsAdmissionError,
};
use super::mock::{
    build_admit_redb_idempotency_store_settings_deps,
    build_admit_redb_idempotency_store_settings_params,
};
use super::mock_corpus::{
    build_redb_settings_fuzz_seed_corpus, persisted_malformed_redb_settings_regression_documents,
    persisted_valid_redb_settings_regression_documents,
};
use super::mock_proptest::{
    arb_redb_idempotency_store_settings, arb_valid_redb_settings_json_document,
    settings_proptest_config,
};
use super::mock_proptest_malformed::arb_malformed_redb_settings_json_document;

fn assert_refusal_invariants(error: &RedbSettingsAdmissionError, context: &str) {
    assert!(!error.to_string().is_empty(), "{context}");
    match error {
        RedbSettingsAdmissionError::Declaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<IdempotencyStoreDeclarationError>());
            assert_eq!(recovered, Some(expected), "{context}");
        }
        RedbSettingsAdmissionError::DocumentNotObject { .. }
        | RedbSettingsAdmissionError::ObjectKeyCountExceedsMaximum { .. }
        | RedbSettingsAdmissionError::UnknownSettingKey { .. }
        | RedbSettingsAdmissionError::MissingRequiredSetting { .. }
        | RedbSettingsAdmissionError::InvalidFieldType { .. }
        | RedbSettingsAdmissionError::ArrayLengthExceedsMaximum { .. }
        | RedbSettingsAdmissionError::DuplicateTableEntry { .. }
        | RedbSettingsAdmissionError::DuplicateOperationEntry { .. }
        | RedbSettingsAdmissionError::CallDeadlineOutOfBounds { .. }
        | RedbSettingsAdmissionError::ScanBatchOutOfBounds { .. } => {
            assert!(error.source().is_none(), "{context}");
        }
    }
}

/// Covers: XA-03@v2, BRANCH-SETTINGS-TRY-NEW-VALID-AND-ACCESSORS, BRANCH-ADMIT-DEFAULTS-AND-EXPLICIT-SETTINGS-VALID
/// Contract: persisted valid settings regression fixtures replay cleanly before seeded proptest generators, and every sample from arb_redb_idempotency_store_settings and arb_valid_redb_settings_json_document admits cleanly within declared bounds.
/// Arrange: persisted valid regression fixtures plus seeded proptest runners configured with FileFailurePersistence.
/// Act: replay persisted valid fixtures first, then run arb_redb_idempotency_store_settings and arb_valid_redb_settings_json_document.
/// Assert: every settings object and JSON document admits with member_identifier() == Redb and operational bounds inside declared ceilings.
#[test]
fn valid_settings_regressions_and_proptest_strategies_admit_cleanly() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let persisted_valid = persisted_valid_redb_settings_regression_documents();
    let mut runner = TestRunner::new(settings_proptest_config(file!()));

    // Act
    let persisted_results: Vec<_> = persisted_valid
        .into_iter()
        .map(|(label, document)| {
            (
                label,
                admit_redb_idempotency_store_settings(&deps, params, document),
            )
        })
        .collect();
    let settings_run = runner.run(&arb_redb_idempotency_store_settings(), |settings| {
        assert_eq!(
            settings.member_identifier(),
            IdempotencyStoreIdentifier::Redb
        );
        assert!(
            settings
                .plan_params()
                .timing_policy()
                .validate_against_bounds(
                    settings.lease_duration_bounds(),
                    settings.retention_bounds(),
                )
                .is_ok()
        );
        assert!(
            (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
                .contains(&settings.call_deadline_millis())
        );
        assert!(
            (MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS)
                .contains(&settings.max_scan_batch_records())
        );
        Ok(())
    });
    let json_run = runner.run(&arb_valid_redb_settings_json_document(), |document| {
        let admitted = admit_redb_idempotency_store_settings(&deps, params, document);
        assert!(
            admitted.is_ok(),
            "valid generated JSON refused: {admitted:?}"
        );
        if let Ok(settings) = admitted {
            assert_eq!(
                settings.member_identifier(),
                IdempotencyStoreIdentifier::Redb
            );
            assert!(
                (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline_millis())
            );
            assert!(
                (MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS)
                    .contains(&settings.max_scan_batch_records())
            );
        }
        Ok(())
    });

    // Assert
    for (label, admitted) in persisted_results {
        assert!(admitted.is_ok(), "persisted valid fixture failed: {label}");
        if let Ok(settings) = admitted {
            assert_eq!(
                settings.member_identifier(),
                IdempotencyStoreIdentifier::Redb
            );
            assert!(
                (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline_millis())
            );
            assert!(
                (MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS)
                    .contains(&settings.max_scan_batch_records())
            );
        }
    }
    assert!(settings_run.is_ok(), "{settings_run:?}");
    assert!(json_run.is_ok(), "{json_run:?}");
} // valid_settings_regressions_and_proptest_strategies_admit_cleanly

/// Covers: XA-03@v2, BRANCH-ADMIT-DOCUMENT-NOT-OBJECT, BRANCH-ADMIT-OBJECT-KEY-COUNT-EXCEEDS-MAXIMUM@v2, BRANCH-ADMIT-UNKNOWN-SETTING-KEY, BRANCH-ADMIT-MISSING-REQUIRED-SETTING, BRANCH-ADMIT-INVALID-FIELD-TYPE, BRANCH-ADMIT-ARRAY-LENGTH-EXCEEDS-MAXIMUM@v2, BRANCH-ADMIT-DUPLICATE-TABLE-OR-OPERATION, BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED, BRANCH-ADMIT-OPERATIONAL-BOUND-REFUSED@v2
/// Contract: persisted malformed settings regression fixtures replay cleanly before seeded proptest runs, every malformed document from arb_malformed_redb_settings_json_document is refused with typed RedbSettingsAdmissionError, and the fuzz seed corpus matches each entry's expected_valid flag.
/// Arrange: persisted malformed regression fixtures, fuzz seed corpus, and a proptest TestRunner configured with FileFailurePersistence.
/// Act: replay persisted malformed fixtures, run arb_malformed_redb_settings_json_document, and replay build_redb_settings_fuzz_seed_corpus.
/// Assert: every malformed document returns Err with consistent Error::source() and non-empty Display, and every fuzz seed entry matches its expected_valid flag.
#[test]
fn malformed_settings_regressions_proptest_and_fuzz_seed_corpus_fail_closed() {
    // Arrange
    let deps = build_admit_redb_idempotency_store_settings_deps(Default::default());
    let params = build_admit_redb_idempotency_store_settings_params(Default::default());
    let persisted_malformed = persisted_malformed_redb_settings_regression_documents();
    let seed_corpus = build_redb_settings_fuzz_seed_corpus();
    let mut runner = TestRunner::new(settings_proptest_config(file!()));

    // Act
    let persisted_results: Vec<_> = persisted_malformed
        .into_iter()
        .map(|(label, document)| {
            (
                label,
                admit_redb_idempotency_store_settings(&deps, params, document),
            )
        })
        .collect();
    let malformed_run = runner.run(&arb_malformed_redb_settings_json_document(), |document| {
        let refused = admit_redb_idempotency_store_settings(&deps, params, document);
        assert!(refused.is_err(), "malformed generated JSON admitted");
        if let Err(err) = refused {
            assert_refusal_invariants(&err, "proptest malformed sample");
        }
        Ok(())
    });
    let corpus_results: Vec<_> = seed_corpus
        .into_iter()
        .map(|entry| {
            let parsed = serde_json::from_slice::<serde_json::Value>(&entry.raw_bytes)
                .map(|doc| admit_redb_idempotency_store_settings(&deps, params, doc));
            (entry.label, entry.expected_valid, parsed)
        })
        .collect();

    // Assert
    for (label, refused) in persisted_results {
        assert!(
            refused.is_err(),
            "persisted malformed fixture unexpectedly admitted: {label}"
        );
        if let Err(err) = refused {
            assert_refusal_invariants(&err, label);
        }
    }
    assert!(malformed_run.is_ok(), "{malformed_run:?}");
    assert!(!corpus_results.is_empty());
    for (label, expected_valid, parsed) in corpus_results {
        assert!(parsed.is_ok(), "seed entry failed JSON parse: {label}");
        if let Ok(result) = parsed {
            assert_eq!(
                result.is_ok(),
                expected_valid,
                "seed entry validity mismatch: {label}"
            );
        }
    }
} // malformed_settings_regressions_proptest_and_fuzz_seed_corpus_fail_closed
