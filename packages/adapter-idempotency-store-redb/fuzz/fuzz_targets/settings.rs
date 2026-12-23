//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_idempotency_store_redb::settings` public and `test-support` boundary intakes (`admit_redb_idempotency_store_settings` and `RedbSettingKey::try_from_name`), seeded from `build_redb_settings_fuzz_seed_corpus` (built over `arb_valid_redb_settings_json_document`, `arb_malformed_redb_settings_json_document`, and persisted regression fixtures).
//!
//! Configuration: `-max_len=8192 -max_total_time=60 -runs=100000`, cadence: per settings-admission change and milestone verification (bounded per-input length and run/duration budget; reduced failing cases are persisted as unit-test regression fixtures in `src/settings/mock_corpus.rs`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_idempotency_store_redb::settings::{
    AdmitRedbIdempotencyStoreSettingsDepsOverrides,
    AdmitRedbIdempotencyStoreSettingsParamsOverrides, MAX_CALL_DEADLINE_MILLIS,
    MIN_CALL_DEADLINE_MILLIS, MIN_SCAN_BATCH_RECORDS, RedbSettingKey, RedbSettingsAdmissionError,
    RedbSettingsFuzzSeedCorpus, admit_redb_idempotency_store_settings,
    build_admit_redb_idempotency_store_settings_deps,
    build_admit_redb_idempotency_store_settings_params, build_redb_settings_fuzz_seed_corpus,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, MAX_SCAN_BATCH_RECORDS,
};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT_BYTES: usize = 8_192;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &RedbSettingsAdmissionError) {
    assert!(!error.to_string().is_empty());
    match error {
        RedbSettingsAdmissionError::Declaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<IdempotencyStoreDeclarationError>());
            assert_eq!(recovered, Some(expected));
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
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_redb_idempotency_store_settings_deps(
            AdmitRedbIdempotencyStoreSettingsDepsOverrides::default(),
        );
        let params = build_admit_redb_idempotency_store_settings_params(
            AdmitRedbIdempotencyStoreSettingsParamsOverrides::default(),
        );
        let corpus: RedbSettingsFuzzSeedCorpus = build_redb_settings_fuzz_seed_corpus();
        for entry in corpus {
            let document = serde_json::from_slice::<serde_json::Value>(&entry.raw_bytes)
                .expect("seeded settings corpus entry is valid JSON");
            let result = admit_redb_idempotency_store_settings(&deps, params, document);
            assert_eq!(
                result.is_ok(),
                entry.expected_valid,
                "seeded corpus validity mismatch for {}",
                entry.label
            );
            if let Err(refusal) = result {
                assert_error_invariants(&refusal);
            }
        }
    });
}

fn exercise_setting_key_boundary(raw: &[u8]) {
    let Ok(text) = std::str::from_utf8(raw) else {
        return;
    };
    let by_method = RedbSettingKey::try_from_name(text);
    let by_trait = RedbSettingKey::try_from(text);
    assert_eq!(by_method, by_trait);
    match by_method {
        Ok(key) => {
            assert_eq!(key.name(), text);
        }
        Err(refusal) => {
            assert_eq!(
                refusal,
                RedbSettingsAdmissionError::UnknownSettingKey {
                    unrecognized_key: text.to_owned(),
                }
            );
            assert_error_invariants(&refusal);
        }
    }
}

fn exercise_json_settings_admission(raw_json: &[u8]) {
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(raw_json) else {
        return;
    };
    let deps = build_admit_redb_idempotency_store_settings_deps(
        AdmitRedbIdempotencyStoreSettingsDepsOverrides::default(),
    );
    let params = build_admit_redb_idempotency_store_settings_params(
        AdmitRedbIdempotencyStoreSettingsParamsOverrides::default(),
    );

    match admit_redb_idempotency_store_settings(&deps, params, document) {
        Ok(settings) => {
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
        }
        Err(refusal) => {
            assert_error_invariants(&refusal);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_setting_key_boundary(bounded);
    exercise_json_settings_admission(bounded);
});
