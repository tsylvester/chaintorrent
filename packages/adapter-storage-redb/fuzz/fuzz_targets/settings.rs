//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_storage_redb::settings` public and `test-support` boundary intakes (`admit_redb_storage_settings` and `RedbStorageSettingKey::try_from_name`), seeded from `build_redb_storage_settings_fuzz_seed_corpus` (built over `arb_valid_redb_storage_settings_json`, `arb_malformed_redb_storage_settings_json`, and persisted `RedbStorageSettingsRegressionCase` fixtures).
//!
//! Configuration: `-max_len=24576 -max_total_time=60 -runs=100000`, cadence: per settings-admission change and milestone verification (bounded per-input length and run/duration budget; reduced failing inputs are persisted as `RedbStorageSettingsRegressionCase` fixtures in `src/settings/mock.rs` and replayed by unit tests).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_storage_redb::settings::{
    AdmitRedbStorageSettingsDepsOverrides, AdmitRedbStorageSettingsParamsOverrides,
    MAX_DATABASE_PATH_BYTES, MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS,
    MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS, RedbStorageSettingKey,
    RedbStorageSettingsError, RedbStorageSettingsFuzzSeedCorpus, admit_redb_storage_settings,
    build_admit_redb_storage_settings_deps, build_admit_redb_storage_settings_params,
    build_redb_storage_settings_fuzz_seed_corpus,
};
use libfuzzer_sys::fuzz_target;
use storage_port::declaration::{StorageDeclarationError, StorageIdentifier};

const MAX_FUZZ_INPUT_BYTES: usize = 24_576;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &RedbStorageSettingsError) {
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

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_redb_storage_settings_deps(
            AdmitRedbStorageSettingsDepsOverrides::default(),
        );
        let params = build_admit_redb_storage_settings_params(
            AdmitRedbStorageSettingsParamsOverrides::default(),
        );
        let corpus: RedbStorageSettingsFuzzSeedCorpus =
            build_redb_storage_settings_fuzz_seed_corpus();
        for entry in corpus {
            let document = serde_json::from_slice::<serde_json::Value>(&entry.raw_bytes)
                .expect("seeded settings corpus entry is valid JSON");
            let result = admit_redb_storage_settings(&deps, params, document);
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
    let by_method = RedbStorageSettingKey::try_from_name(text);
    let by_trait = RedbStorageSettingKey::try_from(text);
    assert_eq!(by_method, by_trait);
    match by_method {
        Ok(key) => {
            assert_eq!(key.name(), text);
        }
        Err(refusal) => {
            assert_eq!(
                refusal,
                RedbStorageSettingsError::UnknownSettingKey {
                    key: text.to_owned(),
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
    let deps = build_admit_redb_storage_settings_deps(
        AdmitRedbStorageSettingsDepsOverrides::default(),
    );
    let params = build_admit_redb_storage_settings_params(
        AdmitRedbStorageSettingsParamsOverrides::default(),
    );

    match admit_redb_storage_settings(&deps, params, document) {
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
