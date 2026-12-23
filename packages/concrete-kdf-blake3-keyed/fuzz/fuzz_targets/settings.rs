//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_kdf_blake3_keyed::settings`
//! exercising `admit_settings` over raw untrusted JSON bytes bounded to `4_096` bytes through
//! the public and `test-support` surface alone, seeded from `build_malformed_settings_documents`
//! and `malformed_settings_document_strategy` (`CR-05`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input byte length
//! of `4_096` bytes and explicit run/duration ceiling; reduced failing inputs are persisted as
//! regression fixtures replayed by `src/settings/test.rs`).

#![no_main]

use std::collections::BTreeSet;
use std::sync::Once;

use concrete_kdf_blake3_keyed::settings::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, Blake3KeyedSettingsError,
    MAX_REPORTED_KEY_NAME_BYTES, MAX_REPORTED_UNEXPECTED_KEYS, UnexpectedSettingsValueKind,
    admit_settings, build_admit_settings_deps, build_admit_settings_params,
    build_malformed_settings_documents, malformed_settings_document_strategy,
};
use kdf_port::declaration::KdfIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = 4_096;
const REGRESSION_SEED: u64 = 0x00B3_4DF0_5E77_0001_u64;

static SEED_CORPUS_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xB3_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn truncate_key_utf8(key: &str) -> String {
    if key.len() <= MAX_REPORTED_KEY_NAME_BYTES {
        return key.to_owned();
    }
    let boundary = key.floor_char_boundary(MAX_REPORTED_KEY_NAME_BYTES);
    key.get(..boundary).unwrap_or("").to_owned()
}

fn verify_settings_document(document: serde_json::Value) {
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());

    let expected_error = match &document {
        serde_json::Value::Null => Some(Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Null,
        }),
        serde_json::Value::Bool(_) => Some(Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Boolean,
        }),
        serde_json::Value::Number(_) => Some(Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Number,
        }),
        serde_json::Value::String(_) => Some(Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::String,
        }),
        serde_json::Value::Array(_) => Some(Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Array,
        }),
        serde_json::Value::Object(entries) if entries.is_empty() => None,
        serde_json::Value::Object(entries) => {
            let sorted_all: BTreeSet<String> = entries.keys().cloned().collect();
            let reported_keys: BTreeSet<String> = sorted_all
                .into_iter()
                .take(MAX_REPORTED_UNEXPECTED_KEYS)
                .map(|key| truncate_key_utf8(&key))
                .collect();
            Some(Blake3KeyedSettingsError::UnexpectedKeys {
                member: KdfIdentifier::Blake3Keyed,
                unexpected_key_count: entries.len(),
                reported_keys,
            })
        }
    };

    let outcome = admit_settings(&deps, params, document);
    match (expected_error, outcome) {
        (None, Ok(admitted)) => {
            assert_eq!(admitted.settings.member(), KdfIdentifier::Blake3Keyed);
        }
        (Some(expected), Err(actual)) => {
            assert_eq!(actual, expected);
            assert_eq!(actual.member(), KdfIdentifier::Blake3Keyed);
            let _rendered = actual.to_string();
            if let Blake3KeyedSettingsError::UnexpectedKeys { reported_keys, .. } = &actual {
                assert!(reported_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS);
                for key in reported_keys {
                    assert!(key.len() <= MAX_REPORTED_KEY_NAME_BYTES);
                }
            }
        }
        (None, Err(_)) | (Some(_), Ok(_)) => {
            unreachable!("admit_settings outcome must match zero-setting contract");
        }
    }
}

fn verify_seed_corpus_once() {
    SEED_CORPUS_CHECK.call_once(|| {
        verify_settings_document(serde_json::Value::Object(serde_json::Map::new()));
        for malformed in build_malformed_settings_documents(REGRESSION_SEED) {
            assert!(
                !matches!(&malformed, serde_json::Value::Object(entries) if entries.is_empty())
            );
            verify_settings_document(malformed);
        }
    });
}

fn exercise_seeded_malformed_document(seed: [u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let strategy = malformed_settings_document_strategy();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(entries) if entries.is_empty()));
        verify_settings_document(malformed);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_seed_corpus_once();
    let bounded = data.get(..MAX_SETTINGS_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_document(seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_document(parsed);
    }
});
