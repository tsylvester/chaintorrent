//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_hashing_blake3_bao::settings`
//! exercising `admit_blake3_bao_settings` over raw untrusted JSON bytes bounded by
//! `MAX_SETTINGS_FUZZ_INPUT_BYTES` through the public and `test-support` surface alone, seeded
//! from `arb_malformed_blake3_bao_settings_document` and
//! `build_valid_blake3_bao_settings_document` (`CR-02`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input byte length
//! matching `MAX_SETTINGS_FUZZ_INPUT_BYTES` and explicit run/duration ceiling; reduced failing
//! inputs are persisted as regression fixtures replayed by `src/settings/test.rs`).

#![no_main]

use std::collections::BTreeSet;
use std::sync::Once;

use concrete_hashing_blake3_bao::settings::{
    AdmitBlake3BaoSettingsDepsOverrides, AdmitBlake3BaoSettingsParamsOverrides,
    Blake3BaoSettingsError, Blake3BaoSettingsJsonKind, MAX_SETTINGS_FUZZ_INPUT_BYTES,
    MAX_UNEXPECTED_KEY_NAME_BYTES, MAX_UNEXPECTED_KEY_NAMES_REPORTED, admit_blake3_bao_settings,
    arb_malformed_blake3_bao_settings_document, build_admit_blake3_bao_settings_deps,
    build_admit_blake3_bao_settings_params, build_valid_blake3_bao_settings_document,
};
use hashing_port::declaration::HashingIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static VALID_SEED_CHECK: Once = Once::new();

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
    if key.len() <= MAX_UNEXPECTED_KEY_NAME_BYTES {
        return key.to_owned();
    }
    let boundary = key.floor_char_boundary(MAX_UNEXPECTED_KEY_NAME_BYTES);
    key.get(..boundary).unwrap_or("").to_owned()
}

fn verify_settings_document(document: serde_json::Value) {
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());

    let expected_error = match &document {
        serde_json::Value::Null => Some(Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Null,
        }),
        serde_json::Value::Bool(_) => Some(Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Bool,
        }),
        serde_json::Value::Number(_) => Some(Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Number,
        }),
        serde_json::Value::String(_) => Some(Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::String,
        }),
        serde_json::Value::Array(_) => Some(Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Array,
        }),
        serde_json::Value::Object(map) if map.is_empty() => None,
        serde_json::Value::Object(map) => {
            let sorted_all: BTreeSet<String> = map.keys().cloned().collect();
            let reported_unexpected_keys: BTreeSet<String> = sorted_all
                .into_iter()
                .take(MAX_UNEXPECTED_KEY_NAMES_REPORTED)
                .map(|key| truncate_key_utf8(&key))
                .collect();
            Some(Blake3BaoSettingsError::UnexpectedSettingsKeys {
                member_identifier: HashingIdentifier::Blake3Bao,
                total_unexpected_key_count: map.len(),
                reported_unexpected_keys,
            })
        }
    };

    let outcome = admit_blake3_bao_settings(&deps, params, document);
    match (expected_error, outcome) {
        (None, Ok(admitted)) => {
            assert_eq!(
                admitted.settings.member_identifier(),
                HashingIdentifier::Blake3Bao
            );
        }
        (Some(expected), Err(actual)) => {
            assert_eq!(actual, expected);
            assert_eq!(actual.member_identifier(), HashingIdentifier::Blake3Bao);
            let _rendered = actual.to_string();
            if let Blake3BaoSettingsError::UnexpectedSettingsKeys {
                reported_unexpected_keys,
                ..
            } = &actual
            {
                assert!(reported_unexpected_keys.len() <= MAX_UNEXPECTED_KEY_NAMES_REPORTED);
                for key in reported_unexpected_keys {
                    assert!(key.len() <= MAX_UNEXPECTED_KEY_NAME_BYTES);
                }
            }
        }
        (None, Err(_)) | (Some(_), Ok(_)) => {
            unreachable!("admit_blake3_bao_settings outcome must match zero-setting contract");
        }
    }
}

fn verify_valid_seed_once() {
    VALID_SEED_CHECK.call_once(|| {
        let valid_doc = build_valid_blake3_bao_settings_document();
        verify_settings_document(valid_doc);
    });
}

fn exercise_seeded_malformed_document(seed: [u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let strategy = arb_malformed_blake3_bao_settings_document();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(map) if map.is_empty()));
        verify_settings_document(malformed);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_valid_seed_once();
    let bounded = data.get(..MAX_SETTINGS_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_document(seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_document(parsed);
    }
});
