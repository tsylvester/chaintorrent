//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_signature_p256::settings`
//! exercising only the public and `test-support` surface over bounded untrusted JSON inputs
//! routed to `admit_p256_settings`, seeded from `arb_malformed_p256_settings`, and replaying
//! `P256_SETTINGS_FUZZ_REGRESSION_CORPUS` (`CR-03`, `LC08`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input byte length
//! matching `MAX_FUZZ_INPUT_BYTES` and explicit run/duration ceiling; reduced failing inputs are
//! persisted as `P256SettingsFuzzRegressionCase` fixtures in `P256_SETTINGS_FUZZ_REGRESSION_CORPUS`
//! and replayed by `src/settings/test.rs`).

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Once;

use concrete_signature_p256::settings::{
    AdmitP256SettingsDepsOverrides, AdmitP256SettingsParamsOverrides,
    P256_SETTINGS_FUZZ_REGRESSION_CORPUS, P256NonObjectJsonKind, P256SettingsError,
    P256SettingsFuzzRegressionCaseOverrides, admit_p256_settings, arb_malformed_p256_settings,
    build_admit_p256_settings_deps, build_admit_p256_settings_params,
    build_p256_settings_fuzz_regression_case,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::declaration::SignatureIdentifier;

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CORPUS_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x25_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_settings_document(document: serde_json::Value) {
    let deps = build_admit_p256_settings_deps(AdmitP256SettingsDepsOverrides::default());
    let params = build_admit_p256_settings_params(AdmitP256SettingsParamsOverrides::default());

    let expected_error = match &document {
        serde_json::Value::Null => Some(P256SettingsError::ExpectedEmptyObject {
            actual_kind: P256NonObjectJsonKind::Null,
        }),
        serde_json::Value::Bool(_) => Some(P256SettingsError::ExpectedEmptyObject {
            actual_kind: P256NonObjectJsonKind::Bool,
        }),
        serde_json::Value::Number(_) => Some(P256SettingsError::ExpectedEmptyObject {
            actual_kind: P256NonObjectJsonKind::Number,
        }),
        serde_json::Value::String(_) => Some(P256SettingsError::ExpectedEmptyObject {
            actual_kind: P256NonObjectJsonKind::String,
        }),
        serde_json::Value::Array(_) => Some(P256SettingsError::ExpectedEmptyObject {
            actual_kind: P256NonObjectJsonKind::Array,
        }),
        serde_json::Value::Object(entries) if entries.is_empty() => None,
        serde_json::Value::Object(entries) => {
            let unexpected_keys: BTreeSet<String> = entries.keys().cloned().collect();
            Some(P256SettingsError::UnexpectedConfigurationKeys { unexpected_keys })
        }
    };

    let outcome = admit_p256_settings(&deps, params, document);
    match (expected_error, outcome) {
        (None, Ok(admitted)) => {
            assert_eq!(admitted.member_identifier(), SignatureIdentifier::P256);
        }
        (Some(expected), Err(actual)) => {
            assert_eq!(actual, expected);
            assert_eq!(actual.member_identifier(), SignatureIdentifier::P256);
            let rendered = actual.to_string();
            assert!(rendered.contains(SignatureIdentifier::P256.name()));
        }
        (None, Err(_)) | (Some(_), Ok(_)) => {
            unreachable!("admit_p256_settings outcome must match zero-setting contract");
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CORPUS_CHECK.call_once(|| {
        verify_settings_document(serde_json::Value::Object(serde_json::Map::new()));
        let default_case = build_p256_settings_fuzz_regression_case(
            P256SettingsFuzzRegressionCaseOverrides::default(),
        );
        for regression in P256_SETTINGS_FUZZ_REGRESSION_CORPUS
            .iter()
            .copied()
            .chain(std::iter::once(default_case))
        {
            if let Ok(parsed) =
                serde_json::from_slice::<serde_json::Value>(regression.raw_json_bytes)
            {
                assert!(!matches!(&parsed, serde_json::Value::Object(map) if map.is_empty()));
                verify_settings_document(parsed);
            }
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
    let strategy = arb_malformed_p256_settings();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(map) if map.is_empty()));
        verify_settings_document(malformed);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_document(seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_document(parsed);
    }
});
