//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_cipher_aes_256_ctr::settings`
//! exercising only the public and `test-support` surface (`admit_settings` and
//! `AdmitSettingsPayload::try_from`) over bounded untrusted JSON inputs, seeded from
//! `arb_malformed_settings_document` and replaying `SETTINGS_REGRESSION_CASES` (`CR-01`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input byte length
//! matching `MAX_FUZZ_INPUT_BYTES` and explicit run/duration ceiling; reduced failing inputs are
//! persisted as `SettingsRegressionCase` fixtures in `SETTINGS_REGRESSION_CASES` and replayed by
//! `src/settings/test.rs`).

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Once;

use cipher_port::declaration::CipherIdentifier;
use concrete_cipher_aes_256_ctr::settings::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, AdmitSettingsPayload,
    Aes256CtrSettingsRefusal, SETTINGS_REGRESSION_CASES, SettingsRegressionCaseOverrides,
    UnexpectedJsonValueKind, admit_settings, arb_malformed_settings_document,
    build_admit_settings_deps, build_admit_settings_params, build_empty_settings_document,
    build_settings_regression_case,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CORPUS_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA2_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_settings_document(document: serde_json::Value) {
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());

    let expected_error = match &document {
        serde_json::Value::Null => Some(Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Null,
        }),
        serde_json::Value::Bool(_) => Some(Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Boolean,
        }),
        serde_json::Value::Number(_) => Some(Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Number,
        }),
        serde_json::Value::String(_) => Some(Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Text,
        }),
        serde_json::Value::Array(_) => Some(Aes256CtrSettingsRefusal::NonObjectDocument {
            member: CipherIdentifier::Aes256Ctr,
            actual_kind: UnexpectedJsonValueKind::Array,
        }),
        serde_json::Value::Object(entries) if entries.is_empty() => None,
        serde_json::Value::Object(entries) => {
            let unexpected_keys: BTreeSet<String> = entries.keys().cloned().collect();
            Some(Aes256CtrSettingsRefusal::UnexpectedKeys {
                member: CipherIdentifier::Aes256Ctr,
                unexpected_keys,
            })
        }
    };

    let payload_outcome = AdmitSettingsPayload::try_from(document.clone());
    let admit_outcome = admit_settings(&deps, params, document);
    match (expected_error, payload_outcome, admit_outcome) {
        (None, Ok(AdmitSettingsPayload {}), Ok(admitted)) => {
            assert_eq!(admitted.settings.member(), CipherIdentifier::Aes256Ctr);
        }
        (Some(expected), Err(payload_err), Err(admit_err)) => {
            assert_eq!(payload_err, expected);
            assert_eq!(admit_err, expected);
            assert_eq!(admit_err.member(), CipherIdentifier::Aes256Ctr);
            let rendered = admit_err.to_string();
            assert!(rendered.contains(CipherIdentifier::Aes256Ctr.name()));
        }
        (None, _, _) | (Some(_), _, _) => {
            unreachable!("admit_settings and AdmitSettingsPayload::try_from must match zero-setting contract");
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CORPUS_CHECK.call_once(|| {
        verify_settings_document(build_empty_settings_document());
        let default_case =
            build_settings_regression_case(SettingsRegressionCaseOverrides::default());
        for regression in SETTINGS_REGRESSION_CASES
            .iter()
            .copied()
            .chain(std::iter::once(default_case))
        {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(regression.raw_json) {
                assert!(
                    !matches!(&parsed, serde_json::Value::Object(entries) if entries.is_empty())
                );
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
    let strategy = arb_malformed_settings_document();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(entries) if entries.is_empty()));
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
