//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_chain_forms_pq::settings` exercising `admit_pq_chain_forms_settings` over untrusted JSON bytes through the public and `test-support` surface alone, seeded from `arb_malformed_pq_chain_forms_settings_document` and `persisted_pq_chain_forms_settings_regression_cases` (`CR-09`, `LC-13`, `LC04`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length of `4_096` bytes and explicit run/time ceiling; any reduced failing input is persisted as a `PqChainFormsSettingsRegressionCase` fixture replayed by `src/settings/test.rs`).

#![no_main]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Once;

use chain_forms_port::declaration::ChainFormsIdentifier;
use concrete_chain_forms_pq::settings::{
    AdmitPqChainFormsSettingsDepsOverrides, AdmitPqChainFormsSettingsParamsOverrides,
    AdmitPqChainFormsSettingsSuccessReturn, MAX_REPORTED_UNEXPECTED_KEYS,
    PqChainFormsSettingsConfigurationRefusal, PqChainFormsSettingsOverrides, SettingsJsonValueKind,
    admit_pq_chain_forms_settings, arb_malformed_pq_chain_forms_settings_document,
    build_admit_pq_chain_forms_settings_deps, build_admit_pq_chain_forms_settings_params,
    build_pq_chain_forms_settings, persisted_pq_chain_forms_settings_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x50_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_settings_value(member_identifier: ChainFormsIdentifier, value: serde_json::Value) {
    let deps =
        build_admit_pq_chain_forms_settings_deps(AdmitPqChainFormsSettingsDepsOverrides::default());
    let params =
        build_admit_pq_chain_forms_settings_params(AdmitPqChainFormsSettingsParamsOverrides {
            member_identifier: Some(member_identifier),
        });

    let expected_outcome = match member_identifier {
        ChainFormsIdentifier::Evm => Err(
            PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
                expected_member: ChainFormsIdentifier::Pq,
                actual_member: ChainFormsIdentifier::Evm,
            },
        ),
        ChainFormsIdentifier::Pq => match &value {
            serde_json::Value::Null => Err(
                PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: SettingsJsonValueKind::Null,
                },
            ),
            serde_json::Value::Bool(_) => Err(
                PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: SettingsJsonValueKind::Boolean,
                },
            ),
            serde_json::Value::Number(_) => Err(
                PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: SettingsJsonValueKind::Number,
                },
            ),
            serde_json::Value::String(_) => Err(
                PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: SettingsJsonValueKind::Text,
                },
            ),
            serde_json::Value::Array(_) => Err(
                PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: SettingsJsonValueKind::Array,
                },
            ),
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    Ok(AdmitPqChainFormsSettingsSuccessReturn {
                        settings: build_pq_chain_forms_settings(
                            PqChainFormsSettingsOverrides::default(),
                        ),
                    })
                } else {
                    let total_unexpected_keys = map.len();
                    let unexpected_keys: Vec<String> = map
                        .keys()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .take(MAX_REPORTED_UNEXPECTED_KEYS)
                        .collect();
                    Err(
                        PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                            member_identifier: ChainFormsIdentifier::Pq,
                            unexpected_keys,
                            total_unexpected_keys,
                        },
                    )
                }
            }
        },
    };

    let outcome = admit_pq_chain_forms_settings(&deps, params, value);
    assert_eq!(outcome, expected_outcome);
    match outcome {
        Ok(admitted) => {
            assert_eq!(
                admitted.settings.member_identifier(),
                ChainFormsIdentifier::Pq,
            );
        }
        Err(refusal) => {
            assert!(refusal.source().is_none());
            let _rendered = refusal.to_string();
            match &refusal {
                PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
                    expected_member,
                    ..
                } => {
                    assert_eq!(*expected_member, ChainFormsIdentifier::Pq);
                }
                PqChainFormsSettingsConfigurationRefusal::NonObjectDocument { actual_kind } => {
                    assert_ne!(*actual_kind, SettingsJsonValueKind::Object);
                }
                PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                    member_identifier,
                    unexpected_keys,
                    total_unexpected_keys,
                } => {
                    assert_eq!(*member_identifier, ChainFormsIdentifier::Pq);
                    assert!(unexpected_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS);
                    assert!(*total_unexpected_keys >= unexpected_keys.len());
                    assert!(unexpected_keys.windows(2).all(|pair| pair[0] < pair[1]));
                }
            }
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        for case in persisted_pq_chain_forms_settings_regression_cases() {
            let parsed = serde_json::from_slice::<serde_json::Value>(&case.raw_json_bytes);
            assert!(parsed.is_ok());
            if let Ok(payload) = parsed {
                verify_settings_value(case.member_identifier, payload);
            }
        }
    });
}

fn exercise_seeded_malformed_settings(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let strategy = arb_malformed_pq_chain_forms_settings_document();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(map) if map.is_empty()));
        verify_settings_value(ChainFormsIdentifier::Pq, malformed);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_SETTINGS_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_settings(&seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_value(ChainFormsIdentifier::Pq, parsed.clone());
        verify_settings_value(ChainFormsIdentifier::Evm, parsed);
    }
});
