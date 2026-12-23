//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_chain_forms_evm::settings` exercising `admit_evm_chain_forms_settings` and `run_evm_chain_forms_settings_conformance` over untrusted JSON bytes through the public and `test-support` surface alone, seeded from `malformed_evm_chain_forms_settings_strategy` (`CR-09`, `LC-13`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length of `4_096` bytes and explicit run/duration ceiling; any reduced failing input is persisted as an `EvmChainFormsSettingsRegressionCase` fixture replayed by `src/settings/test.rs`).

#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::Once;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
use concrete_chain_forms_evm::settings::{
    EvmChainFormsSettingsConformanceDepsOverrides, EvmChainFormsSettingsConformanceParamsOverrides,
    EvmChainFormsSettingsConformancePayloadOverrides, EvmChainFormsSettingsDepsOverrides,
    EvmChainFormsSettingsError, EvmChainFormsSettingsParamsOverrides,
    EvmChainFormsSettingsRefusalKind, MAX_REPORTED_KEY_BYTES, MAX_REPORTED_UNEXPECTED_KEYS,
    NonObjectJsonKind, admit_evm_chain_forms_settings,
    build_evm_chain_forms_settings_conformance_deps,
    build_evm_chain_forms_settings_conformance_params,
    build_evm_chain_forms_settings_conformance_payload, build_evm_chain_forms_settings_deps,
    build_evm_chain_forms_settings_params, malformed_evm_chain_forms_settings_strategy,
    run_evm_chain_forms_settings_conformance,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x45_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn truncate_key(key: &str) -> (&str, bool) {
    if key.len() <= MAX_REPORTED_KEY_BYTES {
        return (key, false);
    }
    let boundary = key.floor_char_boundary(MAX_REPORTED_KEY_BYTES);
    (key.get(..boundary).unwrap_or(""), true)
}

fn verify_settings_value(expected_member: ChainFormsIdentifier, value: serde_json::Value) {
    let deps = build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let params = build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides {
        expected_member: Some(expected_member),
    });

    let expected_error = match expected_member {
        ChainFormsIdentifier::Pq => Some(EvmChainFormsSettingsError::MemberMismatch {
            actual: ChainFormsIdentifier::Pq,
        }),
        ChainFormsIdentifier::Evm => match &value {
            serde_json::Value::Null => Some(EvmChainFormsSettingsError::NonObjectDocument {
                actual_kind: NonObjectJsonKind::Null,
            }),
            serde_json::Value::Bool(_) => Some(EvmChainFormsSettingsError::NonObjectDocument {
                actual_kind: NonObjectJsonKind::Bool,
            }),
            serde_json::Value::Number(_) => Some(EvmChainFormsSettingsError::NonObjectDocument {
                actual_kind: NonObjectJsonKind::Number,
            }),
            serde_json::Value::String(_) => Some(EvmChainFormsSettingsError::NonObjectDocument {
                actual_kind: NonObjectJsonKind::String,
            }),
            serde_json::Value::Array(_) => Some(EvmChainFormsSettingsError::NonObjectDocument {
                actual_kind: NonObjectJsonKind::Array,
            }),
            serde_json::Value::Object(map) => match NonZeroUsize::new(map.len()) {
                None => None,
                Some(total_key_count) => {
                    let mut bounded: BTreeMap<String, bool> = BTreeMap::new();
                    for key in map.keys() {
                        let (truncated, was_truncated) = truncate_key(key);
                        if let Some(flag) = bounded.get_mut(truncated) {
                            *flag |= was_truncated;
                        } else if bounded.len() < MAX_REPORTED_UNEXPECTED_KEYS {
                            bounded.insert(truncated.to_owned(), was_truncated);
                        } else if let Some((largest, _)) = bounded.last_key_value()
                            && truncated < largest.as_str()
                        {
                            let _ = bounded.pop_last();
                            bounded.insert(truncated.to_owned(), was_truncated);
                        }
                    }
                    let truncated_key_names = bounded.values().any(|&flag| flag);
                    let reported_keys: BTreeSet<String> = bounded.into_keys().collect();
                    Some(EvmChainFormsSettingsError::UnexpectedKeys {
                        reported_keys,
                        total_key_count,
                        truncated_key_names,
                    })
                }
            },
        },
    };

    let outcome = admit_evm_chain_forms_settings(&deps, params, value);
    match (expected_error, outcome) {
        (None, Ok(admitted)) => {
            assert_eq!(admitted.member_identifier(), ChainFormsIdentifier::Evm);
            assert_eq!(admitted.word_layout(), ChainWordLayout::EvmWords256);
        }
        (Some(expected), Err(actual)) => {
            assert_eq!(actual, expected);
            assert_eq!(actual.expected_member(), ChainFormsIdentifier::Evm);
            let _rendered = actual.to_string();
            match &actual {
                EvmChainFormsSettingsError::MemberMismatch { .. } => {
                    assert_eq!(
                        actual.kind(),
                        EvmChainFormsSettingsRefusalKind::MemberMismatch
                    );
                }
                EvmChainFormsSettingsError::NonObjectDocument { .. } => {
                    assert_eq!(
                        actual.kind(),
                        EvmChainFormsSettingsRefusalKind::NonObjectDocument,
                    );
                }
                EvmChainFormsSettingsError::UnexpectedKeys { reported_keys, .. } => {
                    assert_eq!(
                        actual.kind(),
                        EvmChainFormsSettingsRefusalKind::UnexpectedKeys
                    );
                    assert!(reported_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS);
                    assert!(
                        reported_keys
                            .iter()
                            .all(|key| key.len() <= MAX_REPORTED_KEY_BYTES),
                    );
                }
            }
        }
        (None, Err(_)) | (Some(_), Ok(_)) => {
            unreachable!(
                "admit_evm_chain_forms_settings must match Stage-1 Base EVM zero-setting contract"
            );
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        let deps = build_evm_chain_forms_settings_conformance_deps(
            EvmChainFormsSettingsConformanceDepsOverrides::default(),
        );
        let params = build_evm_chain_forms_settings_conformance_params(
            EvmChainFormsSettingsConformanceParamsOverrides {
                seeded_cases: Some(8),
                seed: None,
            },
        );
        let payload = build_evm_chain_forms_settings_conformance_payload(
            EvmChainFormsSettingsConformancePayloadOverrides::default(),
        );
        let outcome = run_evm_chain_forms_settings_conformance(&deps, params, payload);
        assert!(outcome.is_ok());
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
    let strategy = malformed_evm_chain_forms_settings_strategy();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(!matches!(&malformed, serde_json::Value::Object(map) if map.is_empty()));
        verify_settings_value(ChainFormsIdentifier::Evm, malformed);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_SETTINGS_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_settings(&seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_value(ChainFormsIdentifier::Evm, parsed.clone());
        verify_settings_value(ChainFormsIdentifier::Pq, parsed);
    }
});
