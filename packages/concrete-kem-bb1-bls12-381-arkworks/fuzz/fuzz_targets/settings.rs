//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_kem_bb1_bls12_381_arkworks::settings` exercising only the public and `test-support` surface over bounded untrusted JSON inputs routed to `admit_bb1_bls12_381_arkworks_settings`, seeded from `malformed_bb1_bls12_381_arkworks_settings_strategy` and replaying `malformed_bb1_bls12_381_arkworks_settings_corpus` (`CR-08`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input byte length matching `MAX_FUZZ_INPUT_BYTES` and explicit run/duration ceiling; reduced failing inputs are persisted in `malformed_bb1_bls12_381_arkworks_settings_corpus` and replayed by `src/settings/test.rs`).

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Once;

use concrete_kem_bb1_bls12_381_arkworks::settings::{
    Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides,
    Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides, Bb1Bls12_381ArkworksSettingsError,
    NonObjectJsonValueKind, admit_bb1_bls12_381_arkworks_settings,
    build_bb1_bls12_381_arkworks_settings_admission_deps,
    build_bb1_bls12_381_arkworks_settings_admission_params,
    build_valid_bb1_bls12_381_arkworks_settings_document,
    malformed_bb1_bls12_381_arkworks_settings_corpus,
    malformed_bb1_bls12_381_arkworks_settings_strategy,
};
use kem_port::declaration::KemIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CORPUS_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xBB_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_settings_document(document: serde_json::Value) {
    let deps = build_bb1_bls12_381_arkworks_settings_admission_deps(
        Bb1Bls12_381ArkworksSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_bb1_bls12_381_arkworks_settings_admission_params(
        Bb1Bls12_381ArkworksSettingsAdmissionParamsOverrides::default(),
    );

    let expected_refusal = match &document {
        serde_json::Value::Null => Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Null,
        }),
        serde_json::Value::Bool(_) => Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Bool,
        }),
        serde_json::Value::Number(_) => {
            Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                actual_kind: NonObjectJsonValueKind::Number,
            })
        }
        serde_json::Value::String(_) => {
            Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                actual_kind: NonObjectJsonValueKind::String,
            })
        }
        serde_json::Value::Array(_) => Some(Bb1Bls12_381ArkworksSettingsError::NonObjectDocument {
            member: KemIdentifier::Bb1Bls12_381Arkworks,
            actual_kind: NonObjectJsonValueKind::Array,
        }),
        serde_json::Value::Object(entries) if entries.is_empty() => None,
        serde_json::Value::Object(entries) => {
            let unexpected_keys: BTreeSet<String> = entries.keys().cloned().collect();
            Some(Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
                member: KemIdentifier::Bb1Bls12_381Arkworks,
                unexpected_keys,
            })
        }
    };

    let outcome = admit_bb1_bls12_381_arkworks_settings(&deps, params, document);
    match (expected_refusal, outcome) {
        (None, Ok(admitted)) => {
            assert_eq!(
                admitted.member_identifier(),
                KemIdentifier::Bb1Bls12_381Arkworks
            );
        }
        (Some(expected), Err(actual)) => {
            assert_eq!(actual, expected);
            assert_eq!(actual.member(), KemIdentifier::Bb1Bls12_381Arkworks);
            assert!(actual.source().is_none());
            let rendered = actual.to_string();
            assert!(rendered.contains(KemIdentifier::Bb1Bls12_381Arkworks.name()));
            match &actual {
                Bb1Bls12_381ArkworksSettingsError::NonObjectDocument { actual_kind, .. } => {
                    assert!(rendered.contains(actual_kind.name()));
                }
                Bb1Bls12_381ArkworksSettingsError::UnexpectedKeys {
                    unexpected_keys, ..
                } => {
                    assert!(!unexpected_keys.is_empty());
                    for key in unexpected_keys {
                        assert!(rendered.contains(&format!("{key:?}")));
                    }
                }
            }
        }
        (None, Err(_)) | (Some(_), Ok(_)) => {
            unreachable!("admit_bb1_bls12_381_arkworks_settings must match zero-setting contract");
        }
    }
}

fn verify_persisted_corpus_once() {
    REGRESSION_CORPUS_CHECK.call_once(|| {
        verify_settings_document(build_valid_bb1_bls12_381_arkworks_settings_document());
        for sample in malformed_bb1_bls12_381_arkworks_settings_corpus() {
            assert!(!matches!(&sample, serde_json::Value::Object(entries) if entries.is_empty()));
            verify_settings_document(sample);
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
    let strategy = malformed_bb1_bls12_381_arkworks_settings_strategy();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let sample = tree.current();
        assert!(!matches!(&sample, serde_json::Value::Object(entries) if entries.is_empty()));
        verify_settings_document(sample);
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_document(seed);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bounded) {
        verify_settings_document(parsed);
    }
});
