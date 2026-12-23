//! Coverage-guided `libfuzzer-sys` fuzz target for
//! `concrete_envelope_elgamal_bls12_381_arkworks::settings` exercising only the public and
//! `test-support` surface over bounded untrusted JSON inputs routed to `admit_settings` and
//! `AdmitSettingsPayload::try_from`, seeded from `arb_malformed_settings_sample`, and replaying
//! `MALFORMED_SETTINGS_REGRESSION_CORPUS` (`CR-04`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input byte length
//! matching `MAX_FUZZ_INPUT_BYTES` and explicit run/duration ceiling; reduced failing inputs are
//! persisted as `MalformedSettingsRegressionCase` fixtures in
//! `MALFORMED_SETTINGS_REGRESSION_CORPUS` and replayed by `src/settings/test_malformed.rs`).

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Once;

use concrete_envelope_elgamal_bls12_381_arkworks::settings::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, AdmitSettingsPayload,
    ElgamalBls12_381ArkworksConfigurationRefusal, MalformedSettingsSampleOverrides,
    NonObjectJsonKind, admit_settings, arb_malformed_settings_sample, build_admit_settings_deps,
    build_admit_settings_params, build_malformed_settings_sample, build_valid_settings_document,
    malformed_settings_regression_samples,
};
use envelope_port::declaration::EnvelopeIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CORPUS_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x38_u8; 32];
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

    let expected_refusal = match &document {
        serde_json::Value::Null => Some(
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Null,
            },
        ),
        serde_json::Value::Bool(_) => Some(
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Boolean,
            },
        ),
        serde_json::Value::Number(_) => Some(
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Number,
            },
        ),
        serde_json::Value::String(_) => Some(
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Text,
            },
        ),
        serde_json::Value::Array(_) => Some(
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Array,
            },
        ),
        serde_json::Value::Object(entries) if entries.is_empty() => None,
        serde_json::Value::Object(entries) => {
            let unexpected_keys: BTreeSet<String> = entries.keys().cloned().collect();
            Some(
                ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                    member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                    unexpected_keys,
                },
            )
        }
    };

    let payload_outcome = AdmitSettingsPayload::try_from(document.clone());
    let admit_outcome = admit_settings(&deps, params, document);
    match (expected_refusal, payload_outcome, admit_outcome) {
        (None, Ok(_), Ok(admitted)) => {
            assert_eq!(
                admitted.settings.member_identifier(),
                EnvelopeIdentifier::ElgamalBls12_381Arkworks
            );
        }
        (Some(expected), Err(actual_payload), Err(actual_admit)) => {
            assert_eq!(actual_payload, expected);
            assert_eq!(actual_admit, expected);
            assert_eq!(
                actual_admit.member_identifier(),
                EnvelopeIdentifier::ElgamalBls12_381Arkworks
            );
            assert!(actual_admit.source().is_none());
            let rendered = actual_admit.to_string();
            assert!(rendered.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
            match &actual_admit {
                ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                    member: _,
                    actual_kind,
                } => {
                    assert!(rendered.contains(actual_kind.name()));
                    assert!(!rendered.contains("ElgamalBls12_381Arkworks"));
                }
                ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                    member: _,
                    unexpected_keys,
                } => {
                    assert!(!unexpected_keys.is_empty());
                    for key in unexpected_keys {
                        assert!(rendered.contains(key));
                    }
                }
            }
        }
        (None, _, _) | (Some(_), _, _) => {
            unreachable!(
                "admit_settings and AdmitSettingsPayload outcomes must match zero-setting contract"
            );
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CORPUS_CHECK.call_once(|| {
        verify_settings_document(build_valid_settings_document());
        let default_sample =
            build_malformed_settings_sample(MalformedSettingsSampleOverrides::default());
        for sample in malformed_settings_regression_samples()
            .into_iter()
            .chain(std::iter::once(default_sample))
        {
            assert!(
                !matches!(&sample.document, serde_json::Value::Object(entries) if entries.is_empty())
            );
            verify_settings_document(sample.document);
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
    let strategy = arb_malformed_settings_sample();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let sample = tree.current();
        assert!(
            !matches!(&sample.document, serde_json::Value::Object(entries) if entries.is_empty())
        );
        verify_settings_document(sample.document);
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
