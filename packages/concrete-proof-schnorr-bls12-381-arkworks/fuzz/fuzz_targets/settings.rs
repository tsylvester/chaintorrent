//! Coverage-guided `libfuzzer-sys` fuzz target for
//! `concrete_proof_schnorr_bls12_381_arkworks::settings` exercising only the public and
//! `test-support` surface over bounded untrusted JSON inputs routed to
//! `admit_schnorr_bls12_381_arkworks_settings` and
//! `SchnorrBls12_381ArkworksSettingsPayload::try_new`, seeded from
//! `arb_malformed_schnorr_bls12_381_arkworks_settings_document`, and replaying
//! `MALFORMED_SETTINGS_REGRESSION_CORPUS` (`CR-09`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input byte length
//! matching `MAX_FUZZ_INPUT_BYTES` and explicit run/duration ceiling; reduced failing inputs are
//! persisted as `MalformedSettingsRegressionFixture` entries in
//! `MALFORMED_SETTINGS_REGRESSION_CORPUS` and replayed by `src/settings/test.rs`).

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Once;

use concrete_proof_schnorr_bls12_381_arkworks::settings::{
    AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides,
    AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides, MalformedSettingsDocumentCaseOverrides,
    NonObjectJsonKind, SchnorrBls12_381ArkworksSettingsError,
    SchnorrBls12_381ArkworksSettingsPayload, admit_schnorr_bls12_381_arkworks_settings,
    arb_malformed_schnorr_bls12_381_arkworks_settings_document,
    build_admit_schnorr_bls12_381_arkworks_settings_deps,
    build_admit_schnorr_bls12_381_arkworks_settings_params, build_malformed_settings_document_case,
    build_valid_schnorr_bls12_381_arkworks_settings_document, malformed_settings_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proof_port::declaration::DeliveryProofIdentifier;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 4_096;

static REGRESSION_CORPUS_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x91_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_settings_document(document: serde_json::Value) {
    let deps = build_admit_schnorr_bls12_381_arkworks_settings_deps(
        AdmitSchnorrBls12_381ArkworksSettingsDepsOverrides::default(),
    );
    let params = build_admit_schnorr_bls12_381_arkworks_settings_params(
        AdmitSchnorrBls12_381ArkworksSettingsParamsOverrides::default(),
    );

    let expected_refusal = match &document {
        serde_json::Value::Null => {
            Some(SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Null,
            })
        }
        serde_json::Value::Bool(_) => {
            Some(SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Bool,
            })
        }
        serde_json::Value::Number(_) => {
            Some(SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Number,
            })
        }
        serde_json::Value::String(_) => {
            Some(SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::String,
            })
        }
        serde_json::Value::Array(_) => {
            Some(SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Array,
            })
        }
        serde_json::Value::Object(entries) if entries.is_empty() => None,
        serde_json::Value::Object(entries) => {
            let unexpected_keys: BTreeSet<String> = entries.keys().cloned().collect();
            Some(SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
                member_identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                unexpected_keys,
            })
        }
    };

    let payload_outcome = SchnorrBls12_381ArkworksSettingsPayload::try_new(document.clone());
    let admit_outcome = admit_schnorr_bls12_381_arkworks_settings(&deps, params, document);
    match (expected_refusal, payload_outcome, admit_outcome) {
        (None, Ok(_), Ok(admitted)) => {
            assert_eq!(
                admitted.member_identifier(),
                DeliveryProofIdentifier::SchnorrBls12_381Arkworks
            );
        }
        (Some(expected), Err(actual_payload), Err(actual_admit)) => {
            assert_eq!(actual_payload, expected);
            assert_eq!(actual_admit, expected);
            assert!(actual_admit.source().is_none());
            let rendered = actual_admit.to_string();
            assert!(rendered.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
            match &actual_admit {
                SchnorrBls12_381ArkworksSettingsError::ExpectedJsonObject {
                    member_identifier,
                    actual_kind,
                } => {
                    assert_eq!(
                        *member_identifier,
                        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
                    );
                    assert!(rendered.contains(actual_kind.name()));
                    assert!(!rendered.contains("SchnorrBls12_381Arkworks"));
                }
                SchnorrBls12_381ArkworksSettingsError::UnexpectedKeys {
                    member_identifier,
                    unexpected_keys,
                } => {
                    assert_eq!(
                        *member_identifier,
                        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
                    );
                    assert!(!unexpected_keys.is_empty());
                    for key in unexpected_keys {
                        assert!(rendered.contains(key));
                    }
                }
            }
        }
        (None, _, _) | (Some(_), _, _) => {
            unreachable!(
                "admit_schnorr_bls12_381_arkworks_settings and SchnorrBls12_381ArkworksSettingsPayload outcomes must match zero-setting contract"
            );
        }
    }
}

fn verify_persisted_regressions_once() {
    REGRESSION_CORPUS_CHECK.call_once(|| {
        verify_settings_document(build_valid_schnorr_bls12_381_arkworks_settings_document());
        let default_case = build_malformed_settings_document_case(
            MalformedSettingsDocumentCaseOverrides::default(),
        );
        for case in malformed_settings_regression_cases()
            .into_iter()
            .chain(std::iter::once(default_case))
        {
            assert!(
                !matches!(&case.document, serde_json::Value::Object(entries) if entries.is_empty())
            );
            verify_settings_document(case.document);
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
    let strategy = arb_malformed_schnorr_bls12_381_arkworks_settings_document();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let case = tree.current();
        assert!(
            !matches!(&case.document, serde_json::Value::Object(entries) if entries.is_empty())
        );
        verify_settings_document(case.document);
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
