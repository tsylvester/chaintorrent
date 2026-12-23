//! Unit tests replaying persisted malformed-settings regressions ahead of deterministic seeded shrinking `proptest` samples across every [`MalformedSettingsKind`] variant (`CR-04`).

use std::collections::BTreeSet;
use std::error::Error;

use envelope_port::declaration::EnvelopeIdentifier;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::admit_settings;
use super::interface::{
    AdmitSettingsDeps, AdmitSettingsParams, AdmitSettingsPayload, AdmitSettingsPayloadReturn,
    AdmitSettingsReturn, ElgamalBls12_381ArkworksConfigurationRefusal, NonObjectJsonKind,
};
use super::mock::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, MALFORMED_SETTINGS_REGRESSION_CORPUS,
    MalformedSettingsKind, MalformedSettingsSample, arb_malformed_settings_sample,
    build_admit_settings_deps, build_admit_settings_params, malformed_settings_regression_samples,
    malformed_settings_strategy_for_kind,
};

const SEEDED_PROPTEST_CASES_PER_KIND: u32 = 16;
const SEEDED_COMBINED_PROPTEST_CASES: u32 = 48;

struct EvaluatedMalformedSample {
    expected_kind: Option<MalformedSettingsKind>,
    actual_kind: MalformedSettingsKind,
    expected_refusal: ElgamalBls12_381ArkworksConfigurationRefusal,
    via_admit: AdmitSettingsReturn,
    via_payload: AdmitSettingsPayloadReturn,
}

fn expected_refusal_for_malformed(
    document: &serde_json::Value,
) -> ElgamalBls12_381ArkworksConfigurationRefusal {
    match document {
        serde_json::Value::Null => {
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Null,
            }
        }
        serde_json::Value::Bool(_) => {
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Boolean,
            }
        }
        serde_json::Value::Number(_) => {
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Number,
            }
        }
        serde_json::Value::String(_) => {
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Text,
            }
        }
        serde_json::Value::Array(_) => {
            ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                actual_kind: NonObjectJsonKind::Array,
            }
        }
        serde_json::Value::Object(entries) => {
            assert!(
                !entries.is_empty(),
                "malformed settings object must contain at least one unexpected key"
            );
            ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
                member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
                unexpected_keys: entries.keys().cloned().collect(),
            }
        }
    }
}

fn evaluate_malformed_sample(
    deps: &AdmitSettingsDeps,
    params: AdmitSettingsParams,
    sample: &MalformedSettingsSample,
    expected_kind: Option<MalformedSettingsKind>,
) -> EvaluatedMalformedSample {
    let expected_refusal = expected_refusal_for_malformed(&sample.document);
    let via_admit = admit_settings(deps, params, sample.document.clone());
    let via_payload = AdmitSettingsPayload::try_from(sample.document.clone());
    EvaluatedMalformedSample {
        expected_kind,
        actual_kind: sample.kind,
        expected_refusal,
        via_admit,
        via_payload,
    }
}

fn assert_evaluated_refusal(evaluated: &EvaluatedMalformedSample, check_no_sentinel: bool) {
    if let Some(expected_kind) = evaluated.expected_kind {
        assert_eq!(evaluated.actual_kind, expected_kind);
    }
    assert_eq!(evaluated.via_admit, Err(evaluated.expected_refusal.clone()));
    assert_eq!(
        evaluated.via_payload,
        Err(evaluated.expected_refusal.clone())
    );
    assert_eq!(
        evaluated.expected_refusal.member_identifier(),
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert!(evaluated.expected_refusal.source().is_none());

    let rendered = evaluated.expected_refusal.to_string();
    assert!(rendered.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
    assert!(!rendered.contains("ElgamalBls12_381Arkworks"));
    if check_no_sentinel {
        assert!(!rendered.contains("SENTINEL_"));
    }
    match &evaluated.expected_refusal {
        ElgamalBls12_381ArkworksConfigurationRefusal::NonObjectDocument { actual_kind, .. } => {
            assert!(rendered.contains(actual_kind.name()));
        }
        ElgamalBls12_381ArkworksConfigurationRefusal::UnexpectedKeys {
            unexpected_keys, ..
        } => {
            assert!(!unexpected_keys.is_empty());
            for key in unexpected_keys {
                assert!(rendered.contains(&format!("\"{key}\"")));
            }
        }
    }
}

/// Covers: CR-04, BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS, BRANCH-PAYLOAD-GUARD-NON-OBJECT, BRANCH-PAYLOAD-GUARD-EXTRA-KEYS, BRANCH-CONFIGURATION-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: persisted regression fixtures replay strictly ahead of deterministic seeded shrinking proptest samples across every MalformedSettingsKind variant, and every sample fails closed with secret-free diagnostics.
/// Arrange: built AdmitSettingsDeps and AdmitSettingsParams, MALFORMED_SETTINGS_REGRESSION_CORPUS covering all nine MalformedSettingsKind variants, and deterministic ChaCha-seeded TestRunners for per-kind and combined malformed-settings strategies.
/// Act: evaluate every persisted regression fixture first, then generate, shrink, and evaluate deterministic seeded proptest samples for each MalformedSettingsKind variant and the combined strategy.
/// Assert: regression corpus covers all nine MalformedSettingsKind variants without leaking sentinel values, and every replayed and generated malformed sample returns the exact expected refusal with secret-free Display and None Error::source.
#[test]
fn persisted_regressions_replay_before_deterministic_seeded_malformed_samples() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let regression_samples = malformed_settings_regression_samples();
    let covered_regression_kinds: BTreeSet<MalformedSettingsKind> =
        MALFORMED_SETTINGS_REGRESSION_CORPUS
            .iter()
            .map(|case| case.kind)
            .collect();
    let expected_all_kinds: BTreeSet<MalformedSettingsKind> =
        MalformedSettingsKind::ALL.into_iter().collect();
    let base_seed = [0x38_u8; 32];

    // Act
    let regression_evaluations: Vec<EvaluatedMalformedSample> = regression_samples
        .iter()
        .map(|sample| evaluate_malformed_sample(&deps, params, sample, Some(sample.kind)))
        .collect();

    let mut generated_evaluations: Vec<EvaluatedMalformedSample> = Vec::new();
    for (kind_index, kind) in MalformedSettingsKind::ALL.into_iter().enumerate() {
        let mut kind_seed = base_seed;
        kind_seed[0] = u8::try_from(kind_index).expect("9 MalformedSettingsKind variants fit u8");
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: SEEDED_PROPTEST_CASES_PER_KIND,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &kind_seed),
        );
        let strategy = malformed_settings_strategy_for_kind(kind);
        for _ in 0..SEEDED_PROPTEST_CASES_PER_KIND {
            let mut tree = strategy
                .new_tree(&mut runner)
                .expect("seeded malformed strategy produces a valid value tree");
            let sample = tree.current();
            generated_evaluations.push(evaluate_malformed_sample(
                &deps,
                params,
                &sample,
                Some(kind),
            ));
            if tree.simplify() {
                let shrunk = tree.current();
                generated_evaluations.push(evaluate_malformed_sample(
                    &deps,
                    params,
                    &shrunk,
                    Some(kind),
                ));
            }
        }
    }
    let mut combined_runner = TestRunner::new_with_rng(
        Config {
            cases: SEEDED_COMBINED_PROPTEST_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xB1_u8; 32]),
    );
    let combined_strategy = arb_malformed_settings_sample();
    for _ in 0..SEEDED_COMBINED_PROPTEST_CASES {
        let tree = combined_strategy
            .new_tree(&mut combined_runner)
            .expect("combined malformed strategy produces a valid value tree");
        let sample = tree.current();
        generated_evaluations.push(evaluate_malformed_sample(&deps, params, &sample, None));
    }

    // Assert
    assert_eq!(covered_regression_kinds, expected_all_kinds);
    for evaluated in &regression_evaluations {
        assert_evaluated_refusal(evaluated, true);
    }
    for evaluated in &generated_evaluations {
        assert_evaluated_refusal(evaluated, false);
    }
} // persisted_regressions_replay_before_deterministic_seeded_malformed_samples
