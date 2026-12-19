//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_signature_ml_dsa_87::settings` untrusted configuration admission and JSON value-kind boundary text admission (`CR-03`).

#![no_main]

use std::sync::Once;

use concrete_signature_ml_dsa_87::settings::{
    AdmitMlDsa87SettingsDepsOverrides, AdmitMlDsa87SettingsParamsOverrides,
    ML_DSA_87_MEMBER_IDENTIFIER, MlDsa87SettingsConfigurationRefusal,
    MlDsa87SettingsFuzzRegressionCaseOverrides, MlDsa87SettingsUnexpectedJsonKind,
    admit_ml_dsa_87_settings, arb_malformed_ml_dsa_87_settings_value,
    build_admit_ml_dsa_87_settings_deps, build_admit_ml_dsa_87_settings_params,
    build_ml_dsa_87_settings_fuzz_regression_case, build_valid_ml_dsa_87_settings_value,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::declaration::SignatureIdentifier;

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
        let params = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
        let valid_outcome =
            admit_ml_dsa_87_settings(&deps, params, build_valid_ml_dsa_87_settings_value());
        assert!(valid_outcome.is_ok());

        let regression_case = build_ml_dsa_87_settings_fuzz_regression_case(
            MlDsa87SettingsFuzzRegressionCaseOverrides::default(),
        );
        if let Ok(parsed) =
            serde_json::from_slice::<serde_json::Value>(&regression_case.raw_json_bytes)
        {
            assert!(admit_ml_dsa_87_settings(&deps, params, parsed).is_err());
        }

        for kind in MlDsa87SettingsUnexpectedJsonKind::ALL {
            assert_eq!(
                MlDsa87SettingsUnexpectedJsonKind::try_from_name(kind.name()),
                Ok(kind),
            );
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x87_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_seeded_malformed_settings(seed: &[u8; 32]) {
    let deps = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let params = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let strategy = arb_malformed_ml_dsa_87_settings_value();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let malformed = tree.current();
        let outcome = admit_ml_dsa_87_settings(&deps, params, malformed);
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert_eq!(refusal.member_identifier(), ML_DSA_87_MEMBER_IDENTIFIER);
            assert_eq!(refusal.member_identifier(), SignatureIdentifier::MlDsa87);
        }
    }
}

fn exercise_raw_bytes(data: &[u8]) {
    let deps = build_admit_ml_dsa_87_settings_deps(AdmitMlDsa87SettingsDepsOverrides);
    let params = build_admit_ml_dsa_87_settings_params(AdmitMlDsa87SettingsParamsOverrides);

    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(data) {
        let is_empty_object = match &parsed {
            serde_json::Value::Object(entries) => entries.is_empty(),
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_)
            | serde_json::Value::Array(_) => false,
        };
        let is_object = match &parsed {
            serde_json::Value::Object(_) => true,
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_)
            | serde_json::Value::Array(_) => false,
        };
        let outcome = admit_ml_dsa_87_settings(&deps, params, parsed);
        match outcome {
            Ok(admitted) => {
                assert!(is_empty_object);
                assert_eq!(
                    admitted.settings.member_identifier(),
                    SignatureIdentifier::MlDsa87
                );
            }
            Err(MlDsa87SettingsConfigurationRefusal::NonObjectDocument { actual_kind }) => {
                assert!(!is_object);
                assert_eq!(
                    MlDsa87SettingsUnexpectedJsonKind::try_from_name(actual_kind.name()),
                    Ok(actual_kind),
                );
            }
            Err(MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys {
                unexpected_keys,
            }) => {
                assert!(is_object && !is_empty_object);
                assert!(!unexpected_keys.keys().is_empty());
            }
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let direct = MlDsa87SettingsUnexpectedJsonKind::try_from_name(text);
        let via_trait = MlDsa87SettingsUnexpectedJsonKind::try_from(text);
        assert_eq!(direct, via_trait);
        match direct {
            Ok(kind) => assert_eq!(kind.name(), text),
            Err(err) => {
                assert_eq!(err.unrecognized_name(), text);
                assert!(
                    MlDsa87SettingsUnexpectedJsonKind::ALL
                        .into_iter()
                        .all(|candidate| candidate.name() != text),
                );
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let seed = derive_seed_32(data);
    exercise_seeded_malformed_settings(&seed);
    exercise_raw_bytes(data);
});
