//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_stage::settings` exercising `IdentityStageSettings::admit_json_bytes`, `IdentityStageSettings::admit_json_value`, every closed identifier `try_from_name`, and `persisted_settings_regression_cases` over untrusted input bytes through the public and `test-support` surface alone, seeded from `arb_malformed_identity_stage_settings_json` (`XA-01`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000` (bounded per-input length of `65_536` bytes strictly above `MAX_SETTINGS_JSON_BYTES` = `16_384` so pre-parse refusal paths are fuzzed, with explicit run and duration ceilings; reduced failing inputs are persisted as `SettingsRegressionCase` fixtures replayed by `src/settings/test_json_and_proptest.rs`).

#![no_main]

use std::sync::Once;

use concrete_identity_stage::settings::{
    Argon2idOverrideField, Argon2idPresetIdentifier, CustodyUpgradeVersionPolicy,
    IdentityStageSettings, IdentityStageSettingsDomain, IdentityStageSettingsError,
    IdentityStageSettingsField, IdentityStageSettingsSchemaVersion, MAX_SETTINGS_JSON_BYTES,
    arb_malformed_identity_stage_settings_json, arb_valid_identity_stage_settings_json,
    persisted_settings_regression_cases,
};
use identity_stage_port::declaration::IdentityStageIdentifier;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = 65_536;

static REGRESSION_CHECK: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA5_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        let cases = persisted_settings_regression_cases();
        assert!(!cases.is_empty());
        for case in cases {
            let outcome = IdentityStageSettings::admit_json_bytes(&case.raw_json_bytes);
            assert_eq!(outcome, Err(case.expected_error));
        }
    });
}

fn verify_admitted_invariants(settings: &IdentityStageSettings) {
    assert_eq!(
        settings.member_identifier(),
        IdentityStageIdentifier::AccountLifecycle
    );
    let doubled = settings.quorum_agreement_threshold().checked_mul(2);
    assert!(doubled > Some(settings.quorum_endpoint_count()));
    let product = settings.argon2id_params().memory_time_product_kib();
    assert!(product >= 38_912);
    assert!(product <= 1_048_576);
}

fn exercise_identifier_admissions(candidate: &str) {
    if let Ok(v) = IdentityStageSettingsDomain::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = IdentityStageSettingsSchemaVersion::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = Argon2idPresetIdentifier::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = CustodyUpgradeVersionPolicy::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = IdentityStageSettingsField::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = Argon2idOverrideField::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
}

fn verify_raw_json_bytes(raw_bytes: &[u8]) {
    let outcome = IdentityStageSettings::admit_json_bytes(raw_bytes);
    if raw_bytes.len() > MAX_SETTINGS_JSON_BYTES {
        assert_eq!(
            outcome,
            Err(IdentityStageSettingsError::JsonBytesExceedMaximum {
                actual_bytes: raw_bytes.len(),
                max_bytes: MAX_SETTINGS_JSON_BYTES,
            })
        );
        return;
    }
    match outcome {
        Ok(settings) => verify_admitted_invariants(&settings),
        Err(err) => {
            assert!(!err.to_string().is_empty());
        }
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut malformed_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let malformed_strategy = arb_malformed_identity_stage_settings_json();
    if let Ok(tree) = malformed_strategy.new_tree(&mut malformed_runner) {
        let sample = tree.current();
        assert!(IdentityStageSettings::admit_json_bytes(&sample).is_err());
    }

    let mut valid_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let valid_strategy = arb_valid_identity_stage_settings_json();
    if let Ok(tree) = valid_strategy.new_tree(&mut valid_runner) {
        let sample = tree.current();
        let outcome = IdentityStageSettings::admit_json_bytes(&sample);
        assert!(outcome.is_ok());
        if let Ok(settings) = outcome {
            verify_admitted_invariants(&settings);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_SETTINGS_FUZZ_INPUT_BYTES).unwrap_or(data);
    verify_raw_json_bytes(bounded);

    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);

    if let Ok(text) = std::str::from_utf8(bounded) {
        let short_slice = text.get(..64).unwrap_or(text);
        exercise_identifier_admissions(short_slice);
    }

    let value_slice = bounded.get(..MAX_SETTINGS_JSON_BYTES).unwrap_or(bounded);
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(value_slice) {
        match IdentityStageSettings::admit_json_value(&parsed) {
            Ok(settings) => verify_admitted_invariants(&settings),
            Err(err) => {
                assert!(!err.to_string().is_empty());
            }
        }
    }
});
