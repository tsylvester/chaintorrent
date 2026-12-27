//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_stage::recovery_bundle` exercising `parse_and_admit_recovery_bundle_json`, `encode_canonical_bundle_aad`, `AdmittedRecoveryBundle::to_canonical_json_bytes`, `evaluate_custom_passphrase_policy`, all closed identifier `try_from_name` admissions, and `persisted_recovery_bundle_parse_regression_cases` over untrusted input bytes through the public and `test-support` surface alone (`XA-01`, `IW-05`, `NF-M13`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000` (bounded per-input length of `65_536` bytes strictly above `MAX_RECOVERY_BUNDLE_JSON_BYTES` = `32_768` so pre-parse refusal paths are fuzzed, with explicit run and duration ceilings; reduced failing inputs are persisted as `RecoveryBundleParseRegressionCase` fixtures replayed by `src/recovery_bundle/test_proptest_and_regressions.rs`).

#![no_main]

use std::sync::Once;

use concrete_identity_stage::error::RecoveryBundleRefusal;
use concrete_identity_stage::recovery_bundle::{
    MAX_RECOVERY_BUNDLE_JSON_BYTES, PassphraseStrengthAdvisory, RecoveryBundleBindingStatus,
    RecoveryBundleCipherProfile, RecoveryBundleKdfParamsField, RecoveryBundleKdfProfile,
    RecoveryBundleProvenanceField, RecoveryBundleProvenanceStatus, RecoveryBundleTopLevelField,
    RecoveryBundleV2SeamKind, RecoveryBundleVersion, RecoveryPassphraseGenerationKind,
    arb_malformed_recovery_bundle_json, arb_valid_recovery_bundle_json,
    encode_canonical_bundle_aad, evaluate_custom_passphrase_bytes_for_fuzz,
    parse_and_admit_recovery_bundle_json, persisted_recovery_bundle_parse_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_PARSE_FUZZ_INPUT_BYTES: usize = 65_536;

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
        let cases = persisted_recovery_bundle_parse_regression_cases();
        assert!(!cases.is_empty());
        for case in cases {
            let outcome = parse_and_admit_recovery_bundle_json(&case.raw_json_bytes);
            assert_eq!(outcome, Err(case.expected_refusal));
        }
    });
}

fn exercise_identifier_admissions(candidate: &str) {
    if let Ok(v) = RecoveryBundleVersion::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleKdfProfile::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleCipherProfile::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleBindingStatus::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleTopLevelField::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleKdfParamsField::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleProvenanceField::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryPassphraseGenerationKind::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = PassphraseStrengthAdvisory::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleProvenanceStatus::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
    if let Ok(v) = RecoveryBundleV2SeamKind::try_from_name(candidate) {
        assert_eq!(v.name(), candidate);
    }
}

fn verify_raw_bundle_bytes(raw_bytes: &[u8]) {
    let outcome = parse_and_admit_recovery_bundle_json(raw_bytes);
    if raw_bytes.len() > MAX_RECOVERY_BUNDLE_JSON_BYTES {
        assert_eq!(
            outcome,
            Err(RecoveryBundleRefusal::BytesExceedMaximum {
                actual_bytes: raw_bytes.len(),
                max_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES,
            })
        );
        return;
    }
    match outcome {
        Ok(bundle) => {
            assert!(encode_canonical_bundle_aad(bundle.header()).is_ok());
            if let Ok(reencoded) = bundle.to_canonical_json_bytes() {
                assert!(reencoded.len() <= MAX_RECOVERY_BUNDLE_JSON_BYTES);
                assert_eq!(parse_and_admit_recovery_bundle_json(&reencoded), Ok(bundle));
            }
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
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
    let malformed_strategy = arb_malformed_recovery_bundle_json();
    if let Ok(tree) = malformed_strategy.new_tree(&mut malformed_runner) {
        let sample = tree.current();
        assert!(parse_and_admit_recovery_bundle_json(&sample).is_err());
    }

    let mut valid_runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let valid_strategy = arb_valid_recovery_bundle_json();
    if let Ok(tree) = valid_strategy.new_tree(&mut valid_runner) {
        let sample = tree.current();
        let outcome = parse_and_admit_recovery_bundle_json(&sample);
        assert!(outcome.is_ok());
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_PARSE_FUZZ_INPUT_BYTES).unwrap_or(data);
    verify_raw_bundle_bytes(bounded);

    let pass_slice = bounded.get(..1_100).unwrap_or(bounded);
    let _ = evaluate_custom_passphrase_bytes_for_fuzz(pass_slice);

    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);

    if let Ok(text) = std::str::from_utf8(bounded) {
        let short_slice = text.get(..64).unwrap_or(text);
        exercise_identifier_admissions(short_slice);
    }
});
