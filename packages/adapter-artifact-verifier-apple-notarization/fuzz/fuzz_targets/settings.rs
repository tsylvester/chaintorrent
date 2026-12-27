//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_artifact_verifier_apple_notarization::settings` public and `test-support` boundary admissions (`admit_apple_notarization_verifier_settings_bytes`, `admit_apple_notarization_verifier_settings`, and closed-set `try_from_name` / `try_from_wire_code`), seeded from `arb_malformed_apple_notarization_verifier_settings_bytes`, `arb_malformed_apple_notarization_verifier_settings_json`, and persisted `AppleNotarizationVerifierSettingsRegressionCase` fixtures (`XA-01`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000`, cadence: owned by `orchestrate`-dispatched `run-checks`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_artifact_verifier_apple_notarization::settings::{
    AppleNotarizationSettingsDomain, AppleNotarizationSettingsField,
    AppleNotarizationSettingsSchemaVersion, AppleNotarizationVerifierSettingsAdmissionDeps,
    AppleNotarizationVerifierSettingsAdmissionParams, AppleNotarizationVerifierSettingsError,
    HistoricalSignerPolicy, StapledTicketPolicy, admit_apple_notarization_verifier_settings,
    admit_apple_notarization_verifier_settings_bytes,
    arb_malformed_apple_notarization_verifier_settings_bytes,
    arb_malformed_apple_notarization_verifier_settings_json,
    persisted_apple_notarization_verifier_settings_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 65_536;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &AppleNotarizationVerifierSettingsError) {
    assert!(!error.to_string().is_empty());
    assert!(error.source().is_none());
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = AppleNotarizationVerifierSettingsAdmissionDeps::default();
        let params = AppleNotarizationVerifierSettingsAdmissionParams::default();

        for case in persisted_apple_notarization_verifier_settings_regression_cases() {
            let outcome =
                admit_apple_notarization_verifier_settings_bytes(&deps, params, &case.raw_bytes);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let mut runner = TestRunner::deterministic();
        let bytes_strategy = arb_malformed_apple_notarization_verifier_settings_bytes();
        for _ in 0..16_usize {
            if let Ok(tree) = bytes_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) =
                    admit_apple_notarization_verifier_settings_bytes(&deps, params, &sample)
                {
                    assert_error_invariants(&refusal);
                }
            }
        }

        let json_strategy = arb_malformed_apple_notarization_verifier_settings_json();
        for _ in 0..16_usize {
            if let Ok(tree) = json_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) =
                    admit_apple_notarization_verifier_settings(&deps, params, &sample)
                {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fn exercise_closed_identifiers(data: &[u8]) {
    if let Some(&code) = data.first() {
        match AppleNotarizationSettingsDomain::try_from_wire_code(code) {
            Ok(item) => assert_eq!(item.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match AppleNotarizationSettingsSchemaVersion::try_from_wire_code(code) {
            Ok(item) => assert_eq!(item.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match StapledTicketPolicy::try_from_wire_code(code) {
            Ok(item) => assert_eq!(item.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match HistoricalSignerPolicy::try_from_wire_code(code) {
            Ok(item) => assert_eq!(item.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match AppleNotarizationSettingsField::try_from_wire_code(code) {
            Ok(item) => assert_eq!(item.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        match AppleNotarizationSettingsDomain::try_from_name(text) {
            Ok(item) => assert_eq!(item.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match AppleNotarizationSettingsSchemaVersion::try_from_name(text) {
            Ok(item) => assert_eq!(item.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match StapledTicketPolicy::try_from_name(text) {
            Ok(item) => assert_eq!(item.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match HistoricalSignerPolicy::try_from_name(text) {
            Ok(item) => assert_eq!(item.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match AppleNotarizationSettingsField::try_from_name(text) {
            Ok(item) => assert_eq!(item.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_admission(data: &[u8]) {
    let deps = AppleNotarizationVerifierSettingsAdmissionDeps::default();
    let params = AppleNotarizationVerifierSettingsAdmissionParams::default();

    match admit_apple_notarization_verifier_settings_bytes(&deps, params, data) {
        Ok(settings) => {
            assert!(settings.retry_initial_backoff_millis() <= settings.retry_max_backoff_millis());
            assert!(settings.retry_max_backoff_millis() <= settings.call_deadline_millis());
        }
        Err(refusal) => assert_error_invariants(&refusal),
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        match admit_apple_notarization_verifier_settings(&deps, params, &value) {
            Ok(settings) => {
                assert!(
                    settings.retry_initial_backoff_millis() <= settings.retry_max_backoff_millis()
                );
                assert!(settings.retry_max_backoff_millis() <= settings.call_deadline_millis());
            }
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_identifiers(bounded);
    exercise_settings_admission(bounded);
});
