//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_artifact_verifier_sigstore::settings` public and `test-support` boundary admissions (`admit_sigstore_verifier_settings_bytes` and `admit_sigstore_verifier_settings`), seeded from `arb_malformed_sigstore_verifier_settings_bytes`, `arb_malformed_sigstore_verifier_settings_json`, and persisted `SigstoreVerifierSettingsRegressionCase` fixtures (`XA-01`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000`, cadence: owned by `orchestrate`-dispatched `run-checks`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_artifact_verifier_sigstore::settings::{
    SigstoreVerifierSettingsAdmissionDeps, SigstoreVerifierSettingsAdmissionParams,
    SigstoreVerifierSettingsError, admit_sigstore_verifier_settings,
    admit_sigstore_verifier_settings_bytes, arb_malformed_sigstore_verifier_settings_bytes,
    arb_malformed_sigstore_verifier_settings_json,
    persisted_sigstore_verifier_settings_regression_cases,
};
use artifact_verifier_port::declaration::ArtifactVerifierDeclarationError;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 65_536;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &SigstoreVerifierSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        SigstoreVerifierSettingsError::ArtifactVerifierDeclaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<ArtifactVerifierDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        SigstoreVerifierSettingsError::DocumentTooSmall { .. }
        | SigstoreVerifierSettingsError::DocumentExceedsMaximumBytes { .. }
        | SigstoreVerifierSettingsError::InvalidUtf8Document
        | SigstoreVerifierSettingsError::MalformedJsonDocument
        | SigstoreVerifierSettingsError::JsonDepthExceedsMaximum { .. }
        | SigstoreVerifierSettingsError::DuplicateJsonKey { .. }
        | SigstoreVerifierSettingsError::RootNotJsonObject
        | SigstoreVerifierSettingsError::TopLevelKeyCountExceedsMaximum { .. }
        | SigstoreVerifierSettingsError::UnknownSettingKey { .. }
        | SigstoreVerifierSettingsError::InvalidFieldType { .. }
        | SigstoreVerifierSettingsError::UnknownIdentifierName { .. }
        | SigstoreVerifierSettingsError::UnknownWireCode { .. }
        | SigstoreVerifierSettingsError::InvalidTrustedRootIdLength { .. }
        | SigstoreVerifierSettingsError::InvalidTrustedRootIdCharacter { .. }
        | SigstoreVerifierSettingsError::IntegerSettingOutOfBounds { .. }
        | SigstoreVerifierSettingsError::EmptyAllowedTargetOsSet
        | SigstoreVerifierSettingsError::DuplicateAllowedTargetOs { .. }
        | SigstoreVerifierSettingsError::InitialBackoffExceedsMaxBackoff { .. }
        | SigstoreVerifierSettingsError::MaxBackoffExceedsCallDeadline { .. } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = SigstoreVerifierSettingsAdmissionDeps::default();
        let params = SigstoreVerifierSettingsAdmissionParams::default();

        for case in persisted_sigstore_verifier_settings_regression_cases() {
            let outcome = admit_sigstore_verifier_settings_bytes(&deps, params, &case.raw_bytes);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let bytes_strategy = arb_malformed_sigstore_verifier_settings_bytes();
        let json_strategy = arb_malformed_sigstore_verifier_settings_json();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            if let Ok(tree) = bytes_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) = admit_sigstore_verifier_settings_bytes(&deps, params, &sample)
                {
                    assert_error_invariants(&refusal);
                }
            }
            if let Ok(tree) = json_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) = admit_sigstore_verifier_settings(&deps, params, &sample) {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let deps = SigstoreVerifierSettingsAdmissionDeps::default();
    let params = SigstoreVerifierSettingsAdmissionParams::default();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);

    match admit_sigstore_verifier_settings_bytes(&deps, params, bounded) {
        Ok(settings) => {
            assert!(
                settings.retry_initial_backoff_millis() <= settings.retry_max_backoff_millis()
            );
            assert!(settings.retry_max_backoff_millis() <= settings.call_deadline_millis());
        }
        Err(refusal) => assert_error_invariants(&refusal),
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bounded) {
        match admit_sigstore_verifier_settings(&deps, params, &value) {
            Ok(settings) => {
                assert!(
                    settings.retry_initial_backoff_millis() <= settings.retry_max_backoff_millis()
                );
                assert!(settings.retry_max_backoff_millis() <= settings.call_deadline_millis());
            }
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
});
