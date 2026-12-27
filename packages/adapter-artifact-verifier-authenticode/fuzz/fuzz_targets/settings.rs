//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_artifact_verifier_authenticode::settings` public and `test-support` boundary admissions (`admit_authenticode_verifier_settings_bytes`, `admit_authenticode_verifier_settings`, `AuthenticodeSettingsSchemaVersion::try_from_name`, `AuthenticodeSettingsField::try_from_name`, and `AuthenticodeRevocationCheckMode::try_from_name`), seeded from `arb_malformed_authenticode_settings_bytes` and persisted `AuthenticodeSettingsRegressionCase` fixtures (`XA-01`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000`, cadence: per settings-admission change and milestone verification.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_artifact_verifier_authenticode::settings::{
    AdmitAuthenticodeVerifierSettingsBytesDeps, AdmitAuthenticodeVerifierSettingsBytesParams,
    AdmitAuthenticodeVerifierSettingsDeps, AdmitAuthenticodeVerifierSettingsParams,
    AuthenticodeRevocationCheckMode, AuthenticodeSettingsField, AuthenticodeSettingsSchemaVersion,
    AuthenticodeVerifierSettingsError, MAX_AUTHENTICODE_SETTINGS_JSON_BYTES,
    admit_authenticode_verifier_settings, admit_authenticode_verifier_settings_bytes,
    arb_malformed_authenticode_settings_bytes, persisted_authenticode_settings_regression_cases,
};
use artifact_verifier_port::declaration::ArtifactVerifierDeclarationError;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 65_536;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &AuthenticodeVerifierSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        AuthenticodeVerifierSettingsError::Declaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<ArtifactVerifierDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        AuthenticodeVerifierSettingsError::EmptySettingsDocument
        | AuthenticodeVerifierSettingsError::SettingsDocumentExceedsMaximum { .. }
        | AuthenticodeVerifierSettingsError::MalformedJsonDocument
        | AuthenticodeVerifierSettingsError::RootMustBeJsonObject
        | AuthenticodeVerifierSettingsError::UnknownSettingsField
        | AuthenticodeVerifierSettingsError::MissingRequiredField { .. }
        | AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion
        | AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode
        | AuthenticodeVerifierSettingsError::InvalidFieldType { .. }
        | AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange { .. }
        | AuthenticodeVerifierSettingsError::DuplicateListEntry { .. }
        | AuthenticodeVerifierSettingsError::EmptyAllowedSet { .. }
        | AuthenticodeVerifierSettingsError::ArtifactByteCeilingOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::SignatureBundleByteCeilingOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::ProvenancePayloadByteCeilingOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::TrustedSignerKeyBoundOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::TrustedRootCertBoundOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::CertificateChainDepthOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::CountersignatureClockSkewOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::CallDeadlineOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::RetryAttemptsOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::UnexpectedRetryBackoffWithoutRetries
        | AuthenticodeVerifierSettingsError::MissingRetryBackoffForRetries { .. }
        | AuthenticodeVerifierSettingsError::RetryBaseBackoffOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::RetryMaxBackoffOutOfRange { .. }
        | AuthenticodeVerifierSettingsError::RetryMaxBackoffPrecedesBase { .. }
        | AuthenticodeVerifierSettingsError::RetryMaxBackoffExceedsDeadline { .. } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = AdmitAuthenticodeVerifierSettingsBytesDeps {};
        let params = AdmitAuthenticodeVerifierSettingsBytesParams {};
        for case in persisted_authenticode_settings_regression_cases() {
            let outcome =
                admit_authenticode_verifier_settings_bytes(&deps, params, &case.raw_bytes);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let strategy = arb_malformed_authenticode_settings_bytes();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            if let Ok(tree) = strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) =
                    admit_authenticode_verifier_settings_bytes(&deps, params, &sample)
                {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fn exercise_closed_identifier_admissions(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        match AuthenticodeSettingsSchemaVersion::try_from_name(text) {
            Ok(version) => assert_eq!(version.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match AuthenticodeSettingsField::try_from_name(text) {
            Ok(field) => assert_eq!(field.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match AuthenticodeRevocationCheckMode::try_from_name(text) {
            Ok(mode) => assert_eq!(mode.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_admissions(data: &[u8]) {
    let bytes_deps = AdmitAuthenticodeVerifierSettingsBytesDeps {};
    let bytes_params = AdmitAuthenticodeVerifierSettingsBytesParams {};
    match admit_authenticode_verifier_settings_bytes(&bytes_deps, bytes_params, data) {
        Ok(settings) => {
            assert!(settings.require_rfc3161_countersignature());
            assert!(settings.reject_revoked_signers());
            assert!(settings.require_code_signing_eku());
        }
        Err(refusal) => assert_error_invariants(&refusal),
    }

    if data.len() <= MAX_AUTHENTICODE_SETTINGS_JSON_BYTES
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(data)
    {
        let val_deps = AdmitAuthenticodeVerifierSettingsDeps {};
        let val_params = AdmitAuthenticodeVerifierSettingsParams {};
        match admit_authenticode_verifier_settings(&val_deps, val_params, &value) {
            Ok(settings) => {
                assert!(settings.require_rfc3161_countersignature());
            }
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_identifier_admissions(bounded);
    exercise_settings_admissions(bounded);
});
