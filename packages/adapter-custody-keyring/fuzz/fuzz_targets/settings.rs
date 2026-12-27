//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_custody_keyring::settings` public and `test-support` boundary admissions (`admit_keyring_custody_settings_bytes` and `KeyringCustodySettingsSchemaVersion`), seeded from `arb_malformed_keyring_custody_settings_bytes` and persisted `KeyringCustodySettingsRegressionCase` fixtures (`XA-01`).
//!
//! Configuration: `-max_len=70000 -max_total_time=60 -runs=100000`, cadence: per settings-admission change and milestone verification.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_custody_keyring::settings::{
    AdmitKeyringCustodySettingsBytesDepsOverrides, AdmitKeyringCustodySettingsBytesParamsOverrides,
    DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, KeyringCustodySettingsError,
    KeyringCustodySettingsSchemaVersion, MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
    admit_keyring_custody_settings_bytes, arb_malformed_keyring_custody_settings_bytes,
    build_admit_keyring_custody_settings_bytes_deps,
    build_admit_keyring_custody_settings_bytes_params,
    persisted_keyring_custody_settings_regression_cases,
};
use custody_port::declaration::CustodyDeclarationError;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES + 128;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &KeyringCustodySettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        KeyringCustodySettingsError::CustodyDeclaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<CustodyDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        KeyringCustodySettingsError::InvalidMaxDocumentBytesParam { .. }
        | KeyringCustodySettingsError::EmptySettingsDocument
        | KeyringCustodySettingsError::SettingsDocumentExceedsMaxBytes { .. }
        | KeyringCustodySettingsError::MalformedJsonSyntax
        | KeyringCustodySettingsError::InvalidDocumentRootType { .. }
        | KeyringCustodySettingsError::UnknownSettingField { .. }
        | KeyringCustodySettingsError::UnsupportedSchemaVersion { .. }
        | KeyringCustodySettingsError::UnsupportedSchemaVersionName { .. }
        | KeyringCustodySettingsError::WrongFieldType { .. }
        | KeyringCustodySettingsError::EmptyIdentifierSet { .. }
        | KeyringCustodySettingsError::IdentifierSetExceedsMaxEntries { .. }
        | KeyringCustodySettingsError::InvalidKeystoreServiceNamespace { .. }
        | KeyringCustodySettingsError::InvalidBlobStoreRelativeSubdir { .. }
        | KeyringCustodySettingsError::NumericBoundOutOfRange { .. }
        | KeyringCustodySettingsError::DefaultNotInAllowedSet { .. }
        | KeyringCustodySettingsError::ReaderRoleForbidsSingleRootOnlyMode
        | KeyringCustodySettingsError::ReaderRoleForbidsRootPublisherSeed
        | KeyringCustodySettingsError::LeaseTtlBelowMaxInnerCallDeadline { .. } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_keyring_custody_settings_bytes_deps(
            AdmitKeyringCustodySettingsBytesDepsOverrides::default(),
        );
        for case in persisted_keyring_custody_settings_regression_cases() {
            let params = build_admit_keyring_custody_settings_bytes_params(
                AdmitKeyringCustodySettingsBytesParamsOverrides {
                    max_document_bytes: Some(case.max_document_bytes),
                },
            );
            let outcome = admit_keyring_custody_settings_bytes(&deps, params, &case.raw_bytes);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let default_params = build_admit_keyring_custody_settings_bytes_params(
            AdmitKeyringCustodySettingsBytesParamsOverrides {
                max_document_bytes: Some(DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES),
            },
        );
        let strategy = arb_malformed_keyring_custody_settings_bytes();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            if let Ok(tree) = strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) =
                    admit_keyring_custody_settings_bytes(&deps, default_params, &sample)
                {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fn exercise_schema_version_boundaries(data: &[u8]) {
    if data.len() >= 2 {
        let code = u16::from_be_bytes([data[0], data[1]]);
        match KeyringCustodySettingsSchemaVersion::try_from_wire_code(code) {
            Ok(version) => assert_eq!(version.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        match KeyringCustodySettingsSchemaVersion::try_from_name(text) {
            Ok(version) => assert_eq!(version.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_bytes_admission(data: &[u8]) {
    let deps = build_admit_keyring_custody_settings_bytes_deps(
        AdmitKeyringCustodySettingsBytesDepsOverrides::default(),
    );
    let params = build_admit_keyring_custody_settings_bytes_params(
        AdmitKeyringCustodySettingsBytesParamsOverrides::default(),
    );
    match admit_keyring_custody_settings_bytes(&deps, params, data) {
        Ok(settings) => {
            assert!(settings.max_inner_call_deadline_millis() <= settings.lease_ttl_millis());
        }
        Err(refusal) => {
            assert_error_invariants(&refusal);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_schema_version_boundaries(bounded);
    exercise_settings_bytes_admission(bounded);
});
