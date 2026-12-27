//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_ingest_npm::settings` public and `test-support` admissions (`admit_npm_ingest_settings` on `RawJsonBytes` and `JsonValue`, plus closed-set identifier `try_from_name` and `try_from_wire_code`), seeded from `arb_malformed_npm_ingest_settings_bytes` (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Configuration: `-max_len=4160 -max_total_time=60 -runs=100000` (bounded per-input length covering `MAX_NPM_INGEST_SETTINGS_JSON_BYTES` plus ceiling-overflow headroom and bounded run/duration budget; reduced failing inputs are persisted into `persisted_npm_ingest_settings_regression_cases`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_ingest_npm::settings::{
    MAX_NPM_INGEST_SETTINGS_JSON_BYTES, NpmIngestSettingsAdmissionDeps,
    NpmIngestSettingsAdmissionParamsOverrides, NpmIngestSettingsDocumentPayload,
    NpmIngestSettingsDomain, NpmIngestSettingsError, NpmIngestSettingsField,
    NpmIngestSettingsSchemaVersion, admit_npm_ingest_settings,
    arb_malformed_npm_ingest_settings_bytes, arb_malformed_npm_ingest_settings_value,
    build_npm_ingest_settings_admission_params, persisted_npm_ingest_settings_regression_cases,
};
use ingest_port::declaration::IngestDeclarationError;
use libfuzzer_sys::fuzz_target;
use package_host_port::declaration::PackageHostDeclarationError;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = MAX_NPM_INGEST_SETTINGS_JSON_BYTES.saturating_add(64);
static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let deps = NpmIngestSettingsAdmissionDeps {};
        for case in persisted_npm_ingest_settings_regression_cases() {
            let outcome = admit_npm_ingest_settings(&deps, case.params, case.payload);
            assert_eq!(outcome, Err(case.expected_error));
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5A_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_closed_identifiers(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(variant) = NpmIngestSettingsDomain::try_from_wire_code(byte) {
            assert_eq!(variant.wire_code(), byte);
            assert_eq!(NpmIngestSettingsDomain::try_from(byte), Ok(variant));
        }
        if let Ok(variant) = NpmIngestSettingsSchemaVersion::try_from_wire_code(byte) {
            assert_eq!(variant.wire_code(), byte);
            assert_eq!(NpmIngestSettingsSchemaVersion::try_from(byte), Ok(variant));
        }
        if let Ok(variant) = NpmIngestSettingsField::try_from_wire_code(byte) {
            assert_eq!(variant.wire_code(), byte);
            assert_eq!(NpmIngestSettingsField::try_from(byte), Ok(variant));
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(variant) = NpmIngestSettingsDomain::try_from_name(text) {
            assert_eq!(variant.name(), text);
            assert_eq!(NpmIngestSettingsDomain::try_from(text), Ok(variant));
        }
        if let Ok(variant) = NpmIngestSettingsSchemaVersion::try_from_name(text) {
            assert_eq!(variant.name(), text);
            assert_eq!(NpmIngestSettingsSchemaVersion::try_from(text), Ok(variant));
        }
        if let Ok(variant) = NpmIngestSettingsField::try_from_name(text) {
            assert_eq!(variant.name(), text);
            assert_eq!(NpmIngestSettingsField::try_from(text), Ok(variant));
        }
    }
}

fn assert_refusal_invariants(refusal: &NpmIngestSettingsError) {
    assert!(!refusal.to_string().is_empty());
    match refusal {
        NpmIngestSettingsError::IngestDeclaration(expected) => {
            let recovered = refusal
                .source()
                .and_then(|err| err.downcast_ref::<IngestDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        NpmIngestSettingsError::PackageHostDeclaration(expected) => {
            let recovered = refusal
                .source()
                .and_then(|err| err.downcast_ref::<PackageHostDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        NpmIngestSettingsError::UnknownIdentifierName { .. }
        | NpmIngestSettingsError::UnknownWireCode { .. }
        | NpmIngestSettingsError::InvalidPreParseCeiling { .. }
        | NpmIngestSettingsError::EmptySettingsDocument
        | NpmIngestSettingsError::SettingsDocumentExceedsPreParseCeiling { .. }
        | NpmIngestSettingsError::MalformedSettingsJson { .. }
        | NpmIngestSettingsError::SettingsDocumentNotObject
        | NpmIngestSettingsError::TooManySettingsFields { .. }
        | NpmIngestSettingsError::NestedSettingsValueForbidden { .. }
        | NpmIngestSettingsError::UnknownSettingField { .. }
        | NpmIngestSettingsError::MissingRequiredField { .. }
        | NpmIngestSettingsError::InvalidFieldType { .. }
        | NpmIngestSettingsError::FieldIntegerOutOfRange { .. }
        | NpmIngestSettingsError::UnsupportedSchemaVersion { .. } => {
            assert!(refusal.source().is_none());
        }
    }
}

fn exercise_settings_admission(data: &[u8], seed: &[u8; 32]) {
    let deps = NpmIngestSettingsAdmissionDeps {};
    let params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );

    match admit_npm_ingest_settings(
        &deps,
        params,
        NpmIngestSettingsDocumentPayload::RawJsonBytes {
            raw_bytes: data.to_vec(),
        },
    ) {
        Ok(settings) => {
            assert!(data.len() <= MAX_NPM_INGEST_SETTINGS_JSON_BYTES);
            assert_eq!(settings.schema_version(), NpmIngestSettingsSchemaVersion::V1);
        }
        Err(refusal) => assert_refusal_invariants(&refusal),
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        match admit_npm_ingest_settings(
            &deps,
            params,
            NpmIngestSettingsDocumentPayload::JsonValue { document: value },
        ) {
            Ok(settings) => {
                assert_eq!(settings.schema_version(), NpmIngestSettingsSchemaVersion::V1);
            }
            Err(refusal) => assert_refusal_invariants(&refusal),
        }
    }

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_malformed_npm_ingest_settings_bytes().new_tree(&mut runner) {
        let outcome = admit_npm_ingest_settings(
            &deps,
            params,
            NpmIngestSettingsDocumentPayload::RawJsonBytes {
                raw_bytes: tree.current(),
            },
        );
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert_refusal_invariants(&refusal);
        }
    }
    if let Ok(tree) = arb_malformed_npm_ingest_settings_value().new_tree(&mut runner) {
        let outcome = admit_npm_ingest_settings(
            &deps,
            params,
            NpmIngestSettingsDocumentPayload::JsonValue {
                document: tree.current(),
            },
        );
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert_refusal_invariants(&refusal);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_closed_identifiers(bounded);
    exercise_settings_admission(bounded, &seed);
});
