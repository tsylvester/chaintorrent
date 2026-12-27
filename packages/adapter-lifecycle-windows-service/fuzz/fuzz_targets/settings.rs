//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_lifecycle_windows_service::settings` public and `test-support` boundary admissions (`admit_windows_service_lifecycle_settings_bytes`, `admit_windows_service_lifecycle_settings`, and `try_from_name`/`try_from_wire_code` across all four closed enums), seeded from `arb_malformed_windows_service_lifecycle_settings_bytes` and persisted `WindowsServiceLifecycleSettingsRegressionCase` fixtures (`XA-01`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000`, cadence: owned exclusively by `orchestrate`-dispatched `run-checks`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_lifecycle_windows_service::settings::{
    AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides,
    AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides,
    AdmitWindowsServiceLifecycleSettingsDepsOverrides,
    AdmitWindowsServiceLifecycleSettingsParamsOverrides, WindowsServiceLifecycleSettingsError,
    WindowsServiceSettingsDomain, WindowsServiceSettingsField, WindowsServiceSettingsSchemaVersion,
    WindowsServiceSettingsValueKind, admit_windows_service_lifecycle_settings,
    admit_windows_service_lifecycle_settings_bytes,
    arb_malformed_windows_service_lifecycle_settings_bytes,
    build_admit_windows_service_lifecycle_settings_bytes_deps,
    build_admit_windows_service_lifecycle_settings_bytes_params,
    build_admit_windows_service_lifecycle_settings_deps,
    build_admit_windows_service_lifecycle_settings_params,
    build_valid_windows_service_settings_json_profiles,
    persisted_windows_service_lifecycle_settings_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use lifecycle_port::declaration::LifecycleDeclarationError;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 65_536;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &WindowsServiceLifecycleSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        WindowsServiceLifecycleSettingsError::Declaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<LifecycleDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        WindowsServiceLifecycleSettingsError::EmptySettingsDocument
        | WindowsServiceLifecycleSettingsError::SettingsDocumentExceedsMaximum { .. }
        | WindowsServiceLifecycleSettingsError::MalformedJsonDocument
        | WindowsServiceLifecycleSettingsError::RootMustBeJsonObject
        | WindowsServiceLifecycleSettingsError::UnknownIdentifierName { .. }
        | WindowsServiceLifecycleSettingsError::UnknownWireCode { .. }
        | WindowsServiceLifecycleSettingsError::MissingRequiredField { .. }
        | WindowsServiceLifecycleSettingsError::InvalidFieldType { .. }
        | WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange { .. }
        | WindowsServiceLifecycleSettingsError::DuplicateListEntry { .. }
        | WindowsServiceLifecycleSettingsError::ServiceNamePrefixExceedsMaximum { .. }
        | WindowsServiceLifecycleSettingsError::InvalidWindowsLockRootPath
        | WindowsServiceLifecycleSettingsError::EmptyAllowedLockScopes
        | WindowsServiceLifecycleSettingsError::LockLeaseTtlOutOfRange { .. }
        | WindowsServiceLifecycleSettingsError::SupervisorDeadlineOutOfRange { .. }
        | WindowsServiceLifecycleSettingsError::ShutdownGraceOutOfRange { .. }
        | WindowsServiceLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline { .. }
        | WindowsServiceLifecycleSettingsError::RetryAttemptsOutOfRange { .. }
        | WindowsServiceLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries
        | WindowsServiceLifecycleSettingsError::MissingRetryBackoffForRetries { .. }
        | WindowsServiceLifecycleSettingsError::RetryBaseBackoffOutOfRange { .. }
        | WindowsServiceLifecycleSettingsError::RetryMaxBackoffOutOfRange { .. }
        | WindowsServiceLifecycleSettingsError::RetryMaxBackoffPrecedesBase { .. }
        | WindowsServiceLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
            ..
        } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_windows_service_lifecycle_settings_deps(
            AdmitWindowsServiceLifecycleSettingsDepsOverrides::default(),
        );
        let params = build_admit_windows_service_lifecycle_settings_params(
            AdmitWindowsServiceLifecycleSettingsParamsOverrides::default(),
        );
        for profile in build_valid_windows_service_settings_json_profiles() {
            assert!(admit_windows_service_lifecycle_settings(&deps, params, &profile).is_ok());
        }

        let bytes_deps = build_admit_windows_service_lifecycle_settings_bytes_deps(
            AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides::default(),
        );
        let bytes_params = build_admit_windows_service_lifecycle_settings_bytes_params(
            AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides::default(),
        );
        for case in persisted_windows_service_lifecycle_settings_regression_cases() {
            let outcome = admit_windows_service_lifecycle_settings_bytes(
                &bytes_deps,
                bytes_params,
                &case.raw_bytes,
            );
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let strategy = arb_malformed_windows_service_lifecycle_settings_bytes();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            let tree = strategy.new_tree(&mut runner);
            assert!(tree.is_ok());
            if let Ok(valid_tree) = tree {
                let sample = valid_tree.current();
                if let Err(refusal) = admit_windows_service_lifecycle_settings_bytes(
                    &bytes_deps,
                    bytes_params,
                    &sample,
                ) {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fn exercise_closed_enum_boundaries(data: &[u8]) {
    if let Some(&code) = data.first() {
        match WindowsServiceSettingsDomain::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsServiceSettingsSchemaVersion::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsServiceSettingsField::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsServiceSettingsValueKind::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        match WindowsServiceSettingsDomain::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsServiceSettingsSchemaVersion::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsServiceSettingsField::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match WindowsServiceSettingsValueKind::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_admission(data: &[u8]) {
    let bytes_deps = build_admit_windows_service_lifecycle_settings_bytes_deps(
        AdmitWindowsServiceLifecycleSettingsBytesDepsOverrides::default(),
    );
    let bytes_params = build_admit_windows_service_lifecycle_settings_bytes_params(
        AdmitWindowsServiceLifecycleSettingsBytesParamsOverrides::default(),
    );
    match admit_windows_service_lifecycle_settings_bytes(&bytes_deps, bytes_params, data) {
        Ok(settings) => {
            assert!(settings.forbid_interactive_desktop());
            assert!(settings.require_quoted_binary_path());
            assert!(settings.forbid_shell_execution());
            assert!(settings.scm_shutdown_grace_millis() <= settings.supervisor_deadline_millis());
        }
        Err(refusal) => assert_error_invariants(&refusal),
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let deps = build_admit_windows_service_lifecycle_settings_deps(
            AdmitWindowsServiceLifecycleSettingsDepsOverrides::default(),
        );
        let params = build_admit_windows_service_lifecycle_settings_params(
            AdmitWindowsServiceLifecycleSettingsParamsOverrides::default(),
        );
        if let Err(refusal) = admit_windows_service_lifecycle_settings(&deps, params, &value) {
            assert_error_invariants(&refusal);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_enum_boundaries(bounded);
    exercise_settings_admission(bounded);
});
