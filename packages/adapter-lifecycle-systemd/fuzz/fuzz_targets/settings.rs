//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_lifecycle_systemd::settings` public and `test-support` boundary admissions (`admit_systemd_lifecycle_settings_bytes`, `admit_systemd_lifecycle_settings`, and `try_from_name`/`try_from_wire_code` across all four closed enums), seeded from `arb_malformed_systemd_lifecycle_settings_bytes` and persisted `SystemdLifecycleSettingsRegressionCase` fixtures (`XA-01`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000`, cadence: owned exclusively by `orchestrate`-dispatched `run-checks`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_lifecycle_systemd::settings::{
    AdmitSystemdLifecycleSettingsBytesDepsOverrides,
    AdmitSystemdLifecycleSettingsBytesParamsOverrides, AdmitSystemdLifecycleSettingsDepsOverrides,
    AdmitSystemdLifecycleSettingsParamsOverrides, SystemdLifecycleSettingsError,
    SystemdSettingsDomain, SystemdSettingsField, SystemdSettingsSchemaVersion,
    SystemdSettingsValueKind, admit_systemd_lifecycle_settings,
    admit_systemd_lifecycle_settings_bytes, arb_malformed_systemd_lifecycle_settings_bytes,
    build_admit_systemd_lifecycle_settings_bytes_deps,
    build_admit_systemd_lifecycle_settings_bytes_params,
    build_admit_systemd_lifecycle_settings_deps, build_admit_systemd_lifecycle_settings_params,
    build_valid_systemd_settings_json_profiles,
    persisted_systemd_lifecycle_settings_regression_cases,
};
use lifecycle_port::declaration::LifecycleDeclarationError;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 65_536;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &SystemdLifecycleSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        SystemdLifecycleSettingsError::Declaration(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<LifecycleDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        SystemdLifecycleSettingsError::EmptySettingsDocument
        | SystemdLifecycleSettingsError::SettingsDocumentExceedsMaximum { .. }
        | SystemdLifecycleSettingsError::MalformedJsonDocument
        | SystemdLifecycleSettingsError::RootMustBeJsonObject
        | SystemdLifecycleSettingsError::UnknownIdentifierName { .. }
        | SystemdLifecycleSettingsError::UnknownWireCode { .. }
        | SystemdLifecycleSettingsError::MissingRequiredField { .. }
        | SystemdLifecycleSettingsError::InvalidFieldType { .. }
        | SystemdLifecycleSettingsError::IntegerOutOfTypeRange { .. }
        | SystemdLifecycleSettingsError::DuplicateListEntry { .. }
        | SystemdLifecycleSettingsError::UnitNamespaceExceedsMaximum { .. }
        | SystemdLifecycleSettingsError::InvalidPosixRootPath { .. }
        | SystemdLifecycleSettingsError::CoincidentRootPaths
        | SystemdLifecycleSettingsError::EmptyAllowedSet { .. }
        | SystemdLifecycleSettingsError::LockLeaseTtlOutOfRange { .. }
        | SystemdLifecycleSettingsError::SupervisorDeadlineOutOfRange { .. }
        | SystemdLifecycleSettingsError::ShutdownGraceOutOfRange { .. }
        | SystemdLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline { .. }
        | SystemdLifecycleSettingsError::RetryAttemptsOutOfRange { .. }
        | SystemdLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries
        | SystemdLifecycleSettingsError::MissingRetryBackoffForRetries { .. }
        | SystemdLifecycleSettingsError::RetryBaseBackoffOutOfRange { .. }
        | SystemdLifecycleSettingsError::RetryMaxBackoffOutOfRange { .. }
        | SystemdLifecycleSettingsError::RetryMaxBackoffPrecedesBase { .. }
        | SystemdLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline { .. } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_admit_systemd_lifecycle_settings_deps(
            AdmitSystemdLifecycleSettingsDepsOverrides::default(),
        );
        let params = build_admit_systemd_lifecycle_settings_params(
            AdmitSystemdLifecycleSettingsParamsOverrides::default(),
        );
        for profile in build_valid_systemd_settings_json_profiles() {
            assert!(admit_systemd_lifecycle_settings(&deps, params, &profile).is_ok());
        }

        let bytes_deps = build_admit_systemd_lifecycle_settings_bytes_deps(
            AdmitSystemdLifecycleSettingsBytesDepsOverrides::default(),
        );
        let bytes_params = build_admit_systemd_lifecycle_settings_bytes_params(
            AdmitSystemdLifecycleSettingsBytesParamsOverrides::default(),
        );
        for case in persisted_systemd_lifecycle_settings_regression_cases() {
            let outcome =
                admit_systemd_lifecycle_settings_bytes(&bytes_deps, bytes_params, &case.raw_bytes);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let strategy = arb_malformed_systemd_lifecycle_settings_bytes();
        let mut runner = TestRunner::deterministic();
        for _ in 0..16 {
            let tree = strategy.new_tree(&mut runner);
            assert!(tree.is_ok());
            if let Ok(valid_tree) = tree {
                let sample = valid_tree.current();
                if let Err(refusal) =
                    admit_systemd_lifecycle_settings_bytes(&bytes_deps, bytes_params, &sample)
                {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fn exercise_closed_enum_boundaries(data: &[u8]) {
    if let Some(&code) = data.first() {
        match SystemdSettingsDomain::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match SystemdSettingsSchemaVersion::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match SystemdSettingsField::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match SystemdSettingsValueKind::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        match SystemdSettingsDomain::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match SystemdSettingsSchemaVersion::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match SystemdSettingsField::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match SystemdSettingsValueKind::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_admission(data: &[u8]) {
    let bytes_deps = build_admit_systemd_lifecycle_settings_bytes_deps(
        AdmitSystemdLifecycleSettingsBytesDepsOverrides::default(),
    );
    let bytes_params = build_admit_systemd_lifecycle_settings_bytes_params(
        AdmitSystemdLifecycleSettingsBytesParamsOverrides::default(),
    );
    match admit_systemd_lifecycle_settings_bytes(&bytes_deps, bytes_params, data) {
        Ok(settings) => {
            assert!(settings.require_private_tmp());
            assert!(settings.require_no_new_privileges());
            assert!(settings.forbid_shell_unit_execution());
            assert!(
                settings.systemctl_shutdown_grace_millis() <= settings.supervisor_deadline_millis()
            );
        }
        Err(refusal) => assert_error_invariants(&refusal),
    }

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let deps = build_admit_systemd_lifecycle_settings_deps(
            AdmitSystemdLifecycleSettingsDepsOverrides::default(),
        );
        let params = build_admit_systemd_lifecycle_settings_params(
            AdmitSystemdLifecycleSettingsParamsOverrides::default(),
        );
        if let Err(refusal) = admit_systemd_lifecycle_settings(&deps, params, &value) {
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
