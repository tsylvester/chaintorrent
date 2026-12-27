//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_lifecycle_scheduled_task::settings` public and `test-support` boundary admissions (`admit_scheduled_task_settings`, `ScheduledTaskFolderPrefix::try_new`, `ScheduledTaskLockRoot::try_new`, and `try_from_name`/`try_from_wire_code` across all three closed identifiers), seeded from `arb_malformed_scheduled_task_settings_document` and persisted `ScheduledTaskSettingsRegressionCase` fixtures (`XA-01`).
//!
//! Configuration: `-max_len=8192 -runs=50000 -max_total_time=30`, cadence: owned exclusively by `orchestrate`-dispatched `run-checks`.

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_lifecycle_scheduled_task::settings::{
    SCHEDULED_TASK_HOST_PLATFORM, SCHEDULED_TASK_LIFECYCLE_IDENTIFIER, SCHEDULED_TASK_LOCK_SCOPE,
    SCHEDULED_TASK_PRIVILEGE_SCOPE, ScheduledTaskFolderPrefix,
    ScheduledTaskFolderPrefixConstructorParams, ScheduledTaskLockRoot,
    ScheduledTaskLockRootConstructorParams, ScheduledTaskSettingsAdmissionDepsOverrides,
    ScheduledTaskSettingsAdmissionParamsOverrides, ScheduledTaskSettingsDomain,
    ScheduledTaskSettingsError, ScheduledTaskSettingsField, ScheduledTaskSettingsSchemaVersion,
    admit_scheduled_task_settings, arb_malformed_scheduled_task_settings_document,
    arb_valid_scheduled_task_settings_document, build_scheduled_task_settings_admission_deps,
    build_scheduled_task_settings_admission_params,
    persisted_scheduled_task_settings_regression_cases,
};
use lifecycle_port::declaration::LifecycleDeclarationError;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

const MAX_FUZZ_INPUT_BYTES: usize = 8_192;

static SEED_CORPUS_REPLAY: Once = Once::new();

fn assert_error_invariants(error: &ScheduledTaskSettingsError) {
    assert!(!error.to_string().is_empty());
    match error {
        ScheduledTaskSettingsError::InvalidTaskName(expected) => {
            let recovered = error
                .source()
                .and_then(|source| source.downcast_ref::<LifecycleDeclarationError>());
            assert_eq!(recovered, Some(expected));
        }
        ScheduledTaskSettingsError::DocumentExceedsMaxDepth { .. }
        | ScheduledTaskSettingsError::DocumentExceedsMaxNodes { .. }
        | ScheduledTaskSettingsError::DocumentExceedsMaxBytes { .. }
        | ScheduledTaskSettingsError::DocumentNotObject
        | ScheduledTaskSettingsError::ObjectExceedsMaxKeys { .. }
        | ScheduledTaskSettingsError::UnknownField { .. }
        | ScheduledTaskSettingsError::MissingRequiredField { .. }
        | ScheduledTaskSettingsError::InvalidFieldType { .. }
        | ScheduledTaskSettingsError::UnknownIdentifierName { .. }
        | ScheduledTaskSettingsError::UnknownWireCode { .. }
        | ScheduledTaskSettingsError::InvalidTaskFolderPrefix { .. }
        | ScheduledTaskSettingsError::InvalidLockRoot { .. }
        | ScheduledTaskSettingsError::SupervisorDeadlineOutOfBounds { .. }
        | ScheduledTaskSettingsError::RetryAttemptsOutOfBounds { .. }
        | ScheduledTaskSettingsError::RetryBackoffOutOfBounds { .. }
        | ScheduledTaskSettingsError::BackoffRangeInverted { .. }
        | ScheduledTaskSettingsError::BackoffExceedsSupervisorDeadline { .. } => {
            assert!(error.source().is_none());
        }
    }
}

fn replay_seeded_corpus_once() {
    SEED_CORPUS_REPLAY.call_once(|| {
        let deps = build_scheduled_task_settings_admission_deps(
            ScheduledTaskSettingsAdmissionDepsOverrides::default(),
        );
        let params = build_scheduled_task_settings_admission_params(
            ScheduledTaskSettingsAdmissionParamsOverrides::default(),
        );

        for case in persisted_scheduled_task_settings_regression_cases() {
            let outcome = admit_scheduled_task_settings(&deps, params, case.payload);
            assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
        }

        let valid_strategy = arb_valid_scheduled_task_settings_document();
        let malformed_strategy = arb_malformed_scheduled_task_settings_document();
        let mut runner = TestRunner::deterministic();

        for _ in 0..16 {
            if let Ok(tree) = valid_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                assert!(admit_scheduled_task_settings(&deps, params, sample).is_ok());
            }
            if let Ok(tree) = malformed_strategy.new_tree(&mut runner) {
                let sample = tree.current();
                if let Err(refusal) = admit_scheduled_task_settings(&deps, params, sample) {
                    assert_error_invariants(&refusal);
                }
            }
        }
    });
}

fn exercise_closed_identifiers_and_value_objects(data: &[u8]) {
    if let Some(&code) = data.first() {
        match ScheduledTaskSettingsDomain::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match ScheduledTaskSettingsSchemaVersion::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match ScheduledTaskSettingsField::try_from_wire_code(code) {
            Ok(variant) => assert_eq!(variant.wire_code(), code),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        match ScheduledTaskSettingsDomain::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match ScheduledTaskSettingsSchemaVersion::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match ScheduledTaskSettingsField::try_from_name(text) {
            Ok(variant) => assert_eq!(variant.name(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match ScheduledTaskFolderPrefix::try_new(ScheduledTaskFolderPrefixConstructorParams {
            prefix: text.to_owned(),
        }) {
            Ok(valid) => assert_eq!(valid.as_str(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
        match ScheduledTaskLockRoot::try_new(ScheduledTaskLockRootConstructorParams {
            root: text.to_owned(),
        }) {
            Ok(valid) => assert_eq!(valid.as_str(), text),
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fn exercise_settings_admission(data: &[u8]) {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let deps = build_scheduled_task_settings_admission_deps(
            ScheduledTaskSettingsAdmissionDepsOverrides::default(),
        );
        let params = build_scheduled_task_settings_admission_params(
            ScheduledTaskSettingsAdmissionParamsOverrides::default(),
        );
        match admit_scheduled_task_settings(&deps, params, value) {
            Ok(settings) => {
                assert_eq!(
                    settings.lifecycle_identifier(),
                    SCHEDULED_TASK_LIFECYCLE_IDENTIFIER
                );
                assert_eq!(settings.host_platform(), SCHEDULED_TASK_HOST_PLATFORM);
                assert_eq!(settings.privilege_scope(), SCHEDULED_TASK_PRIVILEGE_SCOPE);
                assert_eq!(settings.lock_scope(), SCHEDULED_TASK_LOCK_SCOPE);
                assert!(
                    settings.initial_retry_backoff_millis() <= settings.max_retry_backoff_millis()
                );
                assert!(
                    settings.max_retry_backoff_millis() <= settings.supervisor_deadline_millis()
                );
            }
            Err(refusal) => assert_error_invariants(&refusal),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_seeded_corpus_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_identifiers_and_value_objects(bounded);
    exercise_settings_admission(bounded);
});
