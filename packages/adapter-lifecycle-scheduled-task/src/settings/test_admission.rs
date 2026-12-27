//! Field-bound, cross-field, default/explicit admission, persisted regression replay, and seeded property tests for [`super`].

use std::error::Error;

use lifecycle_port::declaration::{
    LifecycleDeclarationError, MAX_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS,
};
use proptest::test_runner::{Config, TestRunner};
use serde_json::json;

use super::{
    DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_RETRY_BACKOFF_MILLIS, DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX,
    DEFAULT_SCHEDULED_TASK_NAME, DEFAULT_SUPERVISOR_DEADLINE_MILLIS, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MILLIS, MIN_RETRY_BACKOFF_MILLIS, SCHEDULED_TASK_HOST_PLATFORM,
    SCHEDULED_TASK_LIFECYCLE_IDENTIFIER, SCHEDULED_TASK_LOCK_SCOPE, SCHEDULED_TASK_PRIVILEGE_SCOPE,
    ScheduledTaskSettingsAdmissionDepsOverrides, ScheduledTaskSettingsAdmissionParamsOverrides,
    ScheduledTaskSettingsDocumentOverrides, ScheduledTaskSettingsError, ScheduledTaskSettingsField,
    ScheduledTaskSettingsSchemaVersion, TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
    admit_scheduled_task_settings, arb_malformed_scheduled_task_settings_document,
    arb_valid_scheduled_task_settings_document, build_scheduled_task_lifecycle_settings,
    build_scheduled_task_settings_admission_deps, build_scheduled_task_settings_admission_params,
    build_valid_scheduled_task_settings_document,
    persisted_scheduled_task_settings_regression_cases,
};

// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-REFUSE-INVALID-TASK-NAME, BRANCH-ADMIT-REFUSE-INVALID-TASK-FOLDER-PREFIX, BRANCH-ADMIT-REFUSE-INVALID-LOCK-ROOT, BRANCH-ADMIT-REFUSE-SUPERVISOR-DEADLINE-OUT-OF-BOUNDS, BRANCH-ADMIT-REFUSE-RETRY-ATTEMPTS-OUT-OF-BOUNDS, BRANCH-ADMIT-REFUSE-RETRY-BACKOFF-OUT-OF-BOUNDS, BRANCH-ADMIT-REFUSE-BACKOFF-RANGE-INVERTED, BRANCH-ADMIT-REFUSE-BACKOFF-EXCEEDS-SUPERVISOR-DEADLINE
// Contract: Field and cross-field validation refuses invalid task names (preserving LifecycleDeclarationError), invalid prefixes/lock roots, out-of-bounds deadlines/retries/backoffs, inverted backoff ranges, and backoffs exceeding the supervisor deadline.
// Arrange: deps/params and one document per domain and cross-field refusal branch.
// Act: invoke admit_scheduled_task_settings on each document and inspect Error::source on InvalidTaskName.
// Assert: exact whole-error equality on every refusal and downcastable LifecycleDeclarationError source on InvalidTaskName.
#[test]
fn admit_refuses_invalid_field_values_and_cross_field_bounds() {
    // Arrange
    let deps = build_scheduled_task_settings_admission_deps(
        ScheduledTaskSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_scheduled_task_settings_admission_params(
        ScheduledTaskSettingsAdmissionParamsOverrides::default(),
    );
    let invalid_task_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "task_name": "Bad..Name",
    });
    let invalid_prefix_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "task_folder_prefix": "NoLeadingSlash",
    });
    let invalid_lock_doc = json!({
        "schema_version": "v1",
        "lock_root": "C:\\",
    });
    let low_deadline_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "supervisor_deadline_millis": MIN_LIFECYCLE_DEADLINE_MILLIS.saturating_sub(1),
    });
    let high_deadline_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "supervisor_deadline_millis": MAX_LIFECYCLE_DEADLINE_MILLIS.saturating_add(1),
    });
    let high_retries_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "max_retry_attempts": u64::from(MAX_RETRY_ATTEMPTS).saturating_add(1),
    });
    let low_initial_backoff_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "initial_retry_backoff_millis": MIN_RETRY_BACKOFF_MILLIS.saturating_sub(1),
    });
    let high_max_backoff_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "max_retry_backoff_millis": MAX_RETRY_BACKOFF_MILLIS.saturating_add(1),
    });
    let inverted_backoff_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "initial_retry_backoff_millis": 500,
        "max_retry_backoff_millis": 200,
    });
    let backoff_exceeds_deadline_doc = json!({
        "schema_version": "v1",
        "lock_root": TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT,
        "supervisor_deadline_millis": 1_000,
        "initial_retry_backoff_millis": 100,
        "max_retry_backoff_millis": 2_000,
    });

    // Act
    let task_res = admit_scheduled_task_settings(&deps, params, invalid_task_doc);
    let prefix_res = admit_scheduled_task_settings(&deps, params, invalid_prefix_doc);
    let lock_res = admit_scheduled_task_settings(&deps, params, invalid_lock_doc);
    let low_deadline_res = admit_scheduled_task_settings(&deps, params, low_deadline_doc);
    let high_deadline_res = admit_scheduled_task_settings(&deps, params, high_deadline_doc);
    let high_retries_res = admit_scheduled_task_settings(&deps, params, high_retries_doc);
    let low_init_res = admit_scheduled_task_settings(&deps, params, low_initial_backoff_doc);
    let high_max_res = admit_scheduled_task_settings(&deps, params, high_max_backoff_doc);
    let inverted_res = admit_scheduled_task_settings(&deps, params, inverted_backoff_doc);
    let exceeds_res = admit_scheduled_task_settings(&deps, params, backoff_exceeds_deadline_doc);

    // Assert
    let expected_inner = LifecycleDeclarationError::InvalidUnitName { byte_length: 9 };
    assert_eq!(
        task_res,
        Err(ScheduledTaskSettingsError::InvalidTaskName(
            expected_inner.clone()
        ))
    );
    if let Err(err) = task_res {
        let downcast = err
            .source()
            .and_then(|src| src.downcast_ref::<LifecycleDeclarationError>());
        assert_eq!(downcast, Some(&expected_inner));
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(
        prefix_res,
        Err(ScheduledTaskSettingsError::InvalidTaskFolderPrefix { byte_length: 14 })
    );
    assert_eq!(
        lock_res,
        Err(ScheduledTaskSettingsError::InvalidLockRoot { byte_length: 3 })
    );
    assert_eq!(
        low_deadline_res,
        Err(ScheduledTaskSettingsError::SupervisorDeadlineOutOfBounds {
            supervisor_deadline_millis: 499,
            min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
            max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        high_deadline_res,
        Err(ScheduledTaskSettingsError::SupervisorDeadlineOutOfBounds {
            supervisor_deadline_millis: 300_001,
            min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
            max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        high_retries_res,
        Err(ScheduledTaskSettingsError::RetryAttemptsOutOfBounds {
            max_retry_attempts: 9,
            max_allowed: MAX_RETRY_ATTEMPTS,
        })
    );
    assert_eq!(
        low_init_res,
        Err(ScheduledTaskSettingsError::RetryBackoffOutOfBounds {
            field: ScheduledTaskSettingsField::InitialRetryBackoffMillis,
            backoff_millis: 49,
            min_millis: MIN_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        high_max_res,
        Err(ScheduledTaskSettingsError::RetryBackoffOutOfBounds {
            field: ScheduledTaskSettingsField::MaxRetryBackoffMillis,
            backoff_millis: 30_001,
            min_millis: MIN_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        inverted_res,
        Err(ScheduledTaskSettingsError::BackoffRangeInverted {
            initial_retry_backoff_millis: 500,
            max_retry_backoff_millis: 200,
        })
    );
    assert_eq!(
        exceeds_res,
        Err(
            ScheduledTaskSettingsError::BackoffExceedsSupervisorDeadline {
                max_retry_backoff_millis: 2_000,
                supervisor_deadline_millis: 1_000,
            }
        )
    );
}

// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS, BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OVERRIDES
// Contract: Valid minimal documents populate fail-closed defaults and valid full documents preserve explicit overrides alongside fixed Windows UserPersistent constants.
// Arrange: minimal default document and explicit override document built via test-support builders.
// Act: admit both through admit_scheduled_task_settings and build_scheduled_task_lifecycle_settings.
// Assert: all fixed-identity and admitted-field accessors return exact expected values.
#[test]
fn admit_succeeds_with_defaults_and_explicit_overrides() {
    // Arrange
    let deps = build_scheduled_task_settings_admission_deps(
        ScheduledTaskSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_scheduled_task_settings_admission_params(
        ScheduledTaskSettingsAdmissionParamsOverrides::default(),
    );
    let default_doc = build_valid_scheduled_task_settings_document(
        ScheduledTaskSettingsDocumentOverrides::default(),
    );
    let explicit_doc =
        build_valid_scheduled_task_settings_document(ScheduledTaskSettingsDocumentOverrides {
            task_name: Some("ct.worker-01".to_owned()),
            task_folder_prefix: Some("\\ChainTorrent\\Worker".to_owned()),
            lock_root: Some("D:\\Holder\\Locks".to_owned()),
            supervisor_deadline_millis: Some(45_000),
            max_retry_attempts: Some(4),
            initial_retry_backoff_millis: Some(250),
            max_retry_backoff_millis: Some(5_000),
            ..ScheduledTaskSettingsDocumentOverrides::default()
        });

    // Act
    let defaulted = admit_scheduled_task_settings(&deps, params, default_doc);
    let explicit = admit_scheduled_task_settings(&deps, params, explicit_doc);
    let helper_built =
        build_scheduled_task_lifecycle_settings(ScheduledTaskSettingsDocumentOverrides::default());

    // Assert
    assert!(defaulted.is_ok());
    if let Ok(settings) = defaulted {
        assert_eq!(settings, helper_built);
        assert_eq!(
            settings.lifecycle_identifier(),
            SCHEDULED_TASK_LIFECYCLE_IDENTIFIER
        );
        assert_eq!(settings.host_platform(), SCHEDULED_TASK_HOST_PLATFORM);
        assert_eq!(settings.privilege_scope(), SCHEDULED_TASK_PRIVILEGE_SCOPE);
        assert_eq!(settings.lock_scope(), SCHEDULED_TASK_LOCK_SCOPE);
        assert_eq!(
            settings.schema_version(),
            ScheduledTaskSettingsSchemaVersion::V1
        );
        assert_eq!(settings.task_name().as_str(), DEFAULT_SCHEDULED_TASK_NAME);
        assert_eq!(
            settings.task_folder_prefix().as_str(),
            DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX
        );
        assert_eq!(
            settings.lock_root().as_str(),
            TEST_DEFAULT_SCHEDULED_TASK_LOCK_ROOT
        );
        assert_eq!(
            settings.supervisor_deadline_millis(),
            DEFAULT_SUPERVISOR_DEADLINE_MILLIS
        );
        assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
        assert_eq!(
            settings.initial_retry_backoff_millis(),
            DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS
        );
        assert_eq!(
            settings.max_retry_backoff_millis(),
            DEFAULT_MAX_RETRY_BACKOFF_MILLIS
        );
    }

    assert!(explicit.is_ok());
    if let Ok(settings) = explicit {
        assert_eq!(
            settings.lifecycle_identifier(),
            SCHEDULED_TASK_LIFECYCLE_IDENTIFIER
        );
        assert_eq!(settings.host_platform(), SCHEDULED_TASK_HOST_PLATFORM);
        assert_eq!(settings.privilege_scope(), SCHEDULED_TASK_PRIVILEGE_SCOPE);
        assert_eq!(settings.lock_scope(), SCHEDULED_TASK_LOCK_SCOPE);
        assert_eq!(
            settings.schema_version(),
            ScheduledTaskSettingsSchemaVersion::V1
        );
        assert_eq!(settings.task_name().as_str(), "ct.worker-01");
        assert_eq!(
            settings.task_folder_prefix().as_str(),
            "\\ChainTorrent\\Worker"
        );
        assert_eq!(settings.lock_root().as_str(), "D:\\Holder\\Locks");
        assert_eq!(settings.supervisor_deadline_millis(), 45_000);
        assert_eq!(settings.max_retry_attempts(), 4);
        assert_eq!(settings.initial_retry_backoff_millis(), 250);
        assert_eq!(settings.max_retry_backoff_millis(), 5_000);
    }
}

// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS, BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OVERRIDES
// Contract: Persisted regression fixtures replay with exact expected errors and seeded proptest valid/malformed generators strictly succeed and fail closed respectively.
// Arrange: persisted_scheduled_task_settings_regression_cases and deterministic proptest runners over valid and malformed generators.
// Act: replay every regression fixture and run seeded proptest cases for both generators.
// Assert: every regression fixture matches its exact expected error with non-empty Display, every valid sample succeeds, and every malformed sample returns Err.
#[test]
fn regression_corpus_and_seeded_proptest_generators_hold() {
    // Arrange
    let deps = build_scheduled_task_settings_admission_deps(
        ScheduledTaskSettingsAdmissionDepsOverrides::default(),
    );
    let params = build_scheduled_task_settings_admission_params(
        ScheduledTaskSettingsAdmissionParamsOverrides::default(),
    );
    let cases = persisted_scheduled_task_settings_regression_cases();

    // Act
    let replay_outcomes: Vec<_> = cases
        .into_iter()
        .map(|case| {
            let outcome = admit_scheduled_task_settings(&deps, params, case.payload);
            (case.label, case.expected_error, outcome)
        })
        .collect();

    let mut runner = TestRunner::new(Config {
        cases: 64,
        ..Config::default()
    });
    let valid_run = runner.run(&arb_valid_scheduled_task_settings_document(), |doc| {
        let outcome = admit_scheduled_task_settings(&deps, params, doc);
        assert!(outcome.is_ok());
        if let Ok(settings) = outcome {
            assert!(settings.initial_retry_backoff_millis() <= settings.max_retry_backoff_millis());
            assert!(settings.max_retry_backoff_millis() <= settings.supervisor_deadline_millis());
        }
        Ok(())
    });
    let malformed_run = runner.run(&arb_malformed_scheduled_task_settings_document(), |doc| {
        let outcome = admit_scheduled_task_settings(&deps, params, doc);
        assert!(outcome.is_err());
        if let Err(err) = outcome {
            assert!(!err.to_string().is_empty());
        }
        Ok(())
    });

    // Assert
    for (label, expected_error, outcome) in replay_outcomes {
        assert_eq!(outcome, Err(expected_error), "case {label}");
        if let Err(err) = outcome {
            assert!(!err.to_string().is_empty());
        }
    }
    assert!(valid_run.is_ok());
    assert!(malformed_run.is_ok());
}
