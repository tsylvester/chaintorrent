//! Unit tests covering `PreParseIntakeBoundsConfig` and `AdapterDeadlinesAndRetriesConfig` in [`super`].

use claim_verifier_port::declaration::MAX_RETRY_ATTEMPTS;
use ingest_port::declaration::{
    MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_BACKOFF_MILLIS, MIN_INGEST_DEADLINE_MILLIS,
    MIN_INGEST_RETRY_BACKOFF_MILLIS,
};
use ipc_port::declaration::{MAX_PRE_PARSE_FRAME_BYTES, MIN_PRE_PARSE_FRAME_BYTES};
use package_host_port::declaration::{
    MAX_PRE_PARSE_REQUEST_CEILING_BYTES, MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
};

use super::{
    AdapterDeadlinesAndRetriesConfig, AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SHUTDOWN_DRAIN_DEADLINE_MILLIS, MIN_SETTINGS_DOCUMENT_BYTES,
    MIN_SHUTDOWN_DRAIN_DEADLINE_MILLIS, PreParseIntakeBoundsConfig,
    PreParseIntakeBoundsConfigConstructorParamsOverrides, SettingsBoundFieldKind,
    SettingsDeclarationError, build_adapter_deadlines_and_retries_config,
    build_adapter_deadlines_and_retries_config_constructor_params,
    build_pre_parse_intake_bounds_config, build_pre_parse_intake_bounds_config_constructor_params,
};

/// Covers: ST-01, IC-04, BRANCH-PRE-PARSE-BOUNDS-OUT-OF-BOUNDS, BRANCH-PRE-PARSE-BOUNDS-VALID, BRANCH-ADAPTER-DEADLINES-OUT-OF-BOUNDS, BRANCH-ADAPTER-DEADLINES-VALID
/// Contract: PreParseIntakeBoundsConfig and AdapterDeadlinesAndRetriesConfig enforce all upstream-aligned min/max ranges and retry-backoff-within-deadline invariants fail-closed while admitting zero retries even when backoff exceeds deadline.
/// Arrange: invalid cases across every field of PreParseIntakeBoundsConfig and AdapterDeadlinesAndRetriesConfig plus valid default builders, a zero-retry valid case, and an inclusive backoff == deadline valid case.
/// Act: invoke try_new across every invalid and valid case.
/// Assert: every invalid case returns its exact whole SettingsDeclarationError and valid configs (including zero-retry and backoff == deadline cases) expose exact getter values.
#[test]
fn pre_parse_intake_bounds_and_adapter_deadlines_enforce_upstream_ceilings() {
    // Arrange
    let intake_invalid = [
        (
            "settings_doc_below_min",
            build_pre_parse_intake_bounds_config_constructor_params(
                PreParseIntakeBoundsConfigConstructorParamsOverrides {
                    settings_document_max_bytes: Some(MIN_SETTINGS_DOCUMENT_BYTES - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
                actual: u64::from(MIN_SETTINGS_DOCUMENT_BYTES - 1),
                min_allowed: u64::from(MIN_SETTINGS_DOCUMENT_BYTES),
            },
        ),
        (
            "settings_doc_above_max",
            build_pre_parse_intake_bounds_config_constructor_params(
                PreParseIntakeBoundsConfigConstructorParamsOverrides {
                    settings_document_max_bytes: Some(MAX_SETTINGS_DOCUMENT_BYTES + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::PreParseSettingsDocumentBytes,
                actual: u64::from(MAX_SETTINGS_DOCUMENT_BYTES + 1),
                max_allowed: u64::from(MAX_SETTINGS_DOCUMENT_BYTES),
            },
        ),
        (
            "ipc_frame_below_min",
            build_pre_parse_intake_bounds_config_constructor_params(
                PreParseIntakeBoundsConfigConstructorParamsOverrides {
                    ipc_frame_max_bytes: Some(MIN_PRE_PARSE_FRAME_BYTES - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::PreParseIpcFrameBytes,
                actual: u64::from(MIN_PRE_PARSE_FRAME_BYTES - 1),
                min_allowed: u64::from(MIN_PRE_PARSE_FRAME_BYTES),
            },
        ),
        (
            "ipc_frame_above_max",
            build_pre_parse_intake_bounds_config_constructor_params(
                PreParseIntakeBoundsConfigConstructorParamsOverrides {
                    ipc_frame_max_bytes: Some(MAX_PRE_PARSE_FRAME_BYTES + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::PreParseIpcFrameBytes,
                actual: u64::from(MAX_PRE_PARSE_FRAME_BYTES + 1),
                max_allowed: u64::from(MAX_PRE_PARSE_FRAME_BYTES),
            },
        ),
        (
            "loopback_below_min",
            build_pre_parse_intake_bounds_config_constructor_params(
                PreParseIntakeBoundsConfigConstructorParamsOverrides {
                    loopback_request_max_bytes: Some(MIN_PRE_PARSE_REQUEST_CEILING_BYTES - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::PreParseLoopbackRequestBytes,
                actual: u64::from(MIN_PRE_PARSE_REQUEST_CEILING_BYTES - 1),
                min_allowed: u64::from(MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
            },
        ),
        (
            "loopback_above_max",
            build_pre_parse_intake_bounds_config_constructor_params(
                PreParseIntakeBoundsConfigConstructorParamsOverrides {
                    loopback_request_max_bytes: Some(MAX_PRE_PARSE_REQUEST_CEILING_BYTES + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::PreParseLoopbackRequestBytes,
                actual: u64::from(MAX_PRE_PARSE_REQUEST_CEILING_BYTES + 1),
                max_allowed: u64::from(MAX_PRE_PARSE_REQUEST_CEILING_BYTES),
            },
        ),
    ];
    let adapter_invalid = [
        (
            "deadline_below_min",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    adapter_deadline_millis: Some(MIN_INGEST_DEADLINE_MILLIS - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::AdapterDeadlineMillis,
                actual: MIN_INGEST_DEADLINE_MILLIS - 1,
                min_allowed: MIN_INGEST_DEADLINE_MILLIS,
            },
        ),
        (
            "deadline_above_max",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    adapter_deadline_millis: Some(MAX_INGEST_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::AdapterDeadlineMillis,
                actual: MAX_INGEST_DEADLINE_MILLIS + 1,
                max_allowed: MAX_INGEST_DEADLINE_MILLIS,
            },
        ),
        (
            "retries_above_max",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    max_retry_attempts: Some(MAX_RETRY_ATTEMPTS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::AdapterRetryAttempts,
                actual: u64::from(MAX_RETRY_ATTEMPTS + 1),
                max_allowed: u64::from(MAX_RETRY_ATTEMPTS),
            },
        ),
        (
            "backoff_below_min",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    retry_base_backoff_millis: Some(MIN_INGEST_RETRY_BACKOFF_MILLIS - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::AdapterRetryBackoffMillis,
                actual: MIN_INGEST_RETRY_BACKOFF_MILLIS - 1,
                min_allowed: MIN_INGEST_RETRY_BACKOFF_MILLIS,
            },
        ),
        (
            "backoff_above_max",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    retry_base_backoff_millis: Some(MAX_INGEST_RETRY_BACKOFF_MILLIS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::AdapterRetryBackoffMillis,
                actual: MAX_INGEST_RETRY_BACKOFF_MILLIS + 1,
                max_allowed: MAX_INGEST_RETRY_BACKOFF_MILLIS,
            },
        ),
        (
            "backoff_exceeds_deadline_with_retries",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    adapter_deadline_millis: Some(500),
                    max_retry_attempts: Some(1),
                    retry_base_backoff_millis: Some(1_000),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::RetryBackoffExceedsAdapterDeadline {
                retry_base_backoff_millis: 1_000,
                adapter_deadline_millis: 500,
            },
        ),
        (
            "shutdown_drain_below_min",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    shutdown_drain_deadline_millis: Some(MIN_SHUTDOWN_DRAIN_DEADLINE_MILLIS - 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundBelowMinimum {
                field: SettingsBoundFieldKind::ShutdownDrainDeadlineMillis,
                actual: MIN_SHUTDOWN_DRAIN_DEADLINE_MILLIS - 1,
                min_allowed: MIN_SHUTDOWN_DRAIN_DEADLINE_MILLIS,
            },
        ),
        (
            "shutdown_drain_above_max",
            build_adapter_deadlines_and_retries_config_constructor_params(
                AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
                    shutdown_drain_deadline_millis: Some(MAX_SHUTDOWN_DRAIN_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            SettingsDeclarationError::BoundExceedsMaximum {
                field: SettingsBoundFieldKind::ShutdownDrainDeadlineMillis,
                actual: MAX_SHUTDOWN_DRAIN_DEADLINE_MILLIS + 1,
                max_allowed: MAX_SHUTDOWN_DRAIN_DEADLINE_MILLIS,
            },
        ),
    ];
    let zero_retry_valid = build_adapter_deadlines_and_retries_config_constructor_params(
        AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
            adapter_deadline_millis: Some(500),
            max_retry_attempts: Some(0),
            retry_base_backoff_millis: Some(1_000),
            ..Default::default()
        },
    );

    let equal_backoff_valid = build_adapter_deadlines_and_retries_config_constructor_params(
        AdapterDeadlinesAndRetriesConfigConstructorParamsOverrides {
            adapter_deadline_millis: Some(1_000),
            max_retry_attempts: Some(1),
            retry_base_backoff_millis: Some(1_000),
            ..Default::default()
        },
    );

    // Act
    let intake_results: Vec<_> = intake_invalid
        .into_iter()
        .map(|(label, params, expected)| {
            (label, PreParseIntakeBoundsConfig::try_new(params), expected)
        })
        .collect();
    let adapter_results: Vec<_> = adapter_invalid
        .into_iter()
        .map(|(label, params, expected)| {
            (
                label,
                AdapterDeadlinesAndRetriesConfig::try_new(params),
                expected,
            )
        })
        .collect();
    let intake = build_pre_parse_intake_bounds_config(Default::default());
    let adapter = build_adapter_deadlines_and_retries_config(Default::default());
    let zero_retry = AdapterDeadlinesAndRetriesConfig::try_new(zero_retry_valid);
    let equal_backoff = AdapterDeadlinesAndRetriesConfig::try_new(equal_backoff_valid);

    // Assert
    for (label, actual, expected) in intake_results {
        assert_eq!(actual, Err(expected), "{label}");
    }
    for (label, actual, expected) in adapter_results {
        assert_eq!(actual, Err(expected), "{label}");
    }
    assert_eq!(intake.settings_document_max_bytes(), 262_144);
    assert_eq!(intake.ipc_frame_max_bytes(), 262_144);
    assert_eq!(intake.loopback_request_max_bytes(), 32_768);
    assert_eq!(adapter.adapter_deadline_millis(), 10_000);
    assert_eq!(adapter.max_retry_attempts(), 3);
    assert_eq!(adapter.retry_base_backoff_millis(), 250);
    assert_eq!(adapter.shutdown_drain_deadline_millis(), 15_000);
    let zero_retry_ok = zero_retry.expect("zero retries does not enforce backoff <= deadline");
    assert_eq!(zero_retry_ok.max_retry_attempts(), 0);
    let equal_backoff_ok =
        equal_backoff.expect("backoff == deadline with retries must be admitted");
    assert_eq!(equal_backoff_ok.retry_base_backoff_millis(), 1_000);
    assert_eq!(equal_backoff_ok.adapter_deadline_millis(), 1_000);
} // pre_parse_intake_bounds_and_adapter_deadlines_enforce_upstream_ceilings
