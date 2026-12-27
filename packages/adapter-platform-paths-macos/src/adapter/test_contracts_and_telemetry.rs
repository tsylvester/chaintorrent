//! Reusable producer, consumer, and full port-contract conformance tests plus `telemetry_capture::capture` instrumentation proofs for [`super`].

use std::collections::BTreeSet;
use std::sync::atomic::AtomicU8;

use boundary_wrappers::idempotency_primitives::build_execution_stage_idempotency_key;
use platform_paths_port::call::{
    PlatformPathsContractRunnerDeps, PlatformPathsContractRunnerParamsOverrides,
    build_platform_paths_contract_runner_params, build_platform_paths_contract_runner_payload,
    run_platform_paths_consumer_contract, run_platform_paths_producer_contract,
};
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MIN_DISCOVERY_DEADLINE_MILLIS, MIN_RETRY_BACKOFF_MILLIS,
    PathSyntaxKind, PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
    PlatformPathsPlanParametersConstructorParamsOverrides, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope, StoreRootKind, build_platform_paths_plan_parameters,
};
use platform_paths_port::port::{
    HostTargetProductConstructorParamsOverrides, HostTargetViewOverrides, IPlatformPathsPort,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, build_host_target_product, build_host_target_view,
    build_platform_paths_discovery_input,
};
use platform_paths_port::port_substitute::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractParams,
    PlatformPathsPortContractPayload, PlatformPathsPortVerificationMode,
    run_platform_paths_port_contract,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm};

use crate::error::MacosDirectorySourceKind;
use crate::settings::{
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
    MacosPlatformPathsSettingsConstructorParamsOverrides, build_macos_platform_paths_settings,
};

use super::interface::MacosHostDirectoryProbe;
use super::{
    MACOS_PLATFORM_PATHS_TRACING_TARGET, MacosPlatformPathsAdapter,
    ValidatedMacosPlatformPathsAdapterParams, build_macos_platform_paths_adapter,
    build_macos_platform_paths_port_contract_deps,
    build_validated_macos_platform_paths_adapter_params,
};

fn build_paused_runtime() -> Result<tokio::runtime::Runtime, std::io::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
}

fn default_posix_request(
    max_path_bytes: u16,
) -> (PlatformPathsPortParams, PlatformPathsPortPayload) {
    let plan_parameters = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            target_architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
            max_path_bytes: Some(max_path_bytes),
        },
    );
    let host_target = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(build_host_target_view(HostTargetViewOverrides {
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
        })),
        ..HostTargetProductConstructorParamsOverrides::default()
    });
    let input = build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
        host_target: Some(host_target),
        ..PlatformPathsDiscoveryInputOverrides::default()
    });
    let payload = PlatformPathsPortPayload {
        execution_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: PlatformPathsInvocationEnvelope::Fresh(input),
    };
    (PlatformPathsPortParams { plan_parameters }, payload)
}

fn assert_no_duration_or_path_fields(captured: &CapturedTelemetry) {
    for span in &captured.spans {
        for (key, value) in &span.fields {
            assert!(
                !key.contains("duration") && !key.contains("elapsed") && !key.contains("latency"),
                "unexpected duration field on span: {key}"
            );
            assert!(
                !value.contains("/Users/") && !value.contains("/Library/"),
                "raw filesystem path leaked in span field {key}: {value}"
            );
        }
    }
    for event in &captured.events {
        for (key, value) in &event.fields {
            assert!(
                !key.contains("duration") && !key.contains("elapsed") && !key.contains("latency"),
                "unexpected duration field on event: {key}"
            );
            assert!(
                !value.contains("/Users/") && !value.contains("/Library/"),
                "raw filesystem path leaked in event field {key}: {value}"
            );
        }
    }
}

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MACOS-DISCOVER-SIX-STORE-ROOTS-SUCCESS
// Contract: MacosPlatformPathsAdapter satisfies run_platform_paths_producer_contract, run_platform_paths_consumer_contract, and CompleteDeterministic run_platform_paths_port_contract across all six outer refusal scenarios and transient retry recovery.
// Arrange: build_macos_platform_paths_adapter and build_macos_platform_paths_port_contract_deps on a paused Tokio runtime.
// Act: Run producer contract, consumer contract, and complete deterministic port contract.
// Assert: All three contract runners return Ok for PlatformPathsIdentifier::Macos covering all six outer refusal scenarios and transient recovery.
#[test]
fn macos_adapter_satisfies_producer_consumer_and_full_port_contracts()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runtime = build_paused_runtime()?;
    let runner_params =
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(2),
            ..PlatformPathsContractRunnerParamsOverrides::default()
        });
    let runner_payload = build_platform_paths_contract_runner_payload(Default::default());

    let registered =
        build_macos_platform_paths_adapter(Default::default()).into_registered_member();
    let contract_deps = PlatformPathsContractRunnerDeps {
        registered_member: registered,
    };

    // Act
    let producer_report = runtime.block_on(run_platform_paths_producer_contract(
        &contract_deps,
        runner_params,
        runner_payload.clone(),
    ))?;
    let consumer_report = runtime.block_on(run_platform_paths_consumer_contract(
        &contract_deps,
        runner_params,
        runner_payload.clone(),
    ))?;

    let port_deps = build_macos_platform_paths_port_contract_deps(Default::default());
    let port_report = runtime.block_on(run_platform_paths_port_contract(
        &port_deps,
        PlatformPathsPortContractParams {
            verification_mode: PlatformPathsPortVerificationMode::CompleteDeterministic,
            runner_params,
        },
        PlatformPathsPortContractPayload { runner_payload },
    ))?;

    // Assert
    assert_eq!(producer_report.member, PlatformPathsIdentifier::Macos);
    assert!(producer_report.verified_samples > 0);
    assert_eq!(consumer_report.member, PlatformPathsIdentifier::Macos);
    assert!(consumer_report.accepted_samples > 0);
    assert!(consumer_report.refused_unaccepted_descriptors > 0);
    assert!(consumer_report.refused_malformed_encodings > 0);
    assert_eq!(port_report.member, PlatformPathsIdentifier::Macos);
    assert_eq!(
        port_report.verified_outer_refusal_scenarios,
        PlatformPathsOuterRefusalScenario::ALL.len()
    );
    assert_eq!(port_report.verified_transient_recoveries, 1);
    Ok(())
}

// Covers: RO-04, RO-05@v2, SI-03, SI-05, ST-02, XA-04, BRANCH-MACOS-DISCOVER-SIX-STORE-ROOTS-SUCCESS, BRANCH-MACOS-DISCOVER-DEADLINE-EXCEEDED, BRANCH-MACOS-DISCOVER-TRANSIENT-RETRY-EXHAUSTED, BRANCH-MACOS-DISCOVER-LAYOUT-LIMIT-OR-COINCIDENCE-REFUSAL, BRANCH-MACOS-DISCOVER-PRE-DECODE-STAGE-REFUSAL
// Contract: Required instrumentation runs every discover call inside span "platform_paths.discover" on MACOS_PLATFORM_PATHS_TRACING_TARGET carrying all call identifiers, emits outcome, retry, deadline-elapsed, and bound-reached structured events naming their governing settings, and records zero duration fields or raw paths.
// Arrange: Armed telemetry_capture::capture::arm guard targeting MACOS_PLATFORM_PATHS_TRACING_TARGET and four adapters exercising success, retry+recovery, deadline elapsed, and bound reached.
// Act: Drive each discover call on a current-thread paused Tokio runtime on the arming thread and finish capture.
// Assert: Captured spans and events contain exact names, fields, governing setting names, parent span links, zero duration fields, and zero leaked paths.
#[test]
fn telemetry_capture_proves_span_outcome_retry_deadline_and_bound_events()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runtime = build_paused_runtime()?;
    let guard = arm(ArmCaptureParams {
        targets: vec![MACOS_PLATFORM_PATHS_TRACING_TARGET.to_owned()],
        max_records: 64,
    });

    // 1. Success with 1 transient retry
    let retry_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 2,
                retry_base_backoff_millis: MIN_RETRY_BACKOFF_MILLIS,
                retryable_transient_failures: BTreeSet::from([
                    PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                ]),
            }),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let retry_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        ValidatedMacosPlatformPathsAdapterParams {
            settings: retry_settings,
        },
        MacosHostDirectoryProbe::TransientCountdown {
            source: MacosDirectorySourceKind::HomeEnvironment,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            remaining_failures: AtomicU8::new(1),
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
        },
    );
    let (ok_params, ok_payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let _ok_bundle = runtime.block_on(retry_adapter.discover(ok_params, ok_payload))?;

    // 2. Deadline elapsed
    let deadline_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: MIN_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 0,
                retry_base_backoff_millis: 0,
                retryable_transient_failures: BTreeSet::new(),
            }),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let deadline_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        ValidatedMacosPlatformPathsAdapterParams {
            settings: deadline_settings,
        },
        MacosHostDirectoryProbe::PendingForever {
            source: MacosDirectorySourceKind::HomeEnvironment,
        },
    );
    let (dl_params, dl_payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let _dl_err = runtime.block_on(deadline_adapter.discover(dl_params, dl_payload));

    // 3. Bound reached on OversizedRoot
    let oversized_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        build_validated_macos_platform_paths_adapter_params(Default::default()),
        MacosHostDirectoryProbe::OversizedRoot {
            store_root: StoreRootKind::Config,
        },
    );
    let (ov_params, ov_payload) = default_posix_request(64);
    let _ov_err = runtime.block_on(oversized_adapter.discover(ov_params, ov_payload));

    // 4. Bound reached on PathByteLimitExceedsMemberMaximum
    let (stage_params, stage_payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES + 1);
    let _stage_err = runtime.block_on(oversized_adapter.discover(stage_params, stage_payload));

    // Act
    let captured = guard.finish();

    // Assert
    assert_no_duration_or_path_fields(&captured);
    assert_eq!(captured.spans.len(), 4);
    for span in &captured.spans {
        assert_eq!(span.name, "platform_paths.discover");
        assert_eq!(span.target, MACOS_PLATFORM_PATHS_TRACING_TARGET);
        assert_eq!(span.field("member"), Some("macos"));
        assert!(span.field("execution_scope").is_some());
        assert!(span.field("holder_principal_form").is_some());
        assert_eq!(span.field("path_syntax"), Some("posix_absolute"));
        assert_eq!(span.field("architecture"), Some("aarch64"));
        assert_eq!(
            span.field("permission_scope"),
            Some("holder_user_exclusive")
        );
        assert!(span.field("max_path_bytes").is_some());
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
    }

    assert!(captured.events.iter().any(|event| {
        event.field("event") == Some("platform_paths_discover_succeeded")
            && event.field("outcome") == Some("ok")
            && event.field("store_root_count") == Some("6")
            && event.parent_span_id.is_some()
    }));
    assert!(captured.events.iter().any(|event| {
        event.field("event") == Some("platform_paths_discover_retry")
            && event.field("max_retry_attempts") == Some("2")
            && event.field("retry_base_backoff_millis").is_some()
            && event.parent_span_id.is_some()
    }));
    assert!(captured.events.iter().any(|event| {
        event.field("event") == Some("platform_paths_discover_deadline_elapsed")
            && event.field("setting") == Some("deadline_millis")
            && event.parent_span_id.is_some()
    }));
    assert!(
        captured
            .events
            .iter()
            .filter(|event| {
                event.field("event") == Some("platform_paths_discover_bound_reached")
                    && event.field("setting") == Some("max_path_bytes")
                    && event.parent_span_id.is_some()
            })
            .count()
            >= 2
    );
    assert!(captured.events.iter().any(|event| {
        event.field("event") == Some("platform_paths_discover_failed")
            && event.field("disposition").is_some()
            && event.field("failed_capability").is_some()
            && event.field("recovery_action").is_some()
            && event.parent_span_id.is_some()
    }));
    Ok(())
}
