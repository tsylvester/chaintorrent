//! Reusable `platform-paths-port` producer, consumer, and `CompleteDeterministic` port-contract verification over real [`super::LinuxPlatformPathsAdapter`] instances (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use platform_paths_port::call::{
    PlatformPathsContractRunnerDeps, PlatformPathsContractRunnerParamsOverrides,
    build_platform_paths_contract_runner_params, build_platform_paths_contract_runner_payload,
    run_platform_paths_consumer_contract, run_platform_paths_producer_contract,
};
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MIN_DISCOVERY_DEADLINE_MILLIS,
    PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
    PlatformPathsTransientFailureClass, StoreRootKind,
};
use platform_paths_port::port::IPlatformPathsPort;
use platform_paths_port::port_substitute::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractDeps,
    PlatformPathsPortContractParams, PlatformPathsPortContractPayload,
    PlatformPathsPortVerificationMode, run_platform_paths_port_contract,
};

use crate::error::LinuxEnvironmentVariable;
use crate::settings::{
    LinuxPlatformPathsSettingsConstructorParamsOverrides, build_linux_platform_paths_settings,
};

use super::{
    LinuxPlatformPathsAdapterParamsOverrides, LinuxTestEnvironmentSnapshotOverrides,
    LinuxTestHostFault, build_linux_platform_paths_adapter_with_test_env,
};

/// Wires real [`super::LinuxPlatformPathsAdapter`] instances for `healthy_member`, all six [`PlatformPathsOuterRefusalScenario::ALL`] fixtures, and `Some(transient_recovery_port)` for `CompleteDeterministic` port-contract verification.
pub(crate) fn build_linux_platform_paths_port_contract_deps() -> PlatformPathsPortContractDeps {
    let healthy_member =
        build_linux_platform_paths_adapter_with_test_env(Default::default(), Default::default())
            .into_registered_member();

    let mut refusal_fixtures: BTreeMap<
        PlatformPathsOuterRefusalScenario,
        Arc<dyn IPlatformPathsPort>,
    > = BTreeMap::new();

    let _ = refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::HostPlatformUnsupported,
        build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::UnsupportedHostArchitecture {
                    requested_architecture: HostArchitectureIdentifier::X86_64,
                })),
                ..Default::default()
            },
        )
        .into_port_arc(),
    );

    let _ = refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible,
        build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(
                    LinuxTestHostFault::PrincipalPermissionBoundaryViolation {
                        store_root: StoreRootKind::Config,
                    },
                )),
                ..Default::default()
            },
        )
        .into_port_arc(),
    );

    let mut invalid_env_vars = BTreeMap::new();
    let _ = invalid_env_vars.insert(LinuxEnvironmentVariable::Home, b"/home/holder".to_vec());
    let _ = invalid_env_vars.insert(
        LinuxEnvironmentVariable::XdgConfigHome,
        vec![0xFF_u8, 0xFE_u8],
    );
    let _ = refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::HostEnvironmentRootInvalid,
        build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                variables: Some(invalid_env_vars),
                ..Default::default()
            },
        )
        .into_port_arc(),
    );

    let _ = refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::CoincidingOrMalformedHostRoots,
        build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::CoincidentStoreRoots {
                    first_root: StoreRootKind::Config,
                    second_root: StoreRootKind::PlaintextCas,
                })),
                ..Default::default()
            },
        )
        .into_port_arc(),
    );

    let deadline_settings =
        build_linux_platform_paths_settings(LinuxPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: MIN_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 1,
                retry_base_backoff_millis: 25,
                retryable_transient_failures: PlatformPathsTransientFailureClass::ALL
                    .into_iter()
                    .collect(),
            }),
            ..Default::default()
        });
    let _ = refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed,
        build_linux_platform_paths_adapter_with_test_env(
            LinuxPlatformPathsAdapterParamsOverrides {
                settings: Some(deadline_settings),
            },
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::DelayMillis {
                    delay_millis: 10_000,
                    store_root: Some(StoreRootKind::Config),
                })),
                ..Default::default()
            },
        )
        .into_port_arc(),
    );

    let _ = refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::OsDirectoryApiUnavailable,
        build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::TransientFailure {
                    transient_class:
                        PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                    store_root: Some(StoreRootKind::Config),
                    remaining_failures: 10,
                })),
                ..Default::default()
            },
        )
        .into_port_arc(),
    );

    let transient_recovery_port = build_linux_platform_paths_adapter_with_test_env(
        Default::default(),
        LinuxTestEnvironmentSnapshotOverrides {
            fault: Some(Some(LinuxTestHostFault::TransientFailure {
                transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                store_root: Some(StoreRootKind::Config),
                remaining_failures: 1,
            })),
            ..Default::default()
        },
    )
    .into_port_arc();

    PlatformPathsPortContractDeps {
        healthy_member,
        refusal_fixtures,
        transient_recovery_port: Some(transient_recovery_port),
    }
}

fn run_paused_async<F: Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future);
}

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-DISCOVER-FULL-XDG-FHS-SUCCESS, BRANCH-DISCOVER-COMPACT-BOUNDED-SUCCESS, BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL, BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL
/// Contract: LinuxPlatformPathsAdapter passes both run_platform_paths_producer_contract and run_platform_paths_consumer_contract with non-zero verified samples and refusals.
/// Arrange: real LinuxPlatformPathsAdapter registered member plus deterministic runner params and payload.
/// Act: execute run_platform_paths_producer_contract and run_platform_paths_consumer_contract.
/// Assert: both contract reports attribute Linux with positive verified combinations, accepted samples, and refused malformed/unaccepted cases.
#[test]
fn linux_adapter_satisfies_producer_and_consumer_contract_runners() {
    run_paused_async(async {
        // Arrange
        let registered_member = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            Default::default(),
        )
        .into_registered_member();
        let deps = PlatformPathsContractRunnerDeps { registered_member };
        let params = build_platform_paths_contract_runner_params(
            PlatformPathsContractRunnerParamsOverrides {
                cases_per_combination: Some(4),
                ..Default::default()
            },
        );
        let payload = build_platform_paths_contract_runner_payload(Default::default());

        // Act
        let producer_report = run_platform_paths_producer_contract(&deps, params, payload.clone())
            .await
            .unwrap();
        let consumer_report = run_platform_paths_consumer_contract(&deps, params, payload)
            .await
            .unwrap();

        // Assert
        assert_eq!(producer_report.member, PlatformPathsIdentifier::Linux);
        assert!(producer_report.verified_combinations > 0);
        assert!(producer_report.verified_samples > 0);
        assert_eq!(consumer_report.member, PlatformPathsIdentifier::Linux);
        assert!(consumer_report.accepted_samples > 0);
        assert!(consumer_report.refused_unaccepted_descriptors > 0);
        assert!(consumer_report.refused_out_of_bounds_cases > 0);
        assert!(consumer_report.refused_malformed_encodings > 0);
    });
}

/// Covers: SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-FULL-XDG-FHS-SUCCESS, BRANCH-DISCOVER-COMPACT-BOUNDED-SUCCESS, BRANCH-DISCOVER-HOST-PLATFORM-UNSUPPORTED, BRANCH-DISCOVER-PRINCIPAL-PERMISSION-VIOLATION, BRANCH-DISCOVER-INVALID-ENV-VAR-ENCODING-OR-PATH, BRANCH-DISCOVER-COINCIDENT-STORE-ROOTS, BRANCH-DISCOVER-TRANSIENT-RETRY-RECOVERY, BRANCH-DISCOVER-TRANSIENT-RETRY-EXHAUSTED, BRANCH-DISCOVER-DEADLINE-EXCEEDED
/// Contract: LinuxPlatformPathsAdapter passes run_platform_paths_port_contract in CompleteDeterministic mode across producer, consumer, repeatability, principal/scope isolation, all six outer-edge refusal scenarios, and transient retry recovery.
/// Arrange: build_linux_platform_paths_port_contract_deps wiring real LinuxPlatformPathsAdapter fixtures alongside CompleteDeterministic params and deterministic payload.
/// Act: execute run_platform_paths_port_contract.
/// Assert: returns Ok report attributing Linux in CompleteDeterministic mode with all 6 outer refusal scenarios, 1 transient recovery, and positive repeatability and isolation pair counts.
#[test]
fn linux_adapter_satisfies_complete_deterministic_port_contract() {
    run_paused_async(async {
        // Arrange
        let deps = build_linux_platform_paths_port_contract_deps();
        let params = PlatformPathsPortContractParams {
            verification_mode: PlatformPathsPortVerificationMode::CompleteDeterministic,
            runner_params: build_platform_paths_contract_runner_params(
                PlatformPathsContractRunnerParamsOverrides {
                    cases_per_combination: Some(4),
                    ..Default::default()
                },
            ),
        };
        let payload = PlatformPathsPortContractPayload {
            runner_payload: build_platform_paths_contract_runner_payload(Default::default()),
        };

        // Act
        let report = run_platform_paths_port_contract(&deps, params, payload)
            .await
            .unwrap();

        // Assert
        assert_eq!(report.member, PlatformPathsIdentifier::Linux);
        assert_eq!(
            report.verification_mode,
            PlatformPathsPortVerificationMode::CompleteDeterministic
        );
        assert!(report.verified_repeatability_probes > 0);
        assert!(report.verified_principal_isolation_pairs > 0);
        assert!(report.verified_permission_scope_pairs > 0);
        assert_eq!(
            report.verified_outer_refusal_scenarios,
            PlatformPathsOuterRefusalScenario::ALL.len()
        );
        assert_eq!(report.verified_transient_recoveries, 1);
    });
}
