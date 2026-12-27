//! Producer, consumer, and full deterministic port-contract runner verification for [`super`] over `platform_paths_port::call` and `platform_paths_port::port_substitute`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use platform_paths_port::call::{
    PlatformPathsContractRunnerDeps, PlatformPathsContractRunnerParamsOverrides,
    build_platform_paths_contract_runner_params, build_platform_paths_contract_runner_payload,
    run_platform_paths_consumer_contract, run_platform_paths_producer_contract,
};
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::port::IPlatformPathsPort;
use platform_paths_port::port_substitute::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractDeps,
    PlatformPathsPortContractParams, PlatformPathsPortContractPayload,
    PlatformPathsPortVerificationMode, run_platform_paths_port_contract,
};

use crate::error::{WindowsKnownFolderKind, WindowsPlatformPathsError};
use crate::settings::{
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettings,
    WindowsPlatformPathsSettingsConstructorParams,
    WindowsPlatformPathsSettingsConstructorParamsOverrides, build_windows_platform_paths_settings,
};

use super::{
    DeterministicWindowsAdapterParamsOverrides, WindowsKnownFolderLookupOutcome,
    WindowsPlatformPathsAdapter, build_deterministic_windows_adapter_params,
};

fn build_windows_port_contract_deps() -> PlatformPathsPortContractDeps {
    let retryable_settings =
        WindowsPlatformPathsSettings::try_new(WindowsPlatformPathsSettingsConstructorParams {
            schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            max_path_bytes: 4_096,
            call_bounds: PlatformPathsCallBoundsConstructorParams {
                deadline_millis: 2_000,
                max_retry_attempts: 2,
                retry_base_backoff_millis: 10,
                retryable_transient_failures: BTreeSet::from([
                    PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                ]),
            },
            store_root_overrides: BTreeMap::new(),
        })
        .unwrap_or_else(|err| panic!("valid contract settings: {err}"));

    let healthy_member = WindowsPlatformPathsAdapter::from_deterministic_fixture(
        build_deterministic_windows_adapter_params(DeterministicWindowsAdapterParamsOverrides {
            settings: Some(retryable_settings.clone()),
            ..Default::default()
        }),
    )
    .into_registered_member();

    let mut refusal_fixtures: BTreeMap<
        PlatformPathsOuterRefusalScenario,
        Arc<dyn IPlatformPathsPort>,
    > = BTreeMap::new();

    refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::HostPlatformUnsupported,
        WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PermanentFailure(
                            WindowsPlatformPathsError::UnsupportedHostArchitecture {
                                architecture: HostArchitectureIdentifier::X86_64,
                            },
                        ),
                    ),
                    program_data_outcome: Some(WindowsKnownFolderLookupOutcome::PermanentFailure(
                        WindowsPlatformPathsError::UnsupportedHostArchitecture {
                            architecture: HostArchitectureIdentifier::X86_64,
                        },
                    )),
                    ..Default::default()
                },
            ),
        )
        .into_port_arc(),
    );

    refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible,
        WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PermanentFailure(
                            WindowsPlatformPathsError::UnsupportedPermissionScope {
                                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                            },
                        ),
                    ),
                    program_data_outcome: Some(WindowsKnownFolderLookupOutcome::PermanentFailure(
                        WindowsPlatformPathsError::UnsupportedPermissionScope {
                            permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
                        },
                    )),
                    ..Default::default()
                },
            ),
        )
        .into_port_arc(),
    );

    refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::HostEnvironmentRootInvalid,
        WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    local_app_data_outcome: Some(WindowsKnownFolderLookupOutcome::ResolvedPath(
                        String::from("relative/not-windows"),
                    )),
                    program_data_outcome: Some(WindowsKnownFolderLookupOutcome::ResolvedPath(
                        String::from("relative/not-windows"),
                    )),
                    ..Default::default()
                },
            ),
        )
        .into_port_arc(),
    );

    let mut coinciding_overrides = BTreeMap::new();
    coinciding_overrides.insert(
        StoreRootKind::Config,
        String::from(r"c:\users\holder\appdata\local\chaintorrent"),
    );
    let coinciding_settings = build_windows_platform_paths_settings(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(coinciding_overrides),
            ..Default::default()
        },
    );
    refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::CoincidingOrMalformedHostRoots,
        WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(coinciding_settings),
                    ..Default::default()
                },
            ),
        )
        .into_port_arc(),
    );

    let short_deadline_settings =
        WindowsPlatformPathsSettings::try_new(WindowsPlatformPathsSettingsConstructorParams {
            schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
            max_path_bytes: 4_096,
            call_bounds: PlatformPathsCallBoundsConstructorParams {
                deadline_millis: 50,
                max_retry_attempts: 0,
                retry_base_backoff_millis: 0,
                retryable_transient_failures: BTreeSet::new(),
            },
            store_root_overrides: BTreeMap::new(),
        })
        .unwrap_or_else(|err| panic!("valid short deadline settings: {err}"));
    refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed,
        WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(short_deadline_settings),
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PendingUntilCancelled,
                    ),
                    program_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PendingUntilCancelled,
                    ),
                    ..Default::default()
                },
            ),
        )
        .into_port_arc(),
    );

    refusal_fixtures.insert(
        PlatformPathsOuterRefusalScenario::OsDirectoryApiUnavailable,
        WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PermanentFailure(
                            WindowsPlatformPathsError::KnownFolderUnavailable {
                                folder: WindowsKnownFolderKind::LocalAppData,
                                store_root: None,
                                win32_error_code: Some(2),
                            },
                        ),
                    ),
                    program_data_outcome: Some(WindowsKnownFolderLookupOutcome::PermanentFailure(
                        WindowsPlatformPathsError::KnownFolderUnavailable {
                            folder: WindowsKnownFolderKind::ProgramData,
                            store_root: None,
                            win32_error_code: Some(2),
                        },
                    )),
                    ..Default::default()
                },
            ),
        )
        .into_port_arc(),
    );

    let transient_recovery_port = WindowsPlatformPathsAdapter::from_deterministic_fixture(
        build_deterministic_windows_adapter_params(DeterministicWindowsAdapterParamsOverrides {
            settings: Some(retryable_settings),
            scripted_outcomes: Some(vec![WindowsKnownFolderLookupOutcome::TransientFailure {
                transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                win32_error_code: Some(111),
            }]),
            ..Default::default()
        }),
    )
    .into_port_arc();

    PlatformPathsPortContractDeps {
        healthy_member,
        refusal_fixtures,
        transient_recovery_port: Some(transient_recovery_port),
    }
}

fn run_paused<F: std::future::Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap_or_else(|err| panic!("current_thread tokio runtime: {err}"));
    runtime.block_on(future)
}

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-DISCOVER-SIX-STORE-ROOTS-SUCCESS
/// Contract: WindowsPlatformPathsAdapter passes platform_paths_port::call producer and consumer contract runners across all accepted WindowsAbsolute form combinations, unaccepted descriptors, out-of-bounds ceilings, and malformed encodings.
/// Arrange: a deterministic healthy WindowsPlatformPathsAdapter registered into PlatformPathsContractRunnerDeps with bounded cases_per_combination = 2.
/// Act: execute run_platform_paths_producer_contract and run_platform_paths_consumer_contract.
/// Assert: both runners return Ok reports attributed to PlatformPathsIdentifier::Windows with non-zero verified counts.
#[test]
fn windows_adapter_passes_producer_and_consumer_contracts() {
    run_paused(async {
        // Arrange
        let registered_member = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(Default::default()),
        )
        .into_registered_member();
        let deps = PlatformPathsContractRunnerDeps { registered_member };
        let params = build_platform_paths_contract_runner_params(
            PlatformPathsContractRunnerParamsOverrides {
                cases_per_combination: Some(2),
                ..Default::default()
            },
        );
        let payload = build_platform_paths_contract_runner_payload(Default::default());

        // Act
        let producer_report = run_platform_paths_producer_contract(&deps, params, payload.clone())
            .await
            .expect("Windows adapter must satisfy producer contract");
        let consumer_report = run_platform_paths_consumer_contract(&deps, params, payload)
            .await
            .expect("Windows adapter must satisfy consumer contract");

        // Assert
        assert_eq!(producer_report.member, PlatformPathsIdentifier::Windows);
        assert!(producer_report.verified_combinations > 0);
        assert!(producer_report.verified_samples > 0);
        assert_eq!(consumer_report.member, PlatformPathsIdentifier::Windows);
        assert!(consumer_report.accepted_samples > 0);
        assert!(consumer_report.refused_unaccepted_descriptors > 0);
        assert!(consumer_report.refused_out_of_bounds_cases > 0);
        assert!(consumer_report.refused_malformed_encodings > 0);
    });
} // windows_adapter_passes_producer_and_consumer_contracts

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-DISCOVER-SIX-STORE-ROOTS-SUCCESS, BRANCH-DISCOVER-TRANSIENT-RETRY-AND-RECOVERY, BRANCH-DISCOVER-DEADLINE-EXCEEDED, BRANCH-DISCOVER-PERMANENT-OS-OR-ACL-FAILURE, BRANCH-DISCOVER-INVALID-RESOLVED-BASE-OR-PATH-BYTE-LIMIT-EXCEEDED, BRANCH-DISCOVER-COINCIDENT-OR-OVERLAPPING-STORE-ROOTS
/// Contract: WindowsPlatformPathsAdapter passes platform_paths_port::port_substitute::run_platform_paths_port_contract in CompleteDeterministic mode across all six PlatformPathsOuterRefusalScenario::ALL fixtures and transient retry recovery.
/// Arrange: PlatformPathsPortContractDeps wired exclusively from deterministic WindowsPlatformPathsAdapter instances.
/// Act: execute run_platform_paths_port_contract under paused Tokio time.
/// Assert: returns Ok(PlatformPathsPortContractReport) for Windows verifying repeatability, principal isolation, permission-scope isolation, all 6 outer refusal scenarios, and transient recovery.
#[test]
fn windows_adapter_passes_complete_deterministic_port_contract() {
    run_paused(async {
        // Arrange
        let deps = build_windows_port_contract_deps();
        let params = PlatformPathsPortContractParams {
            verification_mode: PlatformPathsPortVerificationMode::CompleteDeterministic,
            runner_params: build_platform_paths_contract_runner_params(
                PlatformPathsContractRunnerParamsOverrides {
                    cases_per_combination: Some(2),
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
            .expect("Windows adapter must satisfy complete deterministic port contract");

        // Assert
        assert_eq!(report.member, PlatformPathsIdentifier::Windows);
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
} // windows_adapter_passes_complete_deterministic_port_contract
