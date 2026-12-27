//! Unit tests for [`super`] covering permanent OS/ACL failures, invalid base/byte-limit refusals, ASCII case-folding overlap refusals, and six-root full/compact/override discovery success.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams, PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
};
use platform_paths_port::port::{
    DiscoveredPlatformPathsReceiptParams, HostTargetProductConstructorParamsOverrides,
    HostTargetView, IPlatformPathsPort, PlatformPathsDiscoveryInput,
    PlatformPathsInvocationEnvelope, PlatformPathsPortParams, PlatformPathsPortPayload,
    build_host_target_product,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
};

use crate::error::{WindowsKnownFolderKind, WindowsPlatformPathsError};
use crate::settings::{
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettings,
    WindowsPlatformPathsSettingsConstructorParams,
    WindowsPlatformPathsSettingsConstructorParamsOverrides, build_windows_platform_paths_settings,
};

use super::{
    DeterministicWindowsAdapterParamsOverrides, WINDOWS_PLATFORM_PATHS_APP_DIR_NAME,
    WindowsKnownFolderLookupOutcome, WindowsPlatformPathsAdapter,
    build_deterministic_windows_adapter_params,
};

fn run_paused<F: std::future::Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap_or_else(|err| panic!("current_thread tokio runtime: {err}"));
    runtime.block_on(future)
}

fn windows_plan(
    architecture: HostArchitectureIdentifier,
    permission_scope: PrincipalPermissionScope,
    max_path_bytes: u16,
) -> PlatformPathsPlanParameters {
    PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
        target_path_syntax: PathSyntaxKind::WindowsAbsolute,
        target_architecture: architecture,
        permission_scope,
        max_path_bytes,
    })
    .unwrap_or_else(|err| panic!("valid windows plan parameters: {err}"))
}

fn evm_principal(fill: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .unwrap_or_else(|err| panic!("valid evm principal: {err}"))
}

fn pq_principal(fill: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: [fill; 64] }),
    })
    .unwrap_or_else(|err| panic!("valid pq principal: {err}"))
}

fn windows_payload(
    principal: PrincipalId,
    architecture: HostArchitectureIdentifier,
    permission_scope: PrincipalPermissionScope,
    scope_kind: ExecutionIdempotencyScopeKind,
) -> PlatformPathsPortPayload {
    let host_target = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(HostTargetView {
            path_syntax: PathSyntaxKind::WindowsAbsolute,
            architecture,
            permission_scope,
        }),
        ..Default::default()
    });
    let execution_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(scope_kind),
            ..Default::default()
        },
    );
    PlatformPathsPortPayload {
        execution_key,
        envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
            holder_principal: principal,
            host_target,
        }),
    }
}

/// Covers: SI-03, SI-05, XA-04, BRANCH-DISCOVER-PERMANENT-OS-OR-ACL-FAILURE
/// Contract: discover stops immediately without retrying on permanent Win32 KnownFolders or ACL refusals (including PrincipalScopeDirectoryAccessDenied and KnownFolderUnavailable) and preserves the exact WindowsPlatformPathsError as the opaque member source.
/// Arrange: deterministic fixtures returning PrincipalScopeDirectoryAccessDenied (win32 code 5) and KnownFolderUnavailable (win32 code 2).
/// Act: invoke IPlatformPathsPort::discover for each case.
/// Assert: each returns Err(PlatformPathsError) with PreEffectFailure, exact capability and recovery action, Windows member attribution, exact downcasted WindowsPlatformPathsError, and zero unconsumed single-use wrappers.
#[test]
fn discover_propagates_permanent_os_and_acl_failures_without_retry() {
    run_paused(async {
        // Arrange
        let cases = [
            (
                WindowsPlatformPathsError::PrincipalScopeDirectoryAccessDenied {
                    folder: WindowsKnownFolderKind::LocalAppData,
                    permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                    store_root: None,
                    win32_error_code: Some(5),
                },
                PlatformPathsDisposition::PreEffectFailure,
                PlatformPathsFailedCapability::HolderPrincipalScope,
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            ),
            (
                WindowsPlatformPathsError::KnownFolderUnavailable {
                    folder: WindowsKnownFolderKind::LocalAppData,
                    store_root: None,
                    win32_error_code: Some(2),
                },
                PlatformPathsDisposition::PreEffectFailure,
                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
            ),
        ];

        for (expected_member_err, expected_disp, expected_cap, expected_action) in cases {
            let adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
                build_deterministic_windows_adapter_params(
                    DeterministicWindowsAdapterParamsOverrides {
                        local_app_data_outcome: Some(
                            WindowsKnownFolderLookupOutcome::PermanentFailure(expected_member_err),
                        ),
                        ..Default::default()
                    },
                ),
            );
            let plan = windows_plan(
                HostArchitectureIdentifier::X86_64,
                PrincipalPermissionScope::HolderUserExclusive,
                512,
            );
            let payload = windows_payload(
                evm_principal(0x44_u8),
                HostArchitectureIdentifier::X86_64,
                PrincipalPermissionScope::HolderUserExclusive,
                ExecutionIdempotencyScopeKind::StageExecution,
            );

            // Act
            let err = adapter
                .discover(
                    PlatformPathsPortParams {
                        plan_parameters: plan,
                    },
                    payload,
                )
                .await
                .expect_err("permanent OS or ACL failure must fail closed");

            // Assert
            assert_eq!(err.disposition(), expected_disp);
            assert_eq!(err.context().member, Some(PlatformPathsIdentifier::Windows));
            assert_eq!(err.context().failed_capability, expected_cap);
            assert_eq!(err.context().recovery_action, expected_action);
            assert_eq!(
                err.downcast_member_source::<WindowsPlatformPathsError>(),
                Some(&expected_member_err)
            );
            assert_eq!(err.unconsumed_single_use_count(), 0);
            assert!(err.into_unconsumed_single_use_inputs().is_empty());
        }
    });
} // discover_propagates_permanent_os_and_acl_failures_without_retry

/// Covers: SI-03, ST-02, XA-04, BRANCH-DISCOVER-INVALID-RESOLVED-BASE-OR-PATH-BYTE-LIMIT-EXCEEDED
/// Contract: discover refuses invalid non-canonical Windows base paths with InvalidWindowsAbsolutePath and refuses explicit overrides exceeding plan_parameters.max_path_bytes() with ResolvedPathExceedsByteLimit.
/// Arrange: one fixture returning a non-drive-letter base path "/var/tmp/not-windows", and one fixture with a 39-byte Config override queried under a tighter 24-byte plan limit.
/// Act: invoke IPlatformPathsPort::discover on both fixtures.
/// Assert: both return Err(PlatformPathsError) with ValueRefusal, StoreRootDirectoryLayout, ConfigureDistinctBoundedStoreRoots, and exact downcasted WindowsPlatformPathsError variants.
#[test]
fn discover_refuses_invalid_base_path_and_override_exceeding_plan_limit() {
    run_paused(async {
        // Arrange
        let invalid_base_adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    local_app_data_outcome: Some(WindowsKnownFolderLookupOutcome::ResolvedPath(
                        String::from("/var/tmp/not-windows"),
                    )),
                    ..Default::default()
                },
            ),
        );
        let long_override = String::from(r"D:\ChainTorrent\Explicit\LongConfigRoot");
        let mut overrides = BTreeMap::new();
        overrides.insert(StoreRootKind::Config, long_override.clone());
        let override_settings =
            WindowsPlatformPathsSettings::try_new(WindowsPlatformPathsSettingsConstructorParams {
                schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
                max_path_bytes: 512,
                call_bounds: PlatformPathsCallBoundsConstructorParams {
                    deadline_millis: 1_000,
                    max_retry_attempts: 0,
                    retry_base_backoff_millis: 0,
                    retryable_transient_failures: BTreeSet::new(),
                },
                store_root_overrides: overrides,
            })
            .unwrap_or_else(|err| panic!("valid override settings: {err}"));
        let limit_adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(override_settings),
                    ..Default::default()
                },
            ),
        );

        // Act
        let invalid_err = invalid_base_adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: windows_plan(
                        HostArchitectureIdentifier::X86_64,
                        PrincipalPermissionScope::HolderUserExclusive,
                        512,
                    ),
                },
                windows_payload(
                    evm_principal(0x55_u8),
                    HostArchitectureIdentifier::X86_64,
                    PrincipalPermissionScope::HolderUserExclusive,
                    ExecutionIdempotencyScopeKind::StageExecution,
                ),
            )
            .await
            .expect_err("invalid base path must be refused");
        let limit_err = limit_adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: windows_plan(
                        HostArchitectureIdentifier::X86_64,
                        PrincipalPermissionScope::HolderUserExclusive,
                        24,
                    ),
                },
                windows_payload(
                    evm_principal(0x55_u8),
                    HostArchitectureIdentifier::X86_64,
                    PrincipalPermissionScope::HolderUserExclusive,
                    ExecutionIdempotencyScopeKind::StageExecution,
                ),
            )
            .await
            .expect_err("override exceeding plan max_path_bytes must be refused");

        // Assert
        assert_eq!(
            invalid_err.disposition(),
            PlatformPathsDisposition::ValueRefusal
        );
        assert_eq!(
            invalid_err.context().failed_capability,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout
        );
        assert_eq!(
            invalid_err.context().recovery_action,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
        );
        assert_eq!(
            invalid_err.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
                store_root: StoreRootKind::Config,
            })
        );
        assert_eq!(
            limit_err.disposition(),
            PlatformPathsDisposition::ValueRefusal
        );
        assert_eq!(
            limit_err.context().failed_capability,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout
        );
        assert_eq!(
            limit_err.context().recovery_action,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
        );
        assert_eq!(
            limit_err.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
                store_root: StoreRootKind::Config,
                actual_bytes: long_override.len(),
                max_allowed_bytes: 24,
            })
        );
    });
} // discover_refuses_invalid_base_path_and_override_exceeding_plan_limit

/// Covers: SI-05, ST-02, XA-04, BRANCH-DISCOVER-COINCIDENT-OR-OVERLAPPING-STORE-ROOTS
/// Contract: discover refuses when an explicit store-root override coincides with or nests inside a derived Windows KnownFolders default root under ASCII case-folding.
/// Arrange: an adapter with a Config override set to the ASCII-case-folded parent directory `c:\users\holder\appdata\local\chaintorrent` of the derived PlaintextCas default path.
/// Act: invoke IPlatformPathsPort::discover.
/// Assert: returns Err(PlatformPathsError) with ValueRefusal, StoreRootDirectoryLayout, ConfigureDistinctBoundedStoreRoots, and downcasted CoincidentStoreRoots { first_root: Config, second_root: PlaintextCas }.
#[test]
fn discover_refuses_ascii_case_folded_overlapping_override_and_default_roots() {
    run_paused(async {
        // Arrange
        let mut overrides = BTreeMap::new();
        overrides.insert(
            StoreRootKind::Config,
            String::from(r"c:\users\holder\appdata\local\chaintorrent"),
        );
        let settings = build_windows_platform_paths_settings(
            WindowsPlatformPathsSettingsConstructorParamsOverrides {
                store_root_overrides: Some(overrides),
                ..Default::default()
            },
        );
        let adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(settings),
                    ..Default::default()
                },
            ),
        );
        let plan = windows_plan(
            HostArchitectureIdentifier::X86_64,
            PrincipalPermissionScope::HolderUserExclusive,
            512,
        );
        let payload = windows_payload(
            evm_principal(0x66_u8),
            HostArchitectureIdentifier::X86_64,
            PrincipalPermissionScope::HolderUserExclusive,
            ExecutionIdempotencyScopeKind::StageExecution,
        );

        // Act
        let err = adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: plan,
                },
                payload,
            )
            .await
            .expect_err("ancestor overlap under ASCII case-folding must be refused");

        // Assert
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert_eq!(
            err.context().failed_capability,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout
        );
        assert_eq!(
            err.context().recovery_action,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
        );
        assert_eq!(
            err.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&WindowsPlatformPathsError::CoincidentStoreRoots {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::PlaintextCas,
            })
        );
        assert_eq!(err.unconsumed_single_use_count(), 0);
    });
} // discover_refuses_ascii_case_folded_overlapping_override_and_default_roots

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVER-SIX-STORE-ROOTS-SUCCESS
/// Contract: discover emits six distinct principal-exclusive WindowsAbsolute ST-02 store roots across LocalAppData (HolderUserExclusive) and ProgramData (ServicePrincipalExclusive), switches to compact 15-byte layout at MIN_STORE_ROOT_PATH_BYTES = 16, and applies explicit overrides verbatim.
/// Arrange: deterministic healthy adapters for full LocalAppData, full ProgramData, tight 16-byte ceiling, and explicit Config override.
/// Act: invoke IPlatformPathsPort::discover and decode receipts for all four scenarios.
/// Assert: all six StoreRootKind::ALL roots decode cleanly, full paths contain ChainTorrent and expected leaves, compact paths are <= 16 bytes, distinct principals and scopes never collide, and explicit overrides appear verbatim.
#[test]
fn discover_resolves_full_compact_and_overridden_six_store_roots() {
    run_paused(async {
        // Arrange
        let healthy = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(Default::default()),
        );
        let mut overrides = BTreeMap::new();
        let custom_cfg = String::from(r"E:\CustomStore\Config");
        overrides.insert(StoreRootKind::Config, custom_cfg.clone());
        let override_adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(build_windows_platform_paths_settings(
                        WindowsPlatformPathsSettingsConstructorParamsOverrides {
                            store_root_overrides: Some(overrides),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        );

        // Act
        let user_bundle = healthy
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: windows_plan(
                        HostArchitectureIdentifier::X86_64,
                        PrincipalPermissionScope::HolderUserExclusive,
                        512,
                    ),
                },
                windows_payload(
                    evm_principal(0x77_u8),
                    HostArchitectureIdentifier::X86_64,
                    PrincipalPermissionScope::HolderUserExclusive,
                    ExecutionIdempotencyScopeKind::StageExecution,
                ),
            )
            .await
            .expect("full user LocalAppData discovery must succeed");
        let svc_bundle = healthy
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: windows_plan(
                        HostArchitectureIdentifier::Aarch64,
                        PrincipalPermissionScope::ServicePrincipalExclusive,
                        512,
                    ),
                },
                windows_payload(
                    pq_principal(0x88_u8),
                    HostArchitectureIdentifier::Aarch64,
                    PrincipalPermissionScope::ServicePrincipalExclusive,
                    ExecutionIdempotencyScopeKind::InnerFamilyCall,
                ),
            )
            .await
            .expect("full service ProgramData discovery must succeed");
        let compact_bundle = healthy
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: windows_plan(
                        HostArchitectureIdentifier::X86_64,
                        PrincipalPermissionScope::HolderUserExclusive,
                        MIN_STORE_ROOT_PATH_BYTES,
                    ),
                },
                windows_payload(
                    pq_principal(0x99_u8),
                    HostArchitectureIdentifier::X86_64,
                    PrincipalPermissionScope::HolderUserExclusive,
                    ExecutionIdempotencyScopeKind::StageExecution,
                ),
            )
            .await
            .expect("compact 16-byte discovery must succeed");
        let override_bundle = override_adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: windows_plan(
                        HostArchitectureIdentifier::X86_64,
                        PrincipalPermissionScope::HolderUserExclusive,
                        512,
                    ),
                },
                windows_payload(
                    evm_principal(0x77_u8),
                    HostArchitectureIdentifier::X86_64,
                    PrincipalPermissionScope::HolderUserExclusive,
                    ExecutionIdempotencyScopeKind::StageExecution,
                ),
            )
            .await
            .expect("explicit override discovery must succeed");

        // Assert
        let user_view = user_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: user_bundle.output_forms().clone(),
            })
            .expect("user bundle receipt must decode");
        let svc_view = svc_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: svc_bundle.output_forms().clone(),
            })
            .expect("service bundle receipt must decode");
        let compact_view = compact_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: compact_bundle.output_forms().clone(),
            })
            .expect("compact bundle receipt must decode");
        let override_view = override_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: override_bundle.output_forms().clone(),
            })
            .expect("override bundle receipt must decode");

        for kind in StoreRootKind::ALL {
            let expected_leaf = match kind {
                StoreRootKind::Config => r"\config",
                StoreRootKind::PlaintextCas => r"\plaintext-cas",
                StoreRootKind::CiphertextStore => r"\ciphertext-store",
                StoreRootKind::JobStore => r"\job-store",
                StoreRootKind::LogsAndMetrics => r"\logs-metrics",
                StoreRootKind::Temporary => r"\temp",
            };
            let user_path = &user_view.store_root(kind).directory_path;
            let svc_path = &svc_view.store_root(kind).directory_path;
            let compact_path = &compact_view.store_root(kind).directory_path;
            assert!(user_path.contains(WINDOWS_PLATFORM_PATHS_APP_DIR_NAME));
            assert!(user_path.ends_with(expected_leaf));
            assert!(svc_path.starts_with(r"C:\ProgramData\ChainTorrent\"));
            assert!(svc_path.ends_with(expected_leaf));
            assert!(!user_path.eq_ignore_ascii_case(svc_path));
            assert!(compact_path.len() <= usize::from(MIN_STORE_ROOT_PATH_BYTES));
        }
        assert_eq!(
            override_view
                .store_root(StoreRootKind::Config)
                .directory_path,
            custom_cfg
        );
    });
} // discover_resolves_full_compact_and_overridden_six_store_roots
