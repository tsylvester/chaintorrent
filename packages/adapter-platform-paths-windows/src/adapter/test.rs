//! Unit tests for [`super`] covering construction, accessors, metadata-only `Debug`, pre-decode acceptance refusals, and input receipt decode refusals.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use platform_paths_port::acceptance::PlatformPathsCompositionRefusal;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
    PlatformPathsIdentifier, PlatformPathsInputSlot, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams, PlatformPathsSlot, PrincipalPermissionScope,
    StoreRootKind,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
    PlatformPathsRefusalDetail,
};
use platform_paths_port::port::{
    HostTargetProductConstructorParamsOverrides, HostTargetView, IPlatformPathsPort,
    PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, PlatformPathsPortProductError, arb_malformed_host_target_product,
    build_host_target_product,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config as ProptestConfig, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::settings::{
    WindowsPlatformPathsSettingsConstructorParamsOverrides, build_windows_platform_paths_settings,
};

use super::{
    DeterministicWindowsAdapterParamsOverrides, WindowsKnownFolderLookupOutcome,
    WindowsPlatformPathsAdapter, WindowsPlatformPathsAdapterConstructorParamsOverrides,
    build_deterministic_windows_adapter_params, build_windows_platform_paths_adapter,
    build_windows_platform_paths_adapter_constructor_params,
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

/// Covers: SI-03, SI-05, ST-02, BRANCH-ADAPTER-FROM-VALIDATED-AND-INSPECT
/// Contract: WindowsPlatformPathsAdapter::from_validated initializes declaration infallibly, exposes member/settings/declaration/call_bounds accessors, formats metadata-only secret-free Debug without override paths, and coerces into Arc<dyn IPlatformPathsPort> and PlatformPathsRegisteredMember.
/// Arrange: admitted WindowsPlatformPathsSettings carrying a Config override path and custom deadline.
/// Act: build adapter via build_windows_platform_paths_adapter, inspect accessors and Debug, convert one instance via into_port_arc and another via into_registered_member.
/// Assert: member is Windows, settings/declaration/call_bounds match, Debug omits raw override path, and both conversions yield Windows registrations with has_inner_family_selections == false.
#[test]
fn adapter_from_validated_and_inspect_projects_metadata_without_leaking_paths() {
    // Arrange
    let secret_override = String::from(r"D:\SensitiveUser\HiddenConfigRoot");
    let mut overrides = BTreeMap::new();
    overrides.insert(StoreRootKind::Config, secret_override.clone());
    let settings = build_windows_platform_paths_settings(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(512),
            store_root_overrides: Some(overrides),
            ..Default::default()
        },
    );
    let params = build_windows_platform_paths_adapter_constructor_params(
        WindowsPlatformPathsAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
        },
    );

    // Act
    let adapter = WindowsPlatformPathsAdapter::from_validated(params);
    let member = adapter.member();
    let settings_ref = adapter.settings().clone();
    let decl = adapter.declaration().clone();
    let bounds = adapter.call_bounds().clone();
    let debug_text = format!("{adapter:?}");
    let port_arc = adapter.into_port_arc();
    let second = build_windows_platform_paths_adapter(
        WindowsPlatformPathsAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
        },
    );
    let registered = second.into_registered_member();

    // Assert
    assert_eq!(member, PlatformPathsIdentifier::Windows);
    assert_eq!(settings_ref, settings);
    assert_eq!(decl.member(), PlatformPathsIdentifier::Windows);
    assert_eq!(decl.max_supported_path_bytes(), settings.path_byte_limit());
    assert!(!decl.has_inner_family_selections());
    assert_eq!(&bounds, settings.call_bounds());
    assert!(debug_text.contains("WindowsPlatformPathsAdapter"));
    assert!(!debug_text.contains(&secret_override));
    assert_eq!(std::sync::Arc::strong_count(&port_arc), 1);
    assert_eq!(registered.member(), PlatformPathsIdentifier::Windows);
    assert_eq!(registered.declaration(), &decl);
} // adapter_from_validated_and_inspect_projects_metadata_without_leaking_paths

/// Covers: SI-03, SI-05, XA-04, BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL
/// Contract: discover refuses an unaccepted input-slot form descriptor ahead of decoding or OS lookup with ValueRefusal, ReceiptFormRefusal naming the failed slot, and zero unconsumed single-use wrappers.
/// Arrange: a deterministic WindowsPlatformPathsAdapter whose backend would hang forever if reached, and a PosixAbsolute HostTarget input paired with a WindowsAbsolute plan.
/// Act: invoke IPlatformPathsPort::discover.
/// Assert: returns Err(PlatformPathsError) with ValueRefusal, ReceiptFormRefusal { expected_slot: Input(HostTarget) }, AdapterSelectionAndHostDetection, SelectSupportedPlatformMember, Windows member attribution, and zero unconsumed single-use wrappers.
#[test]
fn discover_refuses_pre_decode_input_slot_form_mismatch() {
    run_paused(async {
        // Arrange
        let adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PendingUntilCancelled,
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
        let mismatched_host =
            build_host_target_product(HostTargetProductConstructorParamsOverrides {
                form_descriptor: Some(HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
                    architecture: HostArchitectureIdentifier::X86_64,
                    permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                })),
                ..Default::default()
            });
        let execution_key = build_execution_stage_idempotency_key(Default::default());
        let payload = PlatformPathsPortPayload {
            execution_key,
            envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
                holder_principal: evm_principal(0x11_u8),
                host_target: mismatched_host,
            }),
        };

        // Act
        let err = adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: plan,
                },
                payload,
            )
            .await
            .expect_err("input-slot mismatch must fail before OS lookup");

        // Assert
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert_eq!(
            err.refusal_detail(),
            Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            })
        );
        assert_eq!(err.context().member, Some(PlatformPathsIdentifier::Windows));
        assert_eq!(err.context().execution_key, Some(execution_key));
        assert_eq!(
            err.context().failed_capability,
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
        );
        assert_eq!(
            err.context().recovery_action,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember
        );
        assert_eq!(err.unconsumed_single_use_count(), 0);
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    });
} // discover_refuses_pre_decode_input_slot_form_mismatch

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-DISCOVER-PRE-DECODE-STAGE-ACCEPTANCE-REFUSAL
/// Contract: discover refuses stage acceptance failures with failed_slot == None (such as PathByteLimitExceedsMemberMaximum) ahead of decoding or OS lookup, boxing PlatformPathsCompositionRefusal intact as the opaque member source.
/// Arrange: an adapter configured with max_path_bytes = 260 and PendingUntilCancelled backend, invoked with a plan requesting max_path_bytes = 512.
/// Act: invoke IPlatformPathsPort::discover.
/// Assert: returns Err(PlatformPathsError) with ValueRefusal, StoreRootDirectoryLayout, ConfigureDistinctBoundedStoreRoots, opaque member source downcasting to PathByteLimitExceedsMemberMaximum, and zero unconsumed single-use wrappers.
#[test]
fn discover_refuses_pre_decode_stage_acceptance_limit_exceeded() {
    run_paused(async {
        // Arrange
        let settings = build_windows_platform_paths_settings(
            WindowsPlatformPathsSettingsConstructorParamsOverrides {
                max_path_bytes: Some(260),
                ..Default::default()
            },
        );
        let adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(settings),
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PendingUntilCancelled,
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
            evm_principal(0x22_u8),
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
            .expect_err("stage plan ceiling above member max must be refused");

        // Assert
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert_eq!(err.context().member, Some(PlatformPathsIdentifier::Windows));
        assert_eq!(
            err.context().failed_capability,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout
        );
        assert_eq!(
            err.context().recovery_action,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
        );
        assert!(matches!(
            err.downcast_member_source::<PlatformPathsCompositionRefusal>(),
            Some(PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. })
        ));
        assert_eq!(err.unconsumed_single_use_count(), 0);
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    });
} // discover_refuses_pre_decode_stage_acceptance_limit_exceeded

/// Covers: SI-03, SI-05, XA-04, BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL
/// Contract: discover refuses malformed input product encodings after acceptance succeeds and before any OS lookup, downcasting the opaque member source to PlatformPathsPortProductError.
/// Arrange: an adapter with PendingUntilCancelled backend and a malformed HostTargetProduct generated by arb_malformed_host_target_product under an accepted WindowsAbsolute form descriptor.
/// Act: invoke IPlatformPathsPort::discover.
/// Assert: returns Err(PlatformPathsError) with ValueRefusal, Windows member attribution, opaque member source downcasting to PlatformPathsPortProductError, and zero unconsumed single-use wrappers.
#[test]
fn discover_refuses_malformed_input_receipt_before_os_lookup() {
    run_paused(async {
        // Arrange
        let adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PendingUntilCancelled,
                    ),
                    ..Default::default()
                },
            ),
        );
        let accepted_form = HostTargetFormDescriptor::WindowsAbsolute(HostTargetSpec {
            architecture: HostArchitectureIdentifier::X86_64,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        });
        let mut runner = TestRunner::new_with_rng(
            ProptestConfig::default(),
            TestRng::from_seed(proptest::test_runner::RngAlgorithm::ChaCha, &[0xA5_u8; 32]),
        );
        let malformed_host = arb_malformed_host_target_product(accepted_form)
            .new_tree(&mut runner)
            .unwrap_or_else(|err| panic!("malformed host target sample: {err}"))
            .current();
        let plan = windows_plan(
            HostArchitectureIdentifier::X86_64,
            PrincipalPermissionScope::HolderUserExclusive,
            512,
        );
        let execution_key = build_execution_stage_idempotency_key(Default::default());
        let payload = PlatformPathsPortPayload {
            execution_key,
            envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
                holder_principal: evm_principal(0x33_u8),
                host_target: malformed_host,
            }),
        };

        // Act
        let err = adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: plan,
                },
                payload,
            )
            .await
            .expect_err("malformed HostTargetProduct must fail receipt decoding");

        // Assert
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert_eq!(err.context().member, Some(PlatformPathsIdentifier::Windows));
        assert_eq!(err.context().execution_key, Some(execution_key));
        assert!(
            err.downcast_member_source::<PlatformPathsPortProductError>()
                .is_some()
        );
        assert_eq!(err.unconsumed_single_use_count(), 0);
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    });
} // discover_refuses_malformed_input_receipt_before_os_lookup
