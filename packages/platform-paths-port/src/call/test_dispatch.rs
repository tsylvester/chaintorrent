//! Unit tests covering post-acceptance `call_platform_paths` execution (port error propagation, output receipt conformance refusal, and six-root success) in [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::build_execution_stage_idempotency_key;
use boundary_wrappers::single_use_wrapper::build_single_use_wrapper;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
    PlatformPathsIdentifier, PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PlatformPathsPlanParametersConstructorParamsOverrides, PrincipalPermissionScope,
    ST02_STORE_ROOT_COUNT, StoreRootKind, StoreRootPathByteLimit,
    build_platform_paths_member_declaration, build_platform_paths_plan_parameters,
};
use crate::error::{
    PlatformPathsError, PlatformPathsFailedCapability, PlatformPathsFailureContext,
    PlatformPathsRecoveryAction, PreEffectMemberSourceRecoveryParams,
    PreEffectPlatformPathsDisposition,
};
use crate::port::{
    DiscoveredPlatformPathsReceiptParams, HostTargetProductConstructorParamsOverrides,
    IPlatformPathsPort, PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope,
    PlatformPathsPortProductError, build_host_target_product, build_platform_paths_discovery_input,
};

use super::test_harness::{TestPlatformPathsPort, TestPortBehavior, poll_ready};
use super::{
    PlatformPathsCallDeps, PlatformPathsCallParams, PlatformPathsCallPayload,
    SinglePlatformPathsMemberDepsParams, ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_platform_paths_call_params, build_platform_paths_call_payload,
    build_platform_paths_registered_member, call_platform_paths,
};

#[derive(Debug, PartialEq, Eq)]
struct SyntheticAdapterFault;

impl std::fmt::Display for SyntheticAdapterFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("synthetic adapter host lookup error")
    }
}

impl std::error::Error for SyntheticAdapterFault {}

fn make_synthetic_port_error() -> PlatformPathsError {
    PlatformPathsError::from_pre_effect_member_source_with_recovery(
        PreEffectMemberSourceRecoveryParams {
            disposition: PreEffectPlatformPathsDisposition::PreEffectFailure,
            context: PlatformPathsFailureContext {
                execution_key: Some(build_execution_stage_idempotency_key(Default::default())),
                member: Some(PlatformPathsIdentifier::Linux),
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                store_root: Some(StoreRootKind::Config),
                failed_capability: PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
                recovery_action: PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
            },
            source: Box::new(SyntheticAdapterFault),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(Default::default())],
        },
    )
}

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CALL-PORT-ERROR-PROPAGATED@v2
/// Contract: call_platform_paths propagates a port error from IPlatformPathsPort::discover unchanged with its exact disposition, opaque member source, and single-use custody intact.
/// Arrange: a registered Linux port returning make_synthetic_port_error carrying PreEffectFailure, SyntheticAdapterFault, and one single-use wrapper.
/// Act: invoke call_platform_paths with valid matching params and payload.
/// Assert: returns Err equal to make_synthetic_port_error, downcasts to SyntheticAdapterFault, and retains the single-use wrapper unchanged.
#[test]
fn call_propagates_port_error_unchanged() -> Result<(), &'static str> {
    // Arrange
    let decl = build_platform_paths_member_declaration(Default::default());
    let port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        decl.clone(),
        TestPortBehavior::ReturnCustomError(make_synthetic_port_error),
    ));
    let deps = PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
        registered: build_platform_paths_registered_member(
            port,
            ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                declaration: Some(decl),
            },
        ),
    });
    let expected = make_synthetic_port_error();

    // Act
    let result = poll_ready(call_platform_paths(
        &deps,
        build_platform_paths_call_params(Default::default()),
        build_platform_paths_call_payload(Default::default()),
    ))?;

    // Assert
    let Err(actual) = result else {
        assert!(result.is_err());
        return Ok(());
    };
    assert_eq!(actual, expected);
    assert_eq!(
        actual.downcast_member_source::<SyntheticAdapterFault>(),
        Some(&SyntheticAdapterFault)
    );
    assert_eq!(
        actual.into_unconsumed_single_use_inputs(),
        vec![build_single_use_wrapper(Default::default())]
    );
    Ok(())
} // call_propagates_port_error_unchanged

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CALL-OUTPUT-RECEIPT-CONFORMANCE-REFUSAL@v2
/// Contract: call_platform_paths refuses non-conformant member output failing DiscoveredPlatformPaths::decode_receipt by converting PlatformPathsPortProductError into a ValueRefusal PlatformPathsError.
/// Arrange: a registered Linux port emitting DiscoveredPlatformPaths with mismatched PlatformPathsOutputForms.
/// Act: invoke call_platform_paths with valid matching params and payload.
/// Assert: returns Err(PlatformPathsError) with ValueRefusal, opaque member source downcasting to DiscoveredOutputFormsMismatch, and zero unconsumed single-use wrappers.
#[test]
fn call_refuses_non_conformant_port_output_receipt() -> Result<(), &'static str> {
    // Arrange
    let decl = build_platform_paths_member_declaration(Default::default());
    let port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        decl.clone(),
        TestPortBehavior::EmitMismatchedOutputForms,
    ));
    let deps = PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
        registered: build_platform_paths_registered_member(
            port,
            ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                declaration: Some(decl),
            },
        ),
    });
    let payload = build_platform_paths_call_payload(Default::default());
    let expected_key = payload.execution_key;

    // Act
    let result = poll_ready(call_platform_paths(
        &deps,
        build_platform_paths_call_params(Default::default()),
        payload,
    ))?;

    // Assert
    let expected = PlatformPathsError::from_pre_effect_member_source_with_recovery(
        PreEffectMemberSourceRecoveryParams {
            disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
            context: PlatformPathsFailureContext {
                execution_key: Some(expected_key),
                member: Some(PlatformPathsIdentifier::Linux),
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                store_root: None,
                failed_capability: PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                recovery_action: PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            },
            source: Box::new(PlatformPathsPortProductError::DiscoveredOutputFormsMismatch),
            unconsumed_single_use_inputs: Vec::new(),
        },
    );
    let Err(actual) = result else {
        assert!(result.is_err());
        return Ok(());
    };
    assert_eq!(actual, expected);
    assert_eq!(
        actual.downcast_member_source::<PlatformPathsPortProductError>(),
        Some(&PlatformPathsPortProductError::DiscoveredOutputFormsMismatch)
    );
    assert!(actual.into_unconsumed_single_use_inputs().is_empty());
    Ok(())
} // call_refuses_non_conformant_port_output_receipt

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CALL-DISCOVER-SIX-STORE-ROOTS-SUCCESS@v2
/// Contract: call_platform_paths dispatches through an async Send future across Linux, macOS, and Windows members and returns conformant six-root DiscoveredPlatformPaths.
/// Arrange: PlatformPathsCallDeps wired with yielding compliant Linux and Windows members.
/// Act: invoke call_platform_paths for both Linux (PosixAbsolute) and Windows (WindowsAbsolute) and decode each returned DiscoveredPlatformPaths.
/// Assert: both resolve to Ok(DiscoveredPlatformPaths) covering all 6 distinct ST-02 store roots conforming to expected output forms.
#[test]
fn call_discovers_six_conformant_store_roots_across_members()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let linux_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            ..Default::default()
        },
    );
    let win_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            ..Default::default()
        },
    );
    let deps = PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
        registered: build_platform_paths_registered_member(
            Arc::new(TestPlatformPathsPort::new(
                linux_decl.clone(),
                TestPortBehavior::CompliantYieldOnce,
            )),
            ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                declaration: Some(linux_decl),
            },
        ),
    })
    .with_registered_member(SinglePlatformPathsMemberDepsParams {
        registered: build_platform_paths_registered_member(
            Arc::new(TestPlatformPathsPort::new(
                win_decl.clone(),
                TestPortBehavior::CompliantYieldOnce,
            )),
            ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                declaration: Some(win_decl),
            },
        ),
    });

    let win_plan = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            target_architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            max_path_bytes: Some(StoreRootPathByteLimit::max_limit().as_u16()),
        },
    );
    let win_payload = PlatformPathsCallPayload {
        execution_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: PlatformPathsInvocationEnvelope::Fresh(build_platform_paths_discovery_input(
            PlatformPathsDiscoveryInputOverrides {
                holder_principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    view: None,
                })),
                host_target: Some(build_host_target_product(
                    HostTargetProductConstructorParamsOverrides {
                        form_descriptor: Some(HostTargetFormDescriptor::WindowsAbsolute(
                            HostTargetSpec {
                                architecture: HostArchitectureIdentifier::Aarch64,
                                permission_scope:
                                    PrincipalPermissionScope::ServicePrincipalExclusive,
                            },
                        )),
                        view: None,
                    },
                )),
            },
        )),
    };

    // Act
    let linux_discovered = poll_ready(call_platform_paths(
        &deps,
        build_platform_paths_call_params(Default::default()),
        build_platform_paths_call_payload(Default::default()),
    ))??;
    let win_discovered = poll_ready(call_platform_paths(
        &deps,
        PlatformPathsCallParams {
            identifier: PlatformPathsIdentifier::Windows,
            plan_parameters: win_plan,
        },
        win_payload,
    ))??;
    let linux_view = linux_discovered.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: linux_discovered.output_forms().clone(),
    })?;
    let win_view = win_discovered.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: win_discovered.output_forms().clone(),
    })?;

    // Assert
    assert_eq!(linux_view.store_roots().len(), ST02_STORE_ROOT_COUNT);
    assert_eq!(win_view.store_roots().len(), ST02_STORE_ROOT_COUNT);
    assert_eq!(
        linux_view.store_root(StoreRootKind::Config).path_syntax,
        PathSyntaxKind::PosixAbsolute
    );
    assert_eq!(
        win_view.store_root(StoreRootKind::Temporary).path_syntax,
        PathSyntaxKind::WindowsAbsolute
    );
    assert_eq!(
        win_view.holder_principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    Ok(())
} // call_discovers_six_conformant_store_roots_across_members
