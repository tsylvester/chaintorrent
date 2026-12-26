//! Unit tests covering pre-dispatch refusals of `call_platform_paths` (unselected identifier, input-slot form refusals, and stage acceptance refusals) in [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::acceptance::PlatformPathsCompositionRefusal;
use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
    PlatformPathsIdentifier, PlatformPathsInputSlot,
    PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PlatformPathsPlanParametersConstructorParamsOverrides, PlatformPathsSlot,
    PrincipalPermissionScope, build_platform_paths_member_declaration,
    build_platform_paths_plan_parameters,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsErrorCause,
    PlatformPathsErrorConstructorParamsOverrides, PlatformPathsFailedCapability,
    PlatformPathsFailureContext, PlatformPathsRecoveryAction, PlatformPathsRefusalDetail,
    build_platform_paths_error,
};
use crate::port::{
    HostTargetProductConstructorParamsOverrides, IPlatformPathsPort,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope,
    build_host_target_product, build_platform_paths_discovery_input,
};

use super::test_harness::{TestPlatformPathsPort, TestPortBehavior, poll_ready};
use super::{
    EmptyPlatformPathsCallDepsParams, PlatformPathsCallDeps, PlatformPathsCallParams,
    PlatformPathsCallParamsOverrides, PlatformPathsCallPayloadOverrides,
    SinglePlatformPathsMemberDepsParams, ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_platform_paths_call_params, build_platform_paths_call_payload,
    build_platform_paths_registered_member, call_platform_paths,
};

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// Contract: call_platform_paths refuses an unregistered PlatformPathsIdentifier with ValueRefusal UnselectedIdentifier, exact AdapterSelectionAndHostDetection context, and zero single-use recovery.
/// Arrange: empty PlatformPathsCallDeps, a Windows call request, and a valid Fresh discovery payload.
/// Act: invoke call_platform_paths and poll the returned PlatformPathsCallFuture.
/// Assert: returns Err equal to the expected ValueRefusal UnselectedIdentifier PlatformPathsError with zero single-use wrappers.
#[test]
fn call_refuses_unselected_identifier_before_port_dispatch() -> Result<(), &'static str> {
    // Arrange
    let deps = PlatformPathsCallDeps::from_empty(EmptyPlatformPathsCallDepsParams {});
    let params = build_platform_paths_call_params(PlatformPathsCallParamsOverrides {
        identifier: Some(PlatformPathsIdentifier::Windows),
        plan_parameters: None,
    });
    let payload = build_platform_paths_call_payload(Default::default());
    let expected = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::ValueRefusal),
        context: Some(PlatformPathsFailureContext {
            execution_key: Some(payload.execution_key),
            member: Some(PlatformPathsIdentifier::Windows),
            principal_form: Some(payload.input_forms().holder_principal),
            store_root: None,
            failed_capability: PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            recovery_action: PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        }),
        cause: Some(PlatformPathsErrorCause::RefusalDetail(
            PlatformPathsRefusalDetail::UnselectedIdentifier {
                identifier: PlatformPathsIdentifier::Windows,
            },
        )),
        unconsumed_single_use_inputs: Some(Vec::new()),
    });

    // Act
    let result = poll_ready(call_platform_paths(&deps, params, payload))?;

    // Assert
    let Err(actual) = result else {
        assert!(result.is_err());
        return Ok(());
    };
    assert_eq!(actual, expected);
    assert_eq!(actual.unconsumed_single_use_count(), 0_usize);
    assert!(actual.into_unconsumed_single_use_inputs().is_empty());
    Ok(())
} // call_refuses_unselected_identifier_before_port_dispatch

/// Covers: SI-03@v2, SI-05@v2, BRANCH-CALL-RECEIPT-INPUT-SLOT-FORM-REFUSAL@v2
/// Contract: call_platform_paths refuses every input-slot acceptance mismatch (HolderPrincipal or HostTarget) with ValueRefusal ReceiptFormRefusal and exact capability/recovery classification without invoking IPlatformPathsPort::discover.
/// Arrange: a narrowed Linux declaration (EvmBytes20, PosixAbsolute, X86_64, HolderUserExclusive) paired with a call-counting port, plus a multi-arch/multi-scope Linux declaration for cross-slot mismatches, covering all 6 failed_slot()==Some(..) refusal variants.
/// Act: invoke call_platform_paths for each of the 6 input-slot mismatch cases.
/// Assert: every case returns Err matching the exact ValueRefusal ReceiptFormRefusal PlatformPathsError, zero single-use wrappers, and port.call_count() remains 0.
#[test]
fn call_refuses_all_input_slot_form_mismatches_without_invoking_port() -> Result<(), &'static str> {
    // Arrange
    let narrow_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            supported_architectures: Some(BTreeSet::from([HostArchitectureIdentifier::X86_64])),
            supported_permission_scopes: Some(BTreeSet::from([
                PrincipalPermissionScope::HolderUserExclusive,
            ])),
            ..Default::default()
        },
    );
    let narrow_port = Arc::new(TestPlatformPathsPort::new(
        narrow_decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let narrow_port_dyn: Arc<dyn IPlatformPathsPort> = narrow_port.clone();
    let narrow_deps =
        PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
            registered: build_platform_paths_registered_member(
                narrow_port_dyn,
                ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                    declaration: Some(narrow_decl),
                },
            ),
        });

    let wide_decl = build_platform_paths_member_declaration(Default::default());
    let wide_port = Arc::new(TestPlatformPathsPort::new(
        wide_decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let wide_port_dyn: Arc<dyn IPlatformPathsPort> = wide_port.clone();
    let wide_deps =
        PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
            registered: build_platform_paths_registered_member(
                wide_port_dyn,
                ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                    declaration: Some(wide_decl),
                },
            ),
        });

    let base_params = build_platform_paths_call_params(Default::default());
    let make_host_payload = |form: HostTargetFormDescriptor| {
        build_platform_paths_call_payload(PlatformPathsCallPayloadOverrides {
            execution_key: None,
            envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
                build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                    holder_principal: None,
                    host_target: Some(build_host_target_product(
                        HostTargetProductConstructorParamsOverrides {
                            form_descriptor: Some(form),
                            view: None,
                        },
                    )),
                }),
            )),
        })
    };
    let cases = [
        (
            &narrow_deps,
            build_platform_paths_call_payload(PlatformPathsCallPayloadOverrides {
                execution_key: None,
                envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
                    build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                        holder_principal: Some(build_principal_id(
                            PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                                view: None,
                            },
                        )),
                        host_target: None,
                    }),
                )),
            }),
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        (
            &narrow_deps,
            make_host_payload(HostTargetFormDescriptor::WindowsAbsolute(HostTargetSpec {
                architecture: HostArchitectureIdentifier::X86_64,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            })),
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        (
            &narrow_deps,
            make_host_payload(HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
                architecture: HostArchitectureIdentifier::Aarch64,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            })),
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        (
            &wide_deps,
            make_host_payload(HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
                architecture: HostArchitectureIdentifier::Aarch64,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            })),
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        (
            &narrow_deps,
            make_host_payload(HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
                architecture: HostArchitectureIdentifier::X86_64,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            })),
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        (
            &wide_deps,
            make_host_payload(HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
                architecture: HostArchitectureIdentifier::X86_64,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            })),
            PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
    ];

    // Act & Assert
    for (deps, payload, expected_slot, expected_cap, expected_recovery) in cases {
        let expected = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(PlatformPathsFailureContext {
                execution_key: Some(payload.execution_key),
                member: Some(PlatformPathsIdentifier::Linux),
                principal_form: Some(payload.input_forms().holder_principal),
                store_root: None,
                failed_capability: expected_cap,
                recovery_action: expected_recovery,
            }),
            cause: Some(PlatformPathsErrorCause::RefusalDetail(
                PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot },
            )),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
        let result = poll_ready(call_platform_paths(deps, base_params, payload))?;
        let Err(actual) = result else {
            assert!(result.is_err());
            return Ok(());
        };
        assert_eq!(actual, expected);
        assert!(actual.into_unconsumed_single_use_inputs().is_empty());
    }
    assert_eq!(narrow_port.call_count(), 0_usize);
    assert_eq!(wide_port.call_count(), 0_usize);
    Ok(())
} // call_refuses_all_input_slot_form_mismatches_without_invoking_port

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CALL-STAGE-ACCEPTANCE-REFUSAL@v2
/// Contract: call_platform_paths refuses every non-slot stage/plan acceptance refusal by boxing PlatformPathsCompositionRefusal intact as an opaque member source under ValueRefusal without invoking the port.
/// Arrange: a narrowed Linux declaration (StageExecution only, PosixAbsolute, X86_64, HolderUserExclusive, 256-byte max) wired with a call-counting port and all 5 non-slot stage refusal cases.
/// Act: invoke call_platform_paths for each of the 5 cases and downcast the opaque member source.
/// Assert: each returns ValueRefusal with exact capability/recovery context, downcast_member_source::<PlatformPathsCompositionRefusal>() equals the exact refusal, refusal_detail() is None, and port.call_count() is 0.
#[test]
fn call_refuses_all_stage_acceptance_failures_with_opaque_source() -> Result<(), &'static str> {
    // Arrange
    let decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            supported_architectures: Some(BTreeSet::from([HostArchitectureIdentifier::X86_64])),
            supported_permission_scopes: Some(BTreeSet::from([
                PrincipalPermissionScope::HolderUserExclusive,
            ])),
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
            ])),
            max_supported_path_bytes: Some(256_u16),
            ..Default::default()
        },
    );
    let port = Arc::new(TestPlatformPathsPort::new(
        decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let port_dyn: Arc<dyn IPlatformPathsPort> = port.clone();
    let deps = PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
        registered: build_platform_paths_registered_member(
            port_dyn,
            ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                declaration: Some(decl.clone()),
            },
        ),
    });

    let valid_plan = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            max_path_bytes: Some(256_u16),
            ..Default::default()
        },
    );
    let over_limit_plan = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            max_path_bytes: Some(512_u16),
            ..Default::default()
        },
    );
    let cases = [
        (
            PlatformPathsCallParams {
                identifier: PlatformPathsIdentifier::Linux,
                plan_parameters: valid_plan,
            },
            build_platform_paths_call_payload(PlatformPathsCallPayloadOverrides {
                execution_key: Some(build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        ..Default::default()
                    },
                )),
                envelope: None,
            }),
            PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
                member: PlatformPathsIdentifier::Linux,
                execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
            PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
            PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
        ),
        (
            PlatformPathsCallParams {
                identifier: PlatformPathsIdentifier::Linux,
                plan_parameters: build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                        max_path_bytes: Some(256_u16),
                        ..Default::default()
                    },
                ),
            },
            build_platform_paths_call_payload(Default::default()),
            PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
                member: PlatformPathsIdentifier::Linux,
                declared_path_syntax: PathSyntaxKind::PosixAbsolute,
                planned_path_syntax: PathSyntaxKind::WindowsAbsolute,
            },
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        (
            PlatformPathsCallParams {
                identifier: PlatformPathsIdentifier::Linux,
                plan_parameters: build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_architecture: Some(HostArchitectureIdentifier::Aarch64),
                        max_path_bytes: Some(256_u16),
                        ..Default::default()
                    },
                ),
            },
            build_platform_paths_call_payload(Default::default()),
            PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture {
                member: PlatformPathsIdentifier::Linux,
                planned_architecture: HostArchitectureIdentifier::Aarch64,
            },
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        (
            PlatformPathsCallParams {
                identifier: PlatformPathsIdentifier::Linux,
                plan_parameters: build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
                        max_path_bytes: Some(256_u16),
                        ..Default::default()
                    },
                ),
            },
            build_platform_paths_call_payload(Default::default()),
            PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope {
                member: PlatformPathsIdentifier::Linux,
                planned_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            },
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        (
            PlatformPathsCallParams {
                identifier: PlatformPathsIdentifier::Linux,
                plan_parameters: over_limit_plan,
            },
            build_platform_paths_call_payload(Default::default()),
            PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
                member: PlatformPathsIdentifier::Linux,
                requested_limit: over_limit_plan.path_byte_limit(),
                member_max_limit: decl.max_supported_path_bytes(),
            },
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        ),
    ];

    // Act & Assert
    for (params, payload, expected_refusal, expected_cap, expected_recovery) in cases {
        let expected = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            context: Some(PlatformPathsFailureContext {
                execution_key: Some(payload.execution_key),
                member: Some(PlatformPathsIdentifier::Linux),
                principal_form: Some(payload.input_forms().holder_principal),
                store_root: None,
                failed_capability: expected_cap,
                recovery_action: expected_recovery,
            }),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                expected_refusal,
            ))),
            unconsumed_single_use_inputs: Some(Vec::new()),
        });
        let result = poll_ready(call_platform_paths(&deps, params, payload))?;
        let Err(actual) = result else {
            assert!(result.is_err());
            return Ok(());
        };
        assert_eq!(actual, expected);
        assert!(actual.refusal_detail().is_none());
        assert_eq!(
            actual.downcast_member_source::<PlatformPathsCompositionRefusal>(),
            Some(&expected_refusal)
        );
        assert!(actual.into_unconsumed_single_use_inputs().is_empty());
    }
    assert_eq!(port.call_count(), 0_usize);
    Ok(())
} // call_refuses_all_stage_acceptance_failures_with_opaque_source
