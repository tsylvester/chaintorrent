//! Platform, scope, descriptor, codec, and operation refusal branch tests for [`super::accept_lifecycle`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    LifecycleCommandFormDescriptor, LifecycleCrashRepetitionBehavior, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleLockScope, LifecycleLockScopeAdmission,
    LifecycleMemberDeclaration, LifecycleMemberDeclarationBoundaryParamsOverrides,
    LifecycleMemberDeclarationParamsOverrides, LifecycleMemberFinalityProfile,
    LifecycleOperationKind, LifecycleOutcomeFormDescriptor, LifecyclePrincipalWidthAdmission,
    LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission, LifecycleSagaCompletionOperation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_member_declaration,
    build_lifecycle_member_declaration_boundary_params, build_lifecycle_stage_plan_params,
};

use super::accept_lifecycle;
use super::interface::LifecycleCompositionRefusal;
use super::mock::{
    LifecycleAcceptanceDepsOverrides, LifecycleAcceptanceParamsOverrides,
    LifecycleAcceptancePayloadOverrides, build_lifecycle_acceptance_deps,
    build_lifecycle_acceptance_params, build_lifecycle_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-HOST-PLATFORM-MISMATCH
/// Contract: accept_lifecycle refuses a stage plan targeting a host platform different from the member declaration's host_platform.
/// Arrange: Linux Systemd declaration paired with a MacOs stage plan and aligned payload.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(HostPlatformMismatch { member: Systemd, declared_platform: Linux, requested_platform: MacOs }).
#[test]
fn refuses_host_platform_mismatch() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            host_platform: Some(LifecycleHostPlatform::MacOs),
            ..Default::default()
        });
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(plan_params.expected_input_forms()),
        received_single_use_form: None,
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(LifecycleCompositionRefusal::HostPlatformMismatch {
            member: LifecycleIdentifier::Systemd,
            declared_platform: LifecycleHostPlatform::Linux,
            requested_platform: LifecycleHostPlatform::MacOs,
        })
    );
} // refuses_host_platform_mismatch

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-UNACCEPTED-PRIVILEGE-SCOPE
/// Contract: accept_lifecycle refuses stage plans requesting a privilege scope omitted from the member's accepted_privilege_scopes set in both elevation directions.
/// Arrange: (1) UserPersistentOnly declaration with SystemElevated plan; (2) SystemElevatedOnly declaration with UserPersistent plan.
/// Act: evaluate accept_lifecycle for both pairs.
/// Assert: both return Err(UnacceptedPrivilegeScope) carrying the member identifier and offending requested_scope.
#[test]
fn refuses_unaccepted_privilege_scope() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let user_only_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            privilege_admission: Some(LifecyclePrivilegeScopeAdmission::UserPersistentOnly),
            ..Default::default()
        });
    let elevated_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
            ..Default::default()
        });
    let elevated_only_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            identifier: Some(LifecycleIdentifier::WindowsService),
            host_platform: Some(LifecycleHostPlatform::Windows),
            privilege_admission: Some(LifecyclePrivilegeScopeAdmission::SystemElevatedOnly),
            ..Default::default()
        });
    let user_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        host_platform: Some(LifecycleHostPlatform::Windows),
        privilege_scope: Some(LifecyclePrivilegeScope::UserPersistent),
        ..Default::default()
    });

    // Act
    let elevated_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(user_only_decl),
            plan_params: Some(elevated_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(elevated_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );
    let user_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(elevated_only_decl),
            plan_params: Some(user_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(user_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );

    // Assert
    assert_eq!(
        elevated_result,
        Err(LifecycleCompositionRefusal::UnacceptedPrivilegeScope {
            member: LifecycleIdentifier::Systemd,
            requested_scope: LifecyclePrivilegeScope::SystemElevated,
        })
    );
    assert_eq!(
        user_result,
        Err(LifecycleCompositionRefusal::UnacceptedPrivilegeScope {
            member: LifecycleIdentifier::WindowsService,
            requested_scope: LifecyclePrivilegeScope::UserPersistent,
        })
    );
} // refuses_unaccepted_privilege_scope

/// Covers: IC-05, IC-03, BRANCH-ACCEPT-UNACCEPTED-LOCK-SCOPE
/// Contract: accept_lifecycle refuses stage plans requesting a lock scope omitted from the member's accepted_lock_scopes set.
/// Arrange: UserPrincipalSingleInstanceOnly declaration with a MachineSingleInstance plan and MachineSingleInstanceOnly declaration with a UserPrincipalSingleInstance plan.
/// Act: evaluate accept_lifecycle on both pairs.
/// Assert: both fail with UnacceptedLockScope identifying the member and requested_scope.
#[test]
fn refuses_unaccepted_lock_scope() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let user_lock_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            lock_admission: Some(LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly),
            ..Default::default()
        });
    let machine_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
            ..Default::default()
        });
    let machine_lock_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            lock_admission: Some(LifecycleLockScopeAdmission::MachineSingleInstanceOnly),
            ..Default::default()
        });
    let user_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        lock_scope: Some(LifecycleLockScope::UserPrincipalSingleInstance),
        ..Default::default()
    });

    // Act
    let machine_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(user_lock_decl),
            plan_params: Some(machine_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(machine_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );
    let user_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(machine_lock_decl),
            plan_params: Some(user_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(user_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );

    // Assert
    assert_eq!(
        machine_result,
        Err(LifecycleCompositionRefusal::UnacceptedLockScope {
            member: LifecycleIdentifier::Systemd,
            requested_scope: LifecycleLockScope::MachineSingleInstance,
        })
    );
    assert_eq!(
        user_result,
        Err(LifecycleCompositionRefusal::UnacceptedLockScope {
            member: LifecycleIdentifier::Systemd,
            requested_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        })
    );
} // refuses_unaccepted_lock_scope

/// Covers: IC-05, BRANCH-ACCEPT-UNACCEPTED-PRINCIPAL-FORM
/// Contract: accept_lifecycle refuses holder principal widths absent from the member's accepted_principal_id_forms set.
/// Arrange: EvmBytes20Only declaration paired with a ProtocolBytes64 stage plan.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(UnacceptedPrincipalIdForm { member: Systemd, requested_form: ProtocolBytes64 }).
#[test]
fn refuses_unaccepted_principal_id_form() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            principal_admission: Some(LifecyclePrincipalWidthAdmission::EvmBytes20Only),
            ..Default::default()
        });
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        });
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(plan_params),
    });
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(plan_params.expected_input_forms()),
        received_single_use_form: None,
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(LifecycleCompositionRefusal::UnacceptedPrincipalIdForm {
            member: LifecycleIdentifier::Systemd,
            requested_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
} // refuses_unaccepted_principal_id_form

/// Covers: IC-05, BRANCH-ACCEPT-UNACCEPTED-BINARY-ROOT-CODEC
/// Contract: accept_lifecycle refuses a daemon binary Merkle commitment codec absent from the member's accepted_binary_root_codecs set.
/// Arrange: validated member declaration admitting only MerkleCodecKind::FieldFrame paired with a stage plan requesting MerkleCodecKind::EvmAbi.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(UnacceptedBinaryRootCodec { member: Systemd, requested_codec: EvmAbi }).
#[test]
fn refuses_unaccepted_binary_root_codec() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let mut boundary = build_lifecycle_member_declaration_boundary_params(
        LifecycleMemberDeclarationBoundaryParamsOverrides::default(),
    );
    boundary.accepted_binary_root_codecs = BTreeSet::from([MerkleCodecKind::FieldFrame]);
    boundary.accepted_command_forms.retain(|form| match form {
        LifecycleCommandFormDescriptor::SingleInstanceLock { .. } => true,
        LifecycleCommandFormDescriptor::DaemonService {
            binary_root_codec, ..
        } => *binary_root_codec == MerkleCodecKind::FieldFrame,
    });
    boundary.emitted_outcome_forms.retain(|form| match form {
        LifecycleOutcomeFormDescriptor::LockOutcome { .. } => true,
        LifecycleOutcomeFormDescriptor::ServiceOutcome {
            binary_root_codec, ..
        } => *binary_root_codec == MerkleCodecKind::FieldFrame,
    });
    let declaration = LifecycleMemberDeclaration::try_new(boundary)
        .expect("FieldFrame-only boundary member declaration must be valid");
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            binary_root_codec: Some(MerkleCodecKind::EvmAbi),
            ..Default::default()
        });
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(plan_params),
    });
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(plan_params.expected_input_forms()),
        received_single_use_form: None,
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(LifecycleCompositionRefusal::UnacceptedBinaryRootCodec {
            member: LifecycleIdentifier::Systemd,
            requested_codec: MerkleCodecKind::EvmAbi,
        })
    );
} // refuses_unaccepted_binary_root_codec

/// Covers: IC-05, BRANCH-ACCEPT-UNACCEPTED-OPERATION
/// Contract: accept_lifecycle refuses any operation absent from the member's accepted_operations set, including FinalizeService and CompensateService on a ResumableOnly member.
/// Arrange: ResumableOnly member declaration paired with FinalizeService and CompensateService saga-completion stage plans.
/// Act: evaluate accept_lifecycle for both saga-completion plans.
/// Assert: both return Err(UnacceptedOperation) carrying the member identifier and requested saga operation.
#[test]
fn refuses_unaccepted_operation() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            identifier: Some(LifecycleIdentifier::ScheduledTask),
            host_platform: Some(LifecycleHostPlatform::Windows),
            finality_profile: Some(LifecycleMemberFinalityProfile::ResumableOnly {
                admits_pre_effect_refusal_after_admission: true,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
            ..Default::default()
        });
    let finalize_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            host_platform: Some(LifecycleHostPlatform::Windows),
            effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::FinalizeService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let compensate_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            host_platform: Some(LifecycleHostPlatform::Windows),
            effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::CompensateService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });

    // Act
    let finalize_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(declaration.clone()),
            plan_params: Some(finalize_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(finalize_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );
    let compensate_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: Some(compensate_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(compensate_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );

    // Assert
    assert_eq!(
        finalize_result,
        Err(LifecycleCompositionRefusal::UnacceptedOperation {
            member: LifecycleIdentifier::ScheduledTask,
            requested_operation: LifecycleOperationKind::FinalizeService,
        })
    );
    assert_eq!(
        compensate_result,
        Err(LifecycleCompositionRefusal::UnacceptedOperation {
            member: LifecycleIdentifier::ScheduledTask,
            requested_operation: LifecycleOperationKind::CompensateService,
        })
    );
} // refuses_unaccepted_operation
