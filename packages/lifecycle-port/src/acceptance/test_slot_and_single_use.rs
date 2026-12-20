//! Command-slot, authorization-slot, and single-use wrapper refusal branch tests for [`super::accept_lifecycle`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind,
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleInputFormBundle, LifecycleLockScope,
    LifecycleMemberDeclarationParamsOverrides, LifecyclePrimaryMutationOperation,
    LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanVerifiedParamsOverrides,
    build_lifecycle_member_declaration, build_lifecycle_stage_plan_params,
};

use super::accept_lifecycle;
use super::interface::LifecycleCompositionRefusal;
use super::mock::{
    LifecycleAcceptanceDepsOverrides, LifecycleAcceptanceParamsOverrides,
    LifecycleAcceptancePayloadOverrides, build_lifecycle_acceptance_deps,
    build_lifecycle_acceptance_params, build_lifecycle_acceptance_payload,
};

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-UNACCEPTED-COMMAND-FORM
/// Contract: accept_lifecycle refuses a received command form descriptor absent from the selected member's accepted_command_forms set.
/// Arrange: valid Linux Systemd params paired with a MacOs SingleInstanceLock command form in payload.input_forms.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(UnacceptedCommandForm { member: Systemd, actual_form }).
#[test]
fn refuses_unaccepted_command_form() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides::default());
    let actual_form = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::MacOs,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(LifecycleInputFormBundle {
            command_form: actual_form,
            authorization_slot: params.plan_params.authorization_slot(),
        }),
        received_single_use_form: None,
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(LifecycleCompositionRefusal::UnacceptedCommandForm {
            member: LifecycleIdentifier::Systemd,
            actual_form,
        })
    );
} // refuses_unaccepted_command_form

/// Covers: IC-05, BRANCH-ACCEPT-COMMAND-SLOT-MISMATCH
/// Contract: accept_lifecycle refuses a command form admitted by the member when it disagrees with plan_params.expected_command_form().
/// Arrange: default DaemonService stage plan paired with an admitted Linux SingleInstanceLock command form in payload.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(CommandSlotFormMismatch { expected_form, actual_form }).
#[test]
fn refuses_command_slot_form_mismatch() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides::default());
    let expected_form = params.plan_params.expected_command_form();
    let actual_form = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(LifecycleInputFormBundle {
            command_form: actual_form,
            authorization_slot: params.plan_params.authorization_slot(),
        }),
        received_single_use_form: None,
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(LifecycleCompositionRefusal::CommandSlotFormMismatch {
            expected_form,
            actual_form,
        })
    );
} // refuses_command_slot_form_mismatch

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-UNACCEPTED-AUTHORIZATION-SLOT-FORM
/// Contract: accept_lifecycle refuses a received authorization slot form absent from the member's accepted_authorization_slots set.
/// Arrange: UserPersistentOnly Linux member and matching plan paired with a payload carrying a SystemElevated Required authorization slot.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(UnacceptedAuthorizationSlotForm { member: Systemd, actual_slot }).
#[test]
fn refuses_unaccepted_authorization_slot_form() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            privilege_admission: Some(LifecyclePrivilegeScopeAdmission::UserPersistentOnly),
            ..Default::default()
        });
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        declaration: Some(declaration),
        ..Default::default()
    });
    let actual_slot =
        LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
            authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
            privilege_scope: LifecyclePrivilegeScope::SystemElevated,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        });
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(LifecycleInputFormBundle {
            command_form: params.plan_params.expected_command_form(),
            authorization_slot: actual_slot,
        }),
        received_single_use_form: None,
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(
            LifecycleCompositionRefusal::UnacceptedAuthorizationSlotForm {
                member: LifecycleIdentifier::Systemd,
                actual_slot,
            }
        )
    );
} // refuses_unaccepted_authorization_slot_form

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-AUTHORIZATION-SLOT-MISMATCH
/// Contract: accept_lifecycle refuses absent required authorizations, unexpected authorizations when absent, and mismatched authorization-kind descriptors against plan_params.authorization_slot().
/// Arrange: (1) Required plan with Absent payload slot; (2) Absent plan with Required payload slot; (3) Required(PresenceConfirmedMutation) plan with Required(LockLeaseRelease) payload slot.
/// Act: evaluate accept_lifecycle across all three mismatch shapes.
/// Assert: all three fail with AuthorizationSlotFormMismatch carrying exact expected_slot and actual_slot.
#[test]
fn refuses_authorization_slot_form_mismatch() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let required_params =
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides::default());
    let expected_required = required_params.plan_params.authorization_slot();
    let absent_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::StartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let absent_params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        plan_params: Some(absent_plan),
        ..Default::default()
    });
    let wrong_kind_slot =
        LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
            authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        });

    // Act
    let missing_auth = accept_lifecycle(
        &deps,
        required_params.clone(),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(LifecycleInputFormBundle {
                command_form: required_params.plan_params.expected_command_form(),
                authorization_slot: LifecycleAuthorizationSlotForm::Absent,
            }),
            received_single_use_form: Some(None),
        }),
    );
    let extra_auth = accept_lifecycle(
        &deps,
        absent_params,
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(LifecycleInputFormBundle {
                command_form: absent_plan.expected_command_form(),
                authorization_slot: expected_required,
            }),
            received_single_use_form: None,
        }),
    );
    let wrong_kind = accept_lifecycle(
        &deps,
        required_params.clone(),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(LifecycleInputFormBundle {
                command_form: required_params.plan_params.expected_command_form(),
                authorization_slot: wrong_kind_slot,
            }),
            received_single_use_form: None,
        }),
    );

    // Assert
    assert_eq!(
        missing_auth,
        Err(LifecycleCompositionRefusal::AuthorizationSlotFormMismatch {
            expected_slot: expected_required,
            actual_slot: LifecycleAuthorizationSlotForm::Absent,
        })
    );
    assert_eq!(
        extra_auth,
        Err(LifecycleCompositionRefusal::AuthorizationSlotFormMismatch {
            expected_slot: LifecycleAuthorizationSlotForm::Absent,
            actual_slot: expected_required,
        })
    );
    assert_eq!(
        wrong_kind,
        Err(LifecycleCompositionRefusal::AuthorizationSlotFormMismatch {
            expected_slot: expected_required,
            actual_slot: wrong_kind_slot,
        })
    );
} // refuses_authorization_slot_form_mismatch

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPER-FORM
/// Contract: accept_lifecycle refuses any SingleUseFormDescriptor presented when the stage's authorization slot is Absent.
/// Arrange: Absent-authorization StartService stage plan paired with matching input_forms and an extraneous Some(SingleUseFormDescriptor).
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(UnexpectedSingleUseWrapperForm { actual_single_use_form }).
#[test]
fn refuses_unexpected_single_use_wrapper_form_when_slot_absent() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::StartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let extraneous = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 138,
    };
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(plan_params.expected_input_forms()),
        received_single_use_form: Some(Some(extraneous)),
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(
            LifecycleCompositionRefusal::UnexpectedSingleUseWrapperForm {
                actual_single_use_form: extraneous,
            }
        )
    );
} // refuses_unexpected_single_use_wrapper_form_when_slot_absent

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-MEMORY-ONLY-SINGLE-USE-CUSTODY-REFUSED
/// Contract: accept_lifecycle refuses memory-only secret single-use wrappers ahead of durable single-use custody.
/// Arrange: default Required-authorization params paired with a SingleUseFormDescriptor::Unscoped carrying SecretFormDescriptor::PieceGroupKey (MemoryOnly).
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(MemoryOnlySingleUseCustodyRefused { custody_class: MemoryOnly, actual_single_use_form }).
#[test]
fn refuses_memory_only_single_use_custody() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides::default());
    let memory_only_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(params.plan_params.expected_input_forms()),
        received_single_use_form: Some(Some(memory_only_form)),
    });

    // Act
    let actual = accept_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Err(
            LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused {
                custody_class: SecretCustodyClass::MemoryOnly,
                actual_single_use_form: memory_only_form,
            }
        )
    );
} // refuses_memory_only_single_use_custody

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-SINGLE-USE-WRAPPER-FORM-MISMATCH
/// Contract: accept_lifecycle refuses absent, wrong-width public, and custody-protected secret single-use wrapper descriptors disagreeing with auth_form.single_use_form_descriptor().
/// Arrange: default EvmBytes20 (138B) Required-authorization params paired with (1) None, (2) 182B PublicUnscoped, and (3) CustodyProtected IdentitySigningKey single-use descriptor.
/// Act: evaluate accept_lifecycle across all three mismatched wrapper cases.
/// Assert: all three fail with SingleUseAuthorizationWrapperFormMismatch reporting the expected 138B descriptor and exact received option.
#[test]
fn refuses_single_use_authorization_wrapper_form_mismatch() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides::default());
    let expected_single_use_form = match params.plan_params.authorization_slot() {
        LifecycleAuthorizationSlotForm::Required(auth_form) => {
            auth_form.single_use_form_descriptor()
        }
        LifecycleAuthorizationSlotForm::Absent => {
            panic!("default stage plan must require authorization")
        }
    };
    let wrong_width_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 182,
    };
    let custody_protected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };

    // Act
    let missing_wrapper = accept_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(params.plan_params.expected_input_forms()),
            received_single_use_form: Some(None),
        }),
    );
    let wrong_width = accept_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(params.plan_params.expected_input_forms()),
            received_single_use_form: Some(Some(wrong_width_form)),
        }),
    );
    let secret_wrapper = accept_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(params.plan_params.expected_input_forms()),
            received_single_use_form: Some(Some(custody_protected_form)),
        }),
    );

    // Assert
    assert_eq!(
        missing_wrapper,
        Err(
            LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch {
                expected_single_use_form,
                actual_single_use_form: None,
            }
        )
    );
    assert_eq!(
        wrong_width,
        Err(
            LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch {
                expected_single_use_form,
                actual_single_use_form: Some(wrong_width_form),
            }
        )
    );
    assert_eq!(
        secret_wrapper,
        Err(
            LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch {
                expected_single_use_form,
                actual_single_use_form: Some(custody_protected_form),
            }
        )
    );
} // refuses_single_use_authorization_wrapper_form_mismatch
