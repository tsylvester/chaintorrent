//! Pure deterministic lifecycle acceptance implementation [`accept_lifecycle`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor,
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior,
    LifecycleFinalityDeclaration, LifecycleFinalityMode, LifecycleFinalitySpec,
    LifecycleFinalityVerifiedParams, LifecycleOperationKind, LifecycleOperationNarrowing,
    LifecycleRefusalPosture, LifecycleSlotRelation,
};

use super::interface::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleAcceptanceReturn, LifecycleAcceptedForms, LifecycleCompositionRefusal,
};

const fn build_stage_finality(
    stage_mode: LifecycleFinalityMode,
    member_finality: LifecycleFinalityDeclaration,
    crash_repetition_behavior: LifecycleCrashRepetitionBehavior,
) -> LifecycleFinalityDeclaration {
    let spec = match stage_mode {
        LifecycleFinalityMode::Compensable => {
            let refusal_spec = match (
                member_finality.can_refuse_after_admission(),
                member_finality.refusal_posture(),
            ) {
                (
                    false,
                    LifecycleRefusalPosture::PreEffectOnly
                    | LifecycleRefusalPosture::MayFollowOwnEffect,
                ) => LifecycleCompensableRefusalSpec::NeverAfterAdmission,
                (true, LifecycleRefusalPosture::PreEffectOnly) => {
                    LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission
                }
                (true, LifecycleRefusalPosture::MayFollowOwnEffect) => {
                    LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission
                }
            };
            LifecycleFinalitySpec::Compensable {
                refusal_spec,
                default_crash_repetition: crash_repetition_behavior,
            }
        }
        LifecycleFinalityMode::Resumable => LifecycleFinalitySpec::Resumable {
            admits_pre_effect_refusal_after_admission: member_finality.can_refuse_after_admission(),
            default_crash_repetition: crash_repetition_behavior,
        },
    };
    LifecycleFinalityDeclaration::new(LifecycleFinalityVerifiedParams { spec })
}

/// Evaluates pure deterministic pre-run fold and pre-decode receipt form acceptance for `lifecycle-port` (`IC-05`, `SI-06`, `IC-03`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-06, IC-03, BRANCH-ACCEPT-ADMITTED, BRANCH-ACCEPT-HOST-PLATFORM-MISMATCH
/// // Contract: accept_lifecycle admits aligned OS lifecycle member declarations, stage plan parameters, and per-slot descriptors into LifecycleAcceptedForms and refuses cross-platform stages ahead of member construction.
/// // Arrange: a Linux Systemd member declaration, an aligned Compensable InstallService stage plan with Required PresenceConfirmedMutation authorization, an aligned payload, and a conflicting MacOs stage plan.
/// // Act: invoke accept_lifecycle on both the Linux plan and the MacOs plan.
/// // Assert: Linux plan returns Ok(LifecycleAcceptedForms) with DurableStoreCustody and requires_compensation_and_finalizer == true, while MacOs plan returns Err(HostPlatformMismatch).
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use lifecycle_port::acceptance::{
///     LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
///     LifecycleCompositionRefusal, accept_lifecycle,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleAuthorizationKind, LifecycleAuthorizationSlotForm, LifecycleCompensableRefusalSpec,
///     LifecycleCrashRepetitionBehavior, LifecycleFinalitySpec, LifecycleHostPlatform,
///     LifecycleIdentifier, LifecycleLockScope, LifecycleLockScopeAdmission,
///     LifecycleMemberDeclaration, LifecycleMemberDeclarationParams,
///     LifecycleMemberFinalityProfile, LifecycleOperationKind, LifecyclePrimaryMutationOperation,
///     LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission,
///     LifecycleSlotRelation, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
///     LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams,
/// };
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
///
/// // Arrange
/// let declaration = LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
///     identifier: LifecycleIdentifier::Systemd,
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_admission: LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent,
///     lock_admission: LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance,
///     principal_admission: LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64,
///     finality_profile: LifecycleMemberFinalityProfile::CompensableAndResumable {
///         primary_finality: LifecycleFinalitySpec::Compensable {
///             refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
///             default_crash_repetition:
///                 LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
///         },
///     },
///     crash_repeating_primary_mutations: BTreeSet::new(),
/// });
/// let linux_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
///     effect_spec: LifecycleStageEffectSpec::CompensableMutation {
///         operation: LifecyclePrimaryMutationOperation::InstallService,
///         authorization: LifecycleStageAuthorizationSpec::Required {
///             authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
///             slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
///         },
///         crash_repetition_admitted: false,
///     },
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     binary_root_codec: MerkleCodecKind::FieldFrame,
/// });
/// let macos_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
///     effect_spec: LifecycleStageEffectSpec::CompensableMutation {
///         operation: LifecyclePrimaryMutationOperation::InstallService,
///         authorization: LifecycleStageAuthorizationSpec::Absent,
///         crash_repetition_admitted: false,
///     },
///     host_platform: LifecycleHostPlatform::MacOs,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     binary_root_codec: MerkleCodecKind::FieldFrame,
/// });
/// let linux_input_forms = linux_plan.expected_input_forms();
/// let received_single_use_form = match linux_input_forms.authorization_slot {
///     LifecycleAuthorizationSlotForm::Absent => None,
///     LifecycleAuthorizationSlotForm::Required(auth_form) => {
///         Some(auth_form.single_use_form_descriptor())
///     }
/// };
///
/// // Act
/// let admitted = accept_lifecycle(
///     &LifecycleAcceptanceDeps,
///     LifecycleAcceptanceParams {
///         declaration: declaration.clone(),
///         plan_params: linux_plan,
///     },
///     LifecycleAcceptancePayload {
///         input_forms: linux_input_forms,
///         received_single_use_form,
///     },
/// )?;
/// let refused = accept_lifecycle(
///     &LifecycleAcceptanceDeps,
///     LifecycleAcceptanceParams {
///         declaration,
///         plan_params: macos_plan,
///     },
///     LifecycleAcceptancePayload {
///         input_forms: macos_plan.expected_input_forms(),
///         received_single_use_form: None,
///     },
/// );
///
/// // Assert
/// assert_eq!(admitted.member, LifecycleIdentifier::Systemd);
/// assert_eq!(admitted.operation, LifecycleOperationKind::InstallService);
/// assert_eq!(
///     admitted.single_use_commit_mode,
///     Some(SingleUseCommitMode::DurableStoreCustody)
/// );
/// assert!(admitted.requires_compensation_and_finalizer);
/// assert_eq!(
///     refused,
///     Err(LifecycleCompositionRefusal::HostPlatformMismatch {
///         member: LifecycleIdentifier::Systemd,
///         declared_platform: LifecycleHostPlatform::Linux,
///         requested_platform: LifecycleHostPlatform::MacOs,
///     })
/// );
/// # Ok::<(), LifecycleCompositionRefusal>(())
/// ```
pub fn accept_lifecycle(
    deps: &LifecycleAcceptanceDeps,
    params: LifecycleAcceptanceParams,
    payload: LifecycleAcceptancePayload,
) -> LifecycleAcceptanceReturn {
    let LifecycleAcceptanceDeps = *deps;
    let member = params.declaration.identifier();

    if params.plan_params.host_platform() != params.declaration.host_platform() {
        return Err(LifecycleCompositionRefusal::HostPlatformMismatch {
            member,
            declared_platform: params.declaration.host_platform(),
            requested_platform: params.plan_params.host_platform(),
        });
    }

    if !params
        .declaration
        .accepted_privilege_scopes()
        .contains(&params.plan_params.privilege_scope())
    {
        return Err(LifecycleCompositionRefusal::UnacceptedPrivilegeScope {
            member,
            requested_scope: params.plan_params.privilege_scope(),
        });
    }

    if !params
        .declaration
        .accepted_lock_scopes()
        .contains(&params.plan_params.lock_scope())
    {
        return Err(LifecycleCompositionRefusal::UnacceptedLockScope {
            member,
            requested_scope: params.plan_params.lock_scope(),
        });
    }

    if !params
        .declaration
        .accepted_principal_id_forms()
        .contains(&params.plan_params.principal_id_form())
    {
        return Err(LifecycleCompositionRefusal::UnacceptedPrincipalIdForm {
            member,
            requested_form: params.plan_params.principal_id_form(),
        });
    }

    if !params
        .declaration
        .accepted_binary_root_codecs()
        .contains(&params.plan_params.binary_root_codec())
    {
        return Err(LifecycleCompositionRefusal::UnacceptedBinaryRootCodec {
            member,
            requested_codec: params.plan_params.binary_root_codec(),
        });
    }

    let operation = params.plan_params.operation();
    if !params
        .declaration
        .accepted_operations()
        .contains(&operation)
    {
        return Err(LifecycleCompositionRefusal::UnacceptedOperation {
            member,
            requested_operation: operation,
        });
    }

    match operation.into_narrowing() {
        LifecycleOperationNarrowing::Inspection(_)
        | LifecycleOperationNarrowing::SagaCompletion(_) => {}
        LifecycleOperationNarrowing::PrimaryMutation(_) => {
            if let Some(requested_finality) = params.plan_params.finality_mode() {
                if !params
                    .declaration
                    .accepted_finality_modes()
                    .contains(&requested_finality)
                {
                    return Err(LifecycleCompositionRefusal::UnacceptedFinalityMode {
                        member,
                        operation,
                        requested_finality,
                    });
                }
                if requested_finality == LifecycleFinalityMode::Resumable
                    && params
                        .declaration
                        .finality_declaration()
                        .refusal_can_follow_own_effect()
                {
                    return Err(
                        LifecycleCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                            member,
                            operation,
                            refusal_posture: params
                                .declaration
                                .finality_declaration()
                                .refusal_posture(),
                        },
                    );
                }
            }
        }
    }

    let crash_repetition_behavior = params.declaration.crash_repetition_for_operation(operation);
    if crash_repetition_behavior == LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
        && !params.plan_params.crash_repetition_admitted()
    {
        return Err(LifecycleCompositionRefusal::UnadmittedCrashRepetition {
            member,
            operation,
            declared_behavior: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
        });
    }

    match params.plan_params.authorization_slot() {
        LifecycleAuthorizationSlotForm::Absent => {}
        LifecycleAuthorizationSlotForm::Required(auth_form) => {
            match auth_form.authorization_kind {
                LifecycleAuthorizationKind::LockLeaseRelease
                    if operation != LifecycleOperationKind::ReleaseLock =>
                {
                    return Err(
                        LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation {
                            operation,
                            authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
                        },
                    );
                }
                LifecycleAuthorizationKind::LockLeaseRelease
                | LifecycleAuthorizationKind::PresenceConfirmedMutation => {}
            }
            if params.plan_params.slot_relation().is_none() {
                return Err(LifecycleCompositionRefusal::MissingRequiredSlotRelation {
                    expected_relation: LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                });
            }
        }
    }

    let actual_command_form = payload.input_forms.command_form;
    if !params
        .declaration
        .accepted_command_forms()
        .contains(&actual_command_form)
    {
        return Err(LifecycleCompositionRefusal::UnacceptedCommandForm {
            member,
            actual_form: actual_command_form,
        });
    }

    let expected_command_form = params.plan_params.expected_command_form();
    if actual_command_form != expected_command_form {
        return Err(LifecycleCompositionRefusal::CommandSlotFormMismatch {
            expected_form: expected_command_form,
            actual_form: actual_command_form,
        });
    }

    let actual_authorization_slot = payload.input_forms.authorization_slot;
    if !params
        .declaration
        .accepted_authorization_slots()
        .contains(&actual_authorization_slot)
    {
        return Err(
            LifecycleCompositionRefusal::UnacceptedAuthorizationSlotForm {
                member,
                actual_slot: actual_authorization_slot,
            },
        );
    }

    let expected_authorization_slot = params.plan_params.authorization_slot();
    if actual_authorization_slot != expected_authorization_slot {
        return Err(LifecycleCompositionRefusal::AuthorizationSlotFormMismatch {
            expected_slot: expected_authorization_slot,
            actual_slot: actual_authorization_slot,
        });
    }

    let (
        accepted_single_use_form,
        single_use_commit_mode,
        single_use_secret_custody_class,
        enforced_slot_relation,
    ) = match actual_authorization_slot {
        LifecycleAuthorizationSlotForm::Absent => {
            if let Some(actual_single_use_form) = payload.received_single_use_form {
                return Err(
                    LifecycleCompositionRefusal::UnexpectedSingleUseWrapperForm {
                        actual_single_use_form,
                    },
                );
            }
            (None, None, None, None)
        }
        LifecycleAuthorizationSlotForm::Required(auth_form) => {
            if let Some(actual_single_use_form) = payload.received_single_use_form
                && actual_single_use_form.custody_class() == Some(SecretCustodyClass::MemoryOnly)
            {
                return Err(
                    LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused {
                        custody_class: SecretCustodyClass::MemoryOnly,
                        actual_single_use_form,
                    },
                );
            }
            let expected_single_use_form = auth_form.single_use_form_descriptor();
            if payload.received_single_use_form != Some(expected_single_use_form) {
                return Err(
                    LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch {
                        expected_single_use_form,
                        actual_single_use_form: payload.received_single_use_form,
                    },
                );
            }
            (
                Some(expected_single_use_form),
                Some(SingleUseCommitMode::DurableStoreCustody),
                expected_single_use_form.custody_class(),
                Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
            )
        }
    };

    let binary_root_codec = match actual_command_form {
        LifecycleCommandFormDescriptor::SingleInstanceLock { .. } => None,
        LifecycleCommandFormDescriptor::DaemonService {
            binary_root_codec, ..
        } => Some(binary_root_codec),
    };

    let (
        stage_finality,
        requires_compensation_and_finalizer,
        admitted_execution_scopes,
        settled_output_slot_custody,
    ) = match operation.into_narrowing() {
        LifecycleOperationNarrowing::Inspection(_) => (
            None,
            false,
            BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ]),
            None,
        ),
        LifecycleOperationNarrowing::PrimaryMutation(_) => {
            let member_finality = params.declaration.finality_declaration();
            let stage_mode = params
                .plan_params
                .finality_mode()
                .unwrap_or(member_finality.finality_mode());
            (
                Some(build_stage_finality(
                    stage_mode,
                    member_finality,
                    crash_repetition_behavior,
                )),
                stage_mode.requires_compensation_and_finalizer(),
                BTreeSet::from([
                    ExecutionIdempotencyScopeKind::StageExecution,
                    ExecutionIdempotencyScopeKind::InnerFamilyCall,
                ]),
                Some(OutputSlotCustodyMode::PublicMultiUse),
            )
        }
        LifecycleOperationNarrowing::SagaCompletion(saga_op) => (
            Some(build_stage_finality(
                LifecycleFinalityMode::Resumable,
                params.declaration.finality_declaration(),
                crash_repetition_behavior,
            )),
            LifecycleFinalityMode::Resumable.requires_compensation_and_finalizer(),
            BTreeSet::from([saga_op.required_execution_scope()]),
            Some(OutputSlotCustodyMode::PublicMultiUse),
        ),
    };

    let computed_outcome_form = params.plan_params.computed_outcome_form();

    Ok(LifecycleAcceptedForms {
        member,
        operation,
        target_kind: operation.target_kind(),
        host_platform: params.plan_params.host_platform(),
        privilege_scope: params.plan_params.privilege_scope(),
        lock_scope: params.plan_params.lock_scope(),
        principal_id_form: params.plan_params.principal_id_form(),
        suite_id_form: actual_command_form.suite_id_form(),
        binary_root_codec,
        binary_root_form: actual_command_form.binary_root_form(),
        accepted_command_form: actual_command_form,
        accepted_authorization_slot: actual_authorization_slot,
        accepted_single_use_form,
        single_use_commit_mode,
        single_use_secret_custody_class,
        enforced_slot_relation,
        stage_finality,
        requires_compensation_and_finalizer,
        crash_repetition_behavior,
        admitted_execution_scopes,
        settled_output_slot_custody,
        computed_outcome_form,
        inherited_output_fields: computed_outcome_form.inherited_fields(),
    })
}
