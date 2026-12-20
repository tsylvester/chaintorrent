//! Finality, crash-repetition, authorization-kind, and cross-slot relation refusal tests for [`super::accept_lifecycle`].

use std::collections::BTreeSet;

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior,
    LifecycleFinalityMode, LifecycleFinalitySpec, LifecycleIdentifier,
    LifecycleMemberDeclarationParamsOverrides, LifecycleMemberFinalityProfile,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecycleRefusalPosture,
    LifecycleSlotRelation, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_member_declaration,
    build_lifecycle_stage_plan_params,
};

use super::accept_lifecycle;
use super::interface::LifecycleCompositionRefusal;
use super::mock::{
    LifecycleAcceptanceDepsOverrides, LifecycleAcceptanceParamsOverrides,
    LifecycleAcceptancePayloadOverrides, build_lifecycle_acceptance_deps,
    build_lifecycle_acceptance_params, build_lifecycle_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-UNACCEPTED-FINALITY-MODE
/// Contract: accept_lifecycle refuses Compensable primary mutations on ResumableOnly members and Resumable primary mutations on CompensableOnly members.
/// Arrange: (1) ResumableOnly member with CompensableMutation InstallService; (2) CompensableOnly member with ResumableMutation StartService.
/// Act: evaluate accept_lifecycle on both pairs.
/// Assert: both return Err(UnacceptedFinalityMode) carrying the exact member, operation, and requested_finality.
#[test]
fn refuses_unaccepted_finality_mode_on_primary_mutation() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let resumable_only =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            finality_profile: Some(LifecycleMemberFinalityProfile::ResumableOnly {
                admits_pre_effect_refusal_after_admission: true,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
            ..Default::default()
        });
    let compensable_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default());

    let compensable_only =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            finality_profile: Some(LifecycleMemberFinalityProfile::CompensableOnly {
                refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
            ..Default::default()
        });
    let resumable_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::StartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });

    // Act
    let comp_on_resumable = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(resumable_only),
            plan_params: Some(compensable_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(compensable_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );
    let res_on_compensable = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(compensable_only),
            plan_params: Some(resumable_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(resumable_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );

    // Assert
    assert_eq!(
        comp_on_resumable,
        Err(LifecycleCompositionRefusal::UnacceptedFinalityMode {
            member: LifecycleIdentifier::Systemd,
            operation: LifecycleOperationKind::InstallService,
            requested_finality: LifecycleFinalityMode::Compensable,
        })
    );
    assert_eq!(
        res_on_compensable,
        Err(LifecycleCompositionRefusal::UnacceptedFinalityMode {
            member: LifecycleIdentifier::Systemd,
            operation: LifecycleOperationKind::StartService,
            requested_finality: LifecycleFinalityMode::Resumable,
        })
    );
} // refuses_unaccepted_finality_mode_on_primary_mutation

/// Covers: IC-05, BRANCH-ACCEPT-POST-EFFECT-REFUSAL-REQUIRES-COMPENSABLE
/// Contract: accept_lifecycle refuses running a primary mutation as Resumable when the member declares MayFollowOwnEffect refusal posture.
/// Arrange: CompensableAndResumable member whose primary_finality uses MayFollowOwnEffectAfterAdmission paired with a ResumableMutation InstallService plan.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(PostEffectRefusalRequiresCompensableFinality { member: Systemd, operation: InstallService, refusal_posture: MayFollowOwnEffect }).
#[test]
fn refuses_resumable_primary_mutation_when_post_effect_refusal_possible() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            finality_profile: Some(LifecycleMemberFinalityProfile::CompensableAndResumable {
                primary_finality: LifecycleFinalitySpec::Compensable {
                    refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
                    default_crash_repetition:
                        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
                },
            }),
            ..Default::default()
        });
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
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
        Err(
            LifecycleCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                member: LifecycleIdentifier::Systemd,
                operation: LifecycleOperationKind::InstallService,
                refusal_posture: LifecycleRefusalPosture::MayFollowOwnEffect,
            }
        )
    );
} // refuses_resumable_primary_mutation_when_post_effect_refusal_possible

/// Covers: IC-05, IC-03, BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION
/// Contract: accept_lifecycle refuses a stage plan with crash_repetition_admitted == false when the member declares MayRepeatAfterCrash for the operation.
/// Arrange: member marking RestartService in crash_repeating_primary_mutations paired with a RestartService stage plan setting crash_repetition_admitted = false.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(UnadmittedCrashRepetition { member: Systemd, operation: RestartService, declared_behavior: MayRepeatAfterCrash }).
#[test]
fn refuses_unadmitted_crash_repetition() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            crash_repeating_primary_mutations: Some(BTreeSet::from([
                LifecyclePrimaryMutationOperation::RestartService,
            ])),
            ..Default::default()
        });
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::RestartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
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
        Err(LifecycleCompositionRefusal::UnadmittedCrashRepetition {
            member: LifecycleIdentifier::Systemd,
            operation: LifecycleOperationKind::RestartService,
            declared_behavior: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
        })
    );
} // refuses_unadmitted_crash_repetition

/// Covers: IC-05, IC-03, BRANCH-ACCEPT-INCOMPATIBLE-AUTHORIZATION-KIND
/// Contract: accept_lifecycle restricts LockLeaseRelease authorizations exclusively to ReleaseLock and refuses them on AcquireLock or service mutations.
/// Arrange: default member paired with AcquireLock and InstallService stage plans requiring LockLeaseRelease authorization with MatchingPrincipalUnitAndFencingFloor.
/// Act: evaluate accept_lifecycle on both plans.
/// Assert: both return Err(IncompatibleAuthorizationKindForOperation) with authorization_kind == LockLeaseRelease.
#[test]
fn refuses_lock_lease_release_authorization_on_non_release_operation() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let acquire_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::AcquireLock,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let install_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });

    // Act
    let acquire_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            plan_params: Some(acquire_plan),
            ..Default::default()
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(acquire_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );
    let install_result = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            plan_params: Some(install_plan),
            ..Default::default()
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(install_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    );

    // Assert
    assert_eq!(
        acquire_result,
        Err(
            LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation {
                operation: LifecycleOperationKind::AcquireLock,
                authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
            }
        )
    );
    assert_eq!(
        install_result,
        Err(
            LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation {
                operation: LifecycleOperationKind::InstallService,
                authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
            }
        )
    );
} // refuses_lock_lease_release_authorization_on_non_release_operation

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION
/// Contract: accept_lifecycle refuses a two-slot (Command, Authorization) stage plan whose slot_relation is None.
/// Arrange: InstallService stage plan requiring PresenceConfirmedMutation authorization with slot_relation = None.
/// Act: evaluate accept_lifecycle.
/// Assert: returns Err(MissingRequiredSlotRelation { expected_relation: MatchingPrincipalUnitAndFencingFloor }).
#[test]
fn refuses_required_authorization_without_slot_relation() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    slot_relation: None,
                },
                crash_repetition_admitted: false,
            }),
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
        Err(LifecycleCompositionRefusal::MissingRequiredSlotRelation {
            expected_relation: LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
        })
    );
} // refuses_required_authorization_without_slot_relation
