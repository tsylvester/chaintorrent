//! Admitted stage-projection tests for [`super::accept_lifecycle`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior,
    LifecycleFinalityDeclaration, LifecycleFinalitySpec, LifecycleFinalityVerifiedParams,
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleInspectionOperation, LifecycleLockScope,
    LifecycleMemberDeclarationParamsOverrides, LifecycleMemberFinalityProfile,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecycleSagaCompletionOperation, LifecycleSlotRelation, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanVerifiedParamsOverrides, LifecycleTargetKind,
    build_lifecycle_member_declaration, build_lifecycle_stage_plan_params,
};

use super::accept_lifecycle;
use super::mock::{
    LifecycleAcceptanceDepsOverrides, LifecycleAcceptanceParamsOverrides,
    LifecycleAcceptancePayloadOverrides, build_lifecycle_acceptance_deps,
    build_lifecycle_acceptance_params, build_lifecycle_acceptance_payload,
};

/// Covers: IC-05, SI-06, IC-03, BRANCH-ACCEPT-ADMITTED
/// Contract: accept_lifecycle admits DaemonService Compensable primary mutations across all three LifecycleCompensableRefusalSpec postures and projects suite_id_form, binary_root_codec, binary_root_form, DurableStoreCustody, MatchingPrincipalUnitAndFencingFloor, stage_finality, and inherited_output_fields.
/// Arrange: Linux Systemd members across NeverAfterAdmission, PreEffectOnlyAfterAdmission, and MayFollowOwnEffectAfterAdmission paired with a ProtocolBytes64 + EvmAbi InstallService plan.
/// Act: evaluate accept_lifecycle for each refusal posture.
/// Assert: each returns Ok(LifecycleAcceptedForms) with matching DaemonService projections, 182B single-use form, DurableStoreCustody, requires_compensation_and_finalizer == true, and exact stage_finality.
#[test]
fn admits_daemon_service_compensable_mutations_across_refusal_specs() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let plan_params =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
            lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
            principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            binary_root_codec: Some(MerkleCodecKind::EvmAbi),
            ..Default::default()
        });
    let payload = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(plan_params.expected_input_forms()),
        received_single_use_form: None,
    });

    for refusal_spec in LifecycleCompensableRefusalSpec::ALL {
        let declaration =
            build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
                finality_profile: Some(LifecycleMemberFinalityProfile::CompensableOnly {
                    refusal_spec,
                    default_crash_repetition:
                        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
                }),
                ..Default::default()
            });
        let expected_finality =
            LifecycleFinalityDeclaration::new(LifecycleFinalityVerifiedParams {
                spec: LifecycleFinalitySpec::Compensable {
                    refusal_spec,
                    default_crash_repetition:
                        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
                },
            });

        // Act
        let accepted = accept_lifecycle(
            &deps,
            build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
                declaration: Some(declaration),
                plan_params: Some(plan_params),
            }),
            payload,
        )
        .expect("aligned DaemonService Compensable mutation must be admitted");

        // Assert
        assert_eq!(accepted.member, LifecycleIdentifier::Systemd);
        assert_eq!(accepted.operation, LifecycleOperationKind::InstallService);
        assert_eq!(accepted.target_kind, LifecycleTargetKind::DaemonService);
        assert_eq!(
            accepted.suite_id_form,
            Some(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64)
        );
        assert_eq!(accepted.binary_root_codec, Some(MerkleCodecKind::EvmAbi));
        assert_eq!(
            accepted.binary_root_form,
            Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            })
        );
        assert_eq!(
            accepted.accepted_single_use_form,
            Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 182,
            })
        );
        assert_eq!(
            accepted.single_use_commit_mode,
            Some(SingleUseCommitMode::DurableStoreCustody)
        );
        assert_eq!(accepted.single_use_secret_custody_class, None);
        assert_eq!(
            accepted.enforced_slot_relation,
            Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor)
        );
        assert_eq!(accepted.stage_finality, Some(expected_finality));
        assert!(accepted.requires_compensation_and_finalizer);
        assert_eq!(
            accepted.admitted_execution_scopes,
            BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ])
        );
        assert_eq!(
            accepted.settled_output_slot_custody,
            Some(OutputSlotCustodyMode::PublicMultiUse)
        );
        assert_eq!(
            accepted.computed_outcome_form,
            plan_params.computed_outcome_form()
        );
        assert_eq!(
            accepted.inherited_output_fields,
            plan_params.computed_outcome_form().inherited_fields()
        );
    }
} // admits_daemon_service_compensable_mutations_across_refusal_specs

/// Covers: IC-05, IC-03, BRANCH-ACCEPT-ADMITTED
/// Contract: accept_lifecycle admits SingleInstanceLock Resumable mutations with Absent authorization (AcquireLock) and Required LockLeaseRelease authorization (ReleaseLock) while omitting daemon-service suite and binary-root fields and reflecting per-operation crash repetition.
/// Arrange: ResumableOnly Launchd MacOs member with ReleaseLock in crash_repeating_primary_mutations paired with AcquireLock (Absent) and ReleaseLock (Required LockLeaseRelease, crash_repetition_admitted = true).
/// Act: evaluate accept_lifecycle on both single-instance lock mutations.
/// Assert: both return Ok(LifecycleAcceptedForms) with target_kind == SingleInstanceLock, suite_id_form == None, binary_root_codec == None, binary_root_form == None, requires_compensation_and_finalizer == false, and exact authorization, crash-repetition, and stage_finality fields.
#[test]
fn admits_single_instance_lock_resumable_mutations_with_and_without_auth() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            identifier: Some(LifecycleIdentifier::Launchd),
            host_platform: Some(LifecycleHostPlatform::MacOs),
            finality_profile: Some(LifecycleMemberFinalityProfile::ResumableOnly {
                admits_pre_effect_refusal_after_admission: true,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
            crash_repeating_primary_mutations: Some(BTreeSet::from([
                LifecyclePrimaryMutationOperation::ReleaseLock,
            ])),
            ..Default::default()
        });
    let acquire_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            host_platform: Some(LifecycleHostPlatform::MacOs),
            effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::AcquireLock,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let release_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            host_platform: Some(LifecycleHostPlatform::MacOs),
            effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::ReleaseLock,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: true,
            }),
            ..Default::default()
        });

    // Act
    let acquire_accepted = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(declaration.clone()),
            plan_params: Some(acquire_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(acquire_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    )
    .expect("AcquireLock Resumable stage must be admitted");
    let release_accepted = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: Some(release_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(release_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    )
    .expect("ReleaseLock Resumable stage with LockLeaseRelease must be admitted");

    // Assert
    assert_eq!(
        acquire_accepted.target_kind,
        LifecycleTargetKind::SingleInstanceLock
    );
    assert_eq!(acquire_accepted.suite_id_form, None);
    assert_eq!(acquire_accepted.binary_root_codec, None);
    assert_eq!(acquire_accepted.binary_root_form, None);
    assert_eq!(acquire_accepted.accepted_single_use_form, None);
    assert_eq!(acquire_accepted.single_use_commit_mode, None);
    assert_eq!(acquire_accepted.enforced_slot_relation, None);
    assert!(!acquire_accepted.requires_compensation_and_finalizer);
    assert_eq!(
        acquire_accepted.crash_repetition_behavior,
        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
    );
    assert_eq!(
        acquire_accepted.stage_finality,
        Some(LifecycleFinalityDeclaration::new(
            LifecycleFinalityVerifiedParams {
                spec: LifecycleFinalitySpec::Resumable {
                    admits_pre_effect_refusal_after_admission: true,
                    default_crash_repetition:
                        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
                },
            }
        ))
    );

    assert_eq!(
        release_accepted.target_kind,
        LifecycleTargetKind::SingleInstanceLock
    );
    assert_eq!(release_accepted.suite_id_form, None);
    assert_eq!(release_accepted.binary_root_codec, None);
    assert_eq!(release_accepted.binary_root_form, None);
    assert_eq!(
        release_accepted.single_use_commit_mode,
        Some(SingleUseCommitMode::DurableStoreCustody)
    );
    assert_eq!(
        release_accepted.enforced_slot_relation,
        Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor)
    );
    assert!(!release_accepted.requires_compensation_and_finalizer);
    assert_eq!(
        release_accepted.crash_repetition_behavior,
        LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
    );
    assert_eq!(
        release_accepted.stage_finality,
        Some(LifecycleFinalityDeclaration::new(
            LifecycleFinalityVerifiedParams {
                spec: LifecycleFinalitySpec::Resumable {
                    admits_pre_effect_refusal_after_admission: true,
                    default_crash_repetition: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
                },
            }
        ))
    );
} // admits_single_instance_lock_resumable_mutations_with_and_without_auth

/// Covers: IC-05, IC-03, BRANCH-ACCEPT-ADMITTED
/// Contract: accept_lifecycle admits read-only InspectLock and InspectService stages with stage_finality == None, requires_compensation_and_finalizer == false, settled_output_slot_custody == None, and [StageExecution, InnerFamilyCall] scopes.
/// Arrange: default Linux Systemd declaration paired with InspectLock and InspectService stage plans and aligned Absent payloads.
/// Act: evaluate accept_lifecycle on both inspection operations.
/// Assert: both return Ok(LifecycleAcceptedForms) with stage_finality == None, settled_output_slot_custody == None, target-gated suite/binary fields, and [StageExecution, InnerFamilyCall] admitted_execution_scopes.
#[test]
fn admits_read_only_inspections_without_finality_or_output_custody() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let inspect_lock_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            }),
            ..Default::default()
        });
    let inspect_service_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectService,
            }),
            ..Default::default()
        });

    // Act
    let lock_accepted = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            plan_params: Some(inspect_lock_plan),
            ..Default::default()
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(inspect_lock_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    )
    .expect("InspectLock must be admitted");
    let service_accepted = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            plan_params: Some(inspect_service_plan),
            ..Default::default()
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(inspect_service_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    )
    .expect("InspectService must be admitted");

    // Assert
    let expected_scopes = BTreeSet::from([
        ExecutionIdempotencyScopeKind::StageExecution,
        ExecutionIdempotencyScopeKind::InnerFamilyCall,
    ]);
    assert_eq!(lock_accepted.stage_finality, None);
    assert!(!lock_accepted.requires_compensation_and_finalizer);
    assert_eq!(lock_accepted.settled_output_slot_custody, None);
    assert_eq!(lock_accepted.suite_id_form, None);
    assert_eq!(lock_accepted.binary_root_form, None);
    assert_eq!(lock_accepted.admitted_execution_scopes, expected_scopes);

    assert_eq!(service_accepted.stage_finality, None);
    assert!(!service_accepted.requires_compensation_and_finalizer);
    assert_eq!(service_accepted.settled_output_slot_custody, None);
    assert_eq!(
        service_accepted.suite_id_form,
        Some(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64)
    );
    assert_eq!(
        service_accepted.binary_root_form,
        Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })
    );
    assert_eq!(service_accepted.admitted_execution_scopes, expected_scopes);
} // admits_read_only_inspections_without_finality_or_output_custody

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-ADMITTED
/// Contract: accept_lifecycle admits FinalizeService (SagaFinalizer) and CompensateService (SagaCompensation) on a CompensableOnly member with MayFollowOwnEffect posture, projecting Resumable stage_finality and requires_compensation_and_finalizer == false.
/// Arrange: CompensableOnly MayFollowOwnEffectAfterAdmission member paired with FinalizeService and CompensateService stage plans.
/// Act: evaluate accept_lifecycle on both saga-completion plans.
/// Assert: FinalizeService admits [SagaFinalizer], CompensateService admits [SagaCompensation], and both project Resumable PreEffectOnly stage_finality, requires_compensation_and_finalizer == false, and PublicMultiUse output custody.
#[test]
fn admits_saga_completion_operations_on_compensable_only_member() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            finality_profile: Some(LifecycleMemberFinalityProfile::CompensableOnly {
                refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
            ..Default::default()
        });
    let finalize_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::FinalizeService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let compensate_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::CompensateService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });

    // Act
    let finalize_accepted = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(declaration.clone()),
            plan_params: Some(finalize_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(finalize_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    )
    .expect("FinalizeService must be admitted on CompensableOnly member");
    let compensate_accepted = accept_lifecycle(
        &deps,
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: Some(compensate_plan),
        }),
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(compensate_plan.expected_input_forms()),
            received_single_use_form: None,
        }),
    )
    .expect("CompensateService must be admitted on CompensableOnly member");

    // Assert
    let expected_stage_finality = Some(LifecycleFinalityDeclaration::new(
        LifecycleFinalityVerifiedParams {
            spec: LifecycleFinalitySpec::Resumable {
                admits_pre_effect_refusal_after_admission: true,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            },
        },
    ));
    assert_eq!(
        finalize_accepted.admitted_execution_scopes,
        BTreeSet::from([ExecutionIdempotencyScopeKind::SagaFinalizer])
    );
    assert_eq!(finalize_accepted.stage_finality, expected_stage_finality);
    assert!(!finalize_accepted.requires_compensation_and_finalizer);
    assert_eq!(
        finalize_accepted.settled_output_slot_custody,
        Some(OutputSlotCustodyMode::PublicMultiUse)
    );

    assert_eq!(
        compensate_accepted.admitted_execution_scopes,
        BTreeSet::from([ExecutionIdempotencyScopeKind::SagaCompensation])
    );
    assert_eq!(compensate_accepted.stage_finality, expected_stage_finality);
    assert!(!compensate_accepted.requires_compensation_and_finalizer);
    assert_eq!(
        compensate_accepted.settled_output_slot_custody,
        Some(OutputSlotCustodyMode::PublicMultiUse)
    );
} // admits_saga_completion_operations_on_compensable_only_member
