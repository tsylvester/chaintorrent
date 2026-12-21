//! Unit tests for `LifecycleStagePlanParams` verified/boundary constructors and deterministic form projections.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use super::interface::{
    LifecycleAuthorizationKind, LifecycleFinalityMode, LifecycleHostPlatform,
    LifecycleInspectionOperation, LifecycleLockScope, LifecycleOperationKind,
    LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope, LifecycleSagaCompletionOperation,
    LifecycleSlotRelation,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor, LifecycleInputFormBundle,
    LifecycleOutcomeFormDescriptor, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanParams,
};
use super::mock::{
    LifecycleAuthorizationFormDescriptorOverrides, LifecycleStagePlanBoundaryParamsOverrides,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_authorization_form_descriptor,
    build_lifecycle_stage_plan_boundary_params, build_lifecycle_stage_plan_params,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-STAGE-PLAN-PARAMS-NEW-AND-PROJECTIONS, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-INSPECTION-VIOLATION, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-MUTATION-FINALITY-VIOLATION, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-VALID
/// Contract: LifecycleStagePlanParams::new computes exact field accessors and command/input/outcome forms across all 4 effect specs while try_new enforces inspection, mutation, saga-completion, binary-root, and authorization-slot invariants.
/// Arrange: verified Inspection, CompensableMutation, ResumableMutation, and SagaCompletion plans plus a named table of invalid boundary params and valid boundary params.
/// Act: invoke new, field accessors, form projections, and try_new across every valid and refusal arm.
/// Assert: field accessors, expected_command_form, expected_input_forms, and computed_outcome_form match independent lock/service descriptors across all 4 specs, valid try_new matches new, and every named refusal row returns its exact typed error.
#[test]
fn stage_plan_params_computes_forms_and_enforces_boundary_invariants() {
    // Arrange
    let insp = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::Inspection {
            operation: LifecycleInspectionOperation::InspectLock,
        }),
        ..Default::default()
    });
    let comp =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default());
    let resumable = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let saga = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
            operation: LifecycleSagaCompletionOperation::FinalizeService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let refusal_cases = [
        (
            "inspection_forbids_finality_mode",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-INSPECTION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                operation: Some(LifecycleOperationKind::InspectService),
                authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
                slot_relation: Some(None),
                finality_mode: Some(Some(LifecycleFinalityMode::Resumable)),
                ..Default::default()
            }),
            Err(
                LifecycleDeclarationError::InspectionOperationForbidsFinalityMode {
                    operation: LifecycleOperationKind::InspectService,
                },
            ),
        ),
        (
            "inspection_forbids_authorization_slot",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-INSPECTION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                operation: Some(LifecycleOperationKind::InspectLock),
                finality_mode: Some(None),
                ..Default::default()
            }),
            Err(
                LifecycleDeclarationError::InspectionOperationForbidsAuthorizationSlot {
                    operation: LifecycleOperationKind::InspectLock,
                },
            ),
        ),
        (
            "inspection_forbids_slot_relation_without_authorization",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-INSPECTION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                operation: Some(LifecycleOperationKind::InspectLock),
                authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
                slot_relation: Some(Some(
                    LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                )),
                finality_mode: Some(None),
                ..Default::default()
            }),
            Err(LifecycleDeclarationError::SlotRelationWithoutAuthorizationSlot),
        ),
        (
            "primary_mutation_requires_finality_mode",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-MUTATION-FINALITY-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                operation: Some(LifecycleOperationKind::StartService),
                finality_mode: Some(None),
                ..Default::default()
            }),
            Err(
                LifecycleDeclarationError::MutatingOperationRequiresFinalityMode {
                    operation: LifecycleOperationKind::StartService,
                },
            ),
        ),
        (
            "saga_completion_requires_resumable_finality",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-MUTATION-FINALITY-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                operation: Some(LifecycleOperationKind::CompensateService),
                finality_mode: Some(Some(LifecycleFinalityMode::Compensable)),
                ..Default::default()
            }),
            Err(
                LifecycleDeclarationError::SagaCompletionRequiresResumableFinality {
                    operation: LifecycleOperationKind::CompensateService,
                },
            ),
        ),
        (
            "non_plaintext_public_binary_root_refused",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                binary_root_form: Some(MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                ..Default::default()
            }),
            Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                actual_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            }),
        ),
        (
            "mutation_forbids_slot_relation_without_authorization",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
                slot_relation: Some(Some(
                    LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                )),
                ..Default::default()
            }),
            Err(LifecycleDeclarationError::SlotRelationWithoutAuthorizationSlot),
        ),
        (
            "authorization_privilege_scope_disagrees_with_stage_plan",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
                authorization_slot: Some(LifecycleAuthorizationSlotForm::Required(
                    build_lifecycle_authorization_form_descriptor(
                        LifecycleAuthorizationFormDescriptorOverrides::default(),
                    ),
                )),
                ..Default::default()
            }),
            Err(LifecycleDeclarationError::AuthorizationScopeDisagreesWithStagePlan),
        ),
        (
            "authorization_lock_scope_disagrees_with_stage_plan",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
                authorization_slot: Some(LifecycleAuthorizationSlotForm::Required(
                    build_lifecycle_authorization_form_descriptor(
                        LifecycleAuthorizationFormDescriptorOverrides::default(),
                    ),
                )),
                ..Default::default()
            }),
            Err(LifecycleDeclarationError::AuthorizationScopeDisagreesWithStagePlan),
        ),
        (
            "authorization_principal_id_form_disagrees_with_stage_plan",
            "BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION",
            build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
                principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                authorization_slot: Some(LifecycleAuthorizationSlotForm::Required(
                    build_lifecycle_authorization_form_descriptor(
                        LifecycleAuthorizationFormDescriptorOverrides::default(),
                    ),
                )),
                ..Default::default()
            }),
            Err(LifecycleDeclarationError::AuthorizationScopeDisagreesWithStagePlan),
        ),
    ];
    let valid_boundary_params = build_lifecycle_stage_plan_boundary_params(
        LifecycleStagePlanBoundaryParamsOverrides::default(),
    );

    // Act
    let refusal_results: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, expected)| {
            (
                case_name,
                branch_tag,
                LifecycleStagePlanParams::try_new(params),
                expected,
            )
        })
        .collect();
    let valid_boundary = LifecycleStagePlanParams::try_new(valid_boundary_params);

    // Assert
    let expected_lock_cmd = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let expected_svc_cmd = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    };
    let expected_auth_slot =
        LifecycleAuthorizationSlotForm::Required(build_lifecycle_authorization_form_descriptor(
            LifecycleAuthorizationFormDescriptorOverrides {
                authorization_kind: Some(LifecycleAuthorizationKind::PresenceConfirmedMutation),
                privilege_scope: Some(LifecyclePrivilegeScope::UserPersistent),
                lock_scope: Some(LifecycleLockScope::UserPrincipalSingleInstance),
                principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            },
        ));
    let expected_committed_svc_outcome = LifecycleOutcomeFormDescriptor::ServiceOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
        provisional: false,
    };
    let expected_absent_svc_inputs = LifecycleInputFormBundle {
        command_form: expected_svc_cmd,
        authorization_slot: LifecycleAuthorizationSlotForm::Absent,
    };
    assert_eq!(insp.finality_mode(), None);
    assert!(!insp.is_irreversible_effect());
    assert_eq!(insp.expected_command_form(), expected_lock_cmd);
    assert_eq!(
        insp.expected_input_forms(),
        LifecycleInputFormBundle {
            command_form: expected_lock_cmd,
            authorization_slot: LifecycleAuthorizationSlotForm::Absent,
        }
    );
    assert_eq!(
        insp.computed_outcome_form(),
        LifecycleOutcomeFormDescriptor::LockOutcome {
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            provisional: false,
        }
    );
    assert_eq!(
        comp.finality_mode(),
        Some(LifecycleFinalityMode::Compensable)
    );
    assert!(comp.is_irreversible_effect());
    assert_eq!(
        (
            comp.operation(),
            comp.host_platform(),
            comp.privilege_scope(),
            comp.lock_scope(),
            comp.principal_id_form(),
            comp.suite_id_form(),
            comp.binary_root_codec(),
        ),
        (
            LifecycleOperationKind::InstallService,
            LifecycleHostPlatform::Linux,
            LifecyclePrivilegeScope::UserPersistent,
            LifecycleLockScope::UserPrincipalSingleInstance,
            PrincipalIdFormDescriptor::EvmBytes20,
            CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            MerkleCodecKind::FieldFrame,
        )
    );
    assert_eq!(
        comp.binary_root_form(),
        MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    );
    assert_eq!(comp.authorization_slot(), expected_auth_slot);
    assert_eq!(
        comp.slot_relation(),
        Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor)
    );
    assert!(!comp.crash_repetition_admitted());
    assert_eq!(comp.expected_command_form(), expected_svc_cmd);
    assert_eq!(
        comp.expected_input_forms(),
        LifecycleInputFormBundle {
            command_form: expected_svc_cmd,
            authorization_slot: expected_auth_slot,
        }
    );
    assert_eq!(
        comp.computed_outcome_form(),
        LifecycleOutcomeFormDescriptor::ServiceOutcome {
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
            provisional: true,
        }
    );
    assert_eq!(
        resumable.finality_mode(),
        Some(LifecycleFinalityMode::Resumable)
    );
    assert!(resumable.is_irreversible_effect());
    assert!(resumable.crash_repetition_admitted());
    assert_eq!(resumable.expected_command_form(), expected_svc_cmd);
    assert_eq!(resumable.expected_input_forms(), expected_absent_svc_inputs);
    assert_eq!(
        resumable.computed_outcome_form(),
        expected_committed_svc_outcome
    );
    assert_eq!(saga.finality_mode(), Some(LifecycleFinalityMode::Resumable));
    assert!(saga.is_irreversible_effect());
    assert!(saga.crash_repetition_admitted());
    assert_eq!(saga.expected_command_form(), expected_svc_cmd);
    assert_eq!(saga.expected_input_forms(), expected_absent_svc_inputs);
    assert_eq!(saga.computed_outcome_form(), expected_committed_svc_outcome);
    for (case_name, branch_tag, actual, expected) in refusal_results {
        assert_eq!(actual, expected, "{case_name} ({branch_tag})");
    }
    assert_eq!(valid_boundary, Ok(comp));
} // stage_plan_params_computes_forms_and_enforces_boundary_invariants
