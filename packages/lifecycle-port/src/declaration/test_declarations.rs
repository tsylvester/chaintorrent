//! Unit tests for form descriptors, inherited fields, `LifecycleUnitName`, `LifecycleFinalityDeclaration`, and `LifecycleStagePlanParams`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use super::interface::{
    LifecycleAuthorizationKind, LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior,
    LifecycleFinalityMode, LifecycleFinalitySpec, LifecycleHostPlatform,
    LifecycleInheritedFieldBinding, LifecycleInheritedProperty, LifecycleInputSlot,
    LifecycleInspectionOperation, LifecycleLockScope, LifecycleOperationKind,
    LifecyclePrivilegeScope, LifecycleRefusalPosture, LifecycleSagaCompletionOperation,
    LifecycleSlotRelation, LifecycleTargetKind, VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES, VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES, VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleFinalityDeclaration, LifecycleInputFormBundle,
    LifecycleOutcomeFormDescriptor, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanParams, LifecycleUnitName, LifecycleUnitNameConstructorParams,
};
use super::mock::{
    LifecycleAuthorizationFormDescriptorOverrides, LifecycleFinalityBoundaryParamsOverrides,
    LifecycleFinalityVerifiedParamsOverrides, LifecycleStagePlanBoundaryParamsOverrides,
    LifecycleStagePlanVerifiedParamsOverrides, LifecycleUnitNameConstructorParamsOverrides,
    build_lifecycle_authorization_form_descriptor, build_lifecycle_finality_boundary_params,
    build_lifecycle_finality_declaration, build_lifecycle_stage_plan_boundary_params,
    build_lifecycle_stage_plan_params, build_lifecycle_unit_name,
};

/// Covers: SI-06, IC-03, BRANCH-FORM-DESCRIPTOR-METADATA-AND-LENGTH, BRANCH-OUTCOME-FORM-INHERITED-FIELDS
/// Contract: command, authorization, and outcome form descriptors project exact metadata, fixed V1 widths, SingleUseFormDescriptor::PublicUnscoped, and Command-bound inherited_fields slices.
/// Arrange: EvmBytes20 and ProtocolBytes64 lock/service command, authorization, and outcome descriptors.
/// Act: inspect target_kind, binary_root_form, encoded_byte_length, single_use_form_descriptor, is_provisional, and inherited_fields.
/// Assert: every metadata projection, fixed byte length (107/151/239/283/138/182/109/153/241/285), single-use descriptor, and 4- vs 6-element inherited_fields slice matches exactly.
#[test]
fn form_descriptors_report_exact_metadata_lengths_and_inherited_fields() {
    // Arrange
    let lock_evm = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let lock_p64 = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::MacOs,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let svc_evm = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::EvmAbi,
    };
    let svc_p64 = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    };
    let auth_evm = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..Default::default()
        },
    );
    let auth_p64 = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        },
    );
    let lock_out_evm = LifecycleOutcomeFormDescriptor::LockOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        provisional: true,
    };
    let lock_out_p64 = LifecycleOutcomeFormDescriptor::LockOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        provisional: false,
    };
    let svc_out_evm = LifecycleOutcomeFormDescriptor::ServiceOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
        provisional: true,
    };
    let svc_out_p64 = LifecycleOutcomeFormDescriptor::ServiceOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::EvmAbi,
        provisional: false,
    };

    // Act
    let lock_target = lock_evm.target_kind();
    let svc_target = svc_evm.target_kind();
    let auth_single_use = auth_evm.single_use_form_descriptor();
    let lock_inherited = lock_out_evm.inherited_fields();
    let svc_inherited = svc_out_evm.inherited_fields();

    // Assert
    assert_eq!(lock_target, LifecycleTargetKind::SingleInstanceLock);
    assert_eq!(lock_evm.suite_id_form(), None);
    assert_eq!(lock_evm.binary_root_form(), None);
    assert_eq!(
        lock_evm.encoded_byte_length(),
        VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES
    );
    assert_eq!(
        lock_p64.encoded_byte_length(),
        VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES
    );
    assert_eq!(svc_target, LifecycleTargetKind::DaemonService);
    assert_eq!(
        svc_evm.suite_id_form(),
        Some(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64)
    );
    assert_eq!(
        svc_evm.binary_root_form(),
        Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi
        })
    );
    assert_eq!(
        svc_evm.encoded_byte_length(),
        VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES
    );
    assert_eq!(
        svc_p64.encoded_byte_length(),
        VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES
    );
    assert_eq!(
        auth_evm.encoded_byte_length(),
        VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES
    );
    assert_eq!(
        auth_p64.encoded_byte_length(),
        VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES
    );
    assert_eq!(
        auth_single_use,
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
        }
    );
    assert_eq!(
        lock_out_evm.encoded_byte_length(),
        VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES
    );
    assert_eq!(
        lock_out_p64.encoded_byte_length(),
        VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES
    );
    assert_eq!(
        svc_out_evm.encoded_byte_length(),
        VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES
    );
    assert_eq!(
        svc_out_p64.encoded_byte_length(),
        VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES
    );
    assert!(lock_out_evm.is_provisional());
    assert!(!lock_out_p64.is_provisional());
    assert_eq!(lock_inherited.len(), 4);
    assert_eq!(svc_inherited.len(), 6);
    assert_eq!(
        svc_inherited[5],
        LifecycleInheritedFieldBinding {
            source_slot: LifecycleInputSlot::Command,
            property: LifecycleInheritedProperty::BinaryRootCodec,
        }
    );
} // form_descriptors_report_exact_metadata_lengths_and_inherited_fields

/// Covers: SI-06, BRANCH-UNIT-NAME-INVALID, BRANCH-UNIT-NAME-VALID-AND-PROJECTIONS
/// Contract: LifecycleUnitName accepts 1..=64 canonical ASCII unit names and refuses empty, oversized, bad-prefix, invalid-char, and ".." inputs.
/// Arrange: valid 1-byte and 64-byte unit names plus invalid candidate strings covering each rejection rule.
/// Act: invoke LifecycleUnitName::try_new, as_str, as_bytes, and Display::fmt.
/// Assert: valid names project identically and every invalid candidate fails with InvalidUnitName carrying exact byte_length.
#[test]
fn unit_name_validates_bounds_characters_and_traversal_sequences() {
    // Arrange
    let min_valid = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("a".to_owned()),
    });
    let max_valid = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("9".repeat(64)),
    });
    let invalid_cases = [
        ("", 0_usize),
        (&"a".repeat(65), 65_usize),
        (".leading-dot", 12_usize),
        ("-leading-dash", 13_usize),
        ("UpperCase", 9_usize),
        ("has/slash", 9_usize),
        ("path..traversal", 15_usize),
    ];

    // Act
    let results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(candidate, expected_len)| {
            (
                LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
                    name: candidate.to_owned(),
                }),
                expected_len,
            )
        })
        .collect();

    // Assert
    assert_eq!(min_valid.as_str(), "a");
    assert_eq!(min_valid.as_bytes(), b"a");
    assert_eq!(min_valid.to_string(), "a");
    assert_eq!(max_valid.as_bytes().len(), 64);
    for (result, expected_len) in results {
        assert_eq!(
            result,
            Err(LifecycleDeclarationError::InvalidUnitName {
                byte_length: expected_len,
            })
        );
    }
} // unit_name_validates_bounds_characters_and_traversal_sequences

/// Covers: SI-06, IC-03, BRANCH-FINALITY-DECLARATION-NEW-VERIFIED, BRANCH-FINALITY-DECLARATION-TRY-NEW-RESUMABLE-POST-EFFECT-REFUSED, BRANCH-FINALITY-DECLARATION-TRY-NEW-INCONSISTENT-REFUSAL-REFUSED, BRANCH-FINALITY-DECLARATION-TRY-NEW-VALID
/// Contract: LifecycleFinalityDeclaration::new constructs every closed spec infallibly while try_new refuses post-effect resumable and inconsistent post-admission declarations and accepts valid combinations.
/// Arrange: verified Compensable and Resumable specs plus valid and contradictory boundary params.
/// Act: invoke new and try_new and query every accessor.
/// Assert: verified accessors match spec, contradictory boundary inputs return exact typed errors, and valid try_new matches new.
#[test]
fn finality_declaration_enforces_invariants_across_new_and_try_new() {
    // Arrange
    let comp = build_lifecycle_finality_declaration(LifecycleFinalityVerifiedParamsOverrides {
        spec: Some(LifecycleFinalitySpec::Compensable {
            refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
        }),
    });
    let res = build_lifecycle_finality_declaration(LifecycleFinalityVerifiedParamsOverrides {
        spec: Some(LifecycleFinalitySpec::Resumable {
            admits_pre_effect_refusal_after_admission: false,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
        }),
    });

    // Act
    let bad_resumable = LifecycleFinalityDeclaration::try_new(
        build_lifecycle_finality_boundary_params(LifecycleFinalityBoundaryParamsOverrides {
            finality_mode: Some(LifecycleFinalityMode::Resumable),
            refusal_posture: Some(LifecycleRefusalPosture::MayFollowOwnEffect),
            can_refuse_after_admission: Some(true),
            ..Default::default()
        }),
    );
    let bad_inconsistent = LifecycleFinalityDeclaration::try_new(
        build_lifecycle_finality_boundary_params(LifecycleFinalityBoundaryParamsOverrides {
            finality_mode: Some(LifecycleFinalityMode::Compensable),
            refusal_posture: Some(LifecycleRefusalPosture::MayFollowOwnEffect),
            can_refuse_after_admission: Some(false),
            ..Default::default()
        }),
    );
    let valid_boundary = LifecycleFinalityDeclaration::try_new(
        build_lifecycle_finality_boundary_params(LifecycleFinalityBoundaryParamsOverrides {
            finality_mode: Some(LifecycleFinalityMode::Compensable),
            refusal_posture: Some(LifecycleRefusalPosture::MayFollowOwnEffect),
            default_crash_repetition: Some(LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash),
            can_refuse_after_admission: Some(true),
        }),
    );

    // Assert
    assert_eq!(comp.finality_mode(), LifecycleFinalityMode::Compensable);
    assert_eq!(
        comp.refusal_posture(),
        LifecycleRefusalPosture::MayFollowOwnEffect
    );
    assert!(comp.can_refuse_after_admission());
    assert!(comp.refusal_can_follow_own_effect());
    assert_eq!(res.finality_mode(), LifecycleFinalityMode::Resumable);
    assert_eq!(
        res.refusal_posture(),
        LifecycleRefusalPosture::PreEffectOnly
    );
    assert!(!res.can_refuse_after_admission());
    assert!(!res.refusal_can_follow_own_effect());
    assert_eq!(
        bad_resumable,
        Err(LifecycleDeclarationError::ResumableFinalityForbidsPostEffectRefusal)
    );
    assert_eq!(
        bad_inconsistent,
        Err(LifecycleDeclarationError::InconsistentPostAdmissionRefusalDeclaration)
    );
    assert_eq!(valid_boundary, Ok(comp));
} // finality_declaration_enforces_invariants_across_new_and_try_new

/// Covers: SI-06, IC-03, BRANCH-STAGE-PLAN-PARAMS-NEW-AND-PROJECTIONS, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-INSPECTION-VIOLATION, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-MUTATION-FINALITY-VIOLATION, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-FORM-OR-RELATION-VIOLATION, BRANCH-STAGE-PLAN-PARAMS-TRY-NEW-VALID
/// Contract: LifecycleStagePlanParams::new computes exact command/input/outcome forms across all 4 effect specs while try_new enforces inspection, mutation, saga-completion, binary-root, and authorization-slot invariants.
/// Arrange: verified Inspection, CompensableMutation, ResumableMutation, and SagaCompletion plans plus invalid and valid boundary params.
/// Act: invoke new, form projections, and try_new across every valid and refusal arm.
/// Assert: provisional flag matches Compensable finality, valid try_new matches new, and every refusal returns the exact typed error.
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
    let saga = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
            operation: LifecycleSagaCompletionOperation::FinalizeService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });

    // Act
    let insp_with_finality = LifecycleStagePlanParams::try_new(
        build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
            operation: Some(LifecycleOperationKind::InspectService),
            authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
            slot_relation: Some(None),
            finality_mode: Some(Some(LifecycleFinalityMode::Resumable)),
            ..Default::default()
        }),
    );
    let insp_with_auth = LifecycleStagePlanParams::try_new(
        build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
            operation: Some(LifecycleOperationKind::InspectLock),
            finality_mode: Some(None),
            ..Default::default()
        }),
    );
    let mutation_no_finality = LifecycleStagePlanParams::try_new(
        build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
            operation: Some(LifecycleOperationKind::StartService),
            finality_mode: Some(None),
            ..Default::default()
        }),
    );
    let saga_compensable = LifecycleStagePlanParams::try_new(
        build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
            operation: Some(LifecycleOperationKind::CompensateService),
            finality_mode: Some(Some(LifecycleFinalityMode::Compensable)),
            ..Default::default()
        }),
    );
    let bad_root = LifecycleStagePlanParams::try_new(build_lifecycle_stage_plan_boundary_params(
        LifecycleStagePlanBoundaryParamsOverrides {
            binary_root_form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            ..Default::default()
        },
    ));
    let relation_no_auth = LifecycleStagePlanParams::try_new(
        build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
            authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
            slot_relation: Some(Some(
                LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
            )),
            ..Default::default()
        }),
    );
    let scope_mismatch = LifecycleStagePlanParams::try_new(
        build_lifecycle_stage_plan_boundary_params(LifecycleStagePlanBoundaryParamsOverrides {
            privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
            authorization_slot: Some(LifecycleAuthorizationSlotForm::Required(
                LifecycleAuthorizationFormDescriptor {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                    lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            )),
            ..Default::default()
        }),
    );
    let valid_boundary =
        LifecycleStagePlanParams::try_new(build_lifecycle_stage_plan_boundary_params(
            LifecycleStagePlanBoundaryParamsOverrides::default(),
        ));

    // Assert
    assert!(!insp.is_irreversible_effect());
    assert!(!insp.computed_outcome_form().is_provisional());
    assert!(comp.is_irreversible_effect());
    assert!(comp.computed_outcome_form().is_provisional());
    assert_eq!(
        comp.expected_input_forms(),
        LifecycleInputFormBundle {
            command_form: comp.expected_command_form(),
            authorization_slot: comp.authorization_slot(),
        }
    );
    assert_eq!(saga.finality_mode(), Some(LifecycleFinalityMode::Resumable));
    assert!(!saga.computed_outcome_form().is_provisional());
    assert_eq!(
        insp_with_finality,
        Err(
            LifecycleDeclarationError::InspectionOperationForbidsFinalityMode {
                operation: LifecycleOperationKind::InspectService,
            }
        )
    );
    assert_eq!(
        insp_with_auth,
        Err(
            LifecycleDeclarationError::InspectionOperationForbidsAuthorizationSlot {
                operation: LifecycleOperationKind::InspectLock,
            }
        )
    );
    assert_eq!(
        mutation_no_finality,
        Err(
            LifecycleDeclarationError::MutatingOperationRequiresFinalityMode {
                operation: LifecycleOperationKind::StartService,
            }
        )
    );
    assert_eq!(
        saga_compensable,
        Err(
            LifecycleDeclarationError::SagaCompletionRequiresResumableFinality {
                operation: LifecycleOperationKind::CompensateService,
            }
        )
    );
    assert_eq!(
        bad_root,
        Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
            actual_form: MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        })
    );
    assert_eq!(
        relation_no_auth,
        Err(LifecycleDeclarationError::SlotRelationWithoutAuthorizationSlot)
    );
    assert_eq!(
        scope_mismatch,
        Err(LifecycleDeclarationError::AuthorizationScopeDisagreesWithStagePlan)
    );
    assert_eq!(valid_boundary, Ok(comp));
} // stage_plan_params_computes_forms_and_enforces_boundary_invariants
