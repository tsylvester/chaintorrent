//! Unit tests covering finality, compensable upgrade, and crash-repetition refusal branches in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    AdmitDevicePlanParamsOverrides, IdentityCustodyCapability,
    IdentityStageCrashRepetitionBehavior, IdentityStageFinalityDeclaration,
    IdentityStageFinalityMode, IdentityStageIrreversibleEffectDeclaration,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePlanParametersConstructorParamsOverrides,
    IdentityStageSideEffectDeclaration, PurgeRevokedDevicePlanParamsOverrides,
    RegisterEnvelopeKeysPlanParamsOverrides, RescopeDevicePlanParamsOverrides,
    RevokeDevicePlanParamsOverrides, RotateAuthorityPlanParamsOverrides,
    RotatePqKeyCommitmentPlanParamsOverrides, UpgradeCustodyInPlacePlanParamsOverrides,
    build_admit_device_plan_params, build_identity_stage_member_declaration,
    build_identity_stage_plan_parameters, build_purge_revoked_device_plan_params,
    build_register_envelope_keys_plan_params, build_rescope_device_plan_params,
    build_revoke_device_plan_params, build_rotate_authority_plan_params,
    build_rotate_pq_key_commitment_plan_params, build_upgrade_custody_in_place_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IC-05, IW-02, IW-03, EC-04, LC-13, BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED
/// Contract: admit_identity_stage_composition refuses NonIrreversible side-effect declarations on all nine state-mutating operations.
/// Arrange: declaration marking all 11 operations NonIrreversible, tested across all nine state-mutating operations.
/// Act: invoke admit_identity_stage_composition for each state-mutating operation.
/// Assert: every call returns Err(IrreversibleSideEffectRequired { operation }).
#[test]
fn refuses_non_irreversible_declaration_on_state_mutating_operations() {
    // Arrange
    let side_effects: BTreeMap<_, _> = IdentityStageOperationKind::ALL
        .into_iter()
        .map(|op| {
            (
                op,
                IdentityStageSideEffectDeclaration::NonIrreversible {
                    can_refuse_after_admission: true,
                },
            )
        })
        .collect();
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            operation_side_effects: Some(side_effects),
            ..Default::default()
        },
    );
    let cases = [
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: bind_identity",
            IdentityStageOperationKind::BindIdentity,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides::default(),
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: register_envelope_keys",
            IdentityStageOperationKind::RegisterEnvelopeKeys,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                        build_register_envelope_keys_plan_params(
                            RegisterEnvelopeKeysPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: rotate_pq_key_commitment",
            IdentityStageOperationKind::RotatePqKeyCommitment,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(
                        IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                            build_rotate_pq_key_commitment_plan_params(
                                RotatePqKeyCommitmentPlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: admit_device",
            IdentityStageOperationKind::AdmitDevice,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                        build_admit_device_plan_params(AdmitDevicePlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: rescope_device",
            IdentityStageOperationKind::RescopeDevice,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::RescopeDevice(
                        build_rescope_device_plan_params(
                            RescopeDevicePlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: revoke_device",
            IdentityStageOperationKind::RevokeDevice,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::RevokeDevice(
                        build_revoke_device_plan_params(RevokeDevicePlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: purge_revoked_device",
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                            build_purge_revoked_device_plan_params(
                                PurgeRevokedDevicePlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: upgrade_custody_in_place",
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                            build_upgrade_custody_in_place_plan_params(
                                UpgradeCustodyInPlacePlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-IRREVERSIBLE-SIDE-EFFECT-REQUIRED: rotate_authority",
            IdentityStageOperationKind::RotateAuthority,
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                        build_rotate_authority_plan_params(
                            RotateAuthorityPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let actuals: Vec<_> = cases
        .iter()
        .map(|(case_name, op, plan)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                &decl,
                plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            ));
            (*case_name, *op, actual)
        })
        .collect();

    // Assert
    for (case_name, op, actual) in actuals {
        assert_eq!(
            actual,
            Err(IdentityStageCompositionRefusal::IrreversibleSideEffectRequired { operation: op }),
            "case failed: {case_name}"
        );
    }
} // refuses_non_irreversible_declaration_on_state_mutating_operations

/// Covers: IW-02, IW-04, BRANCH-ACCEPTANCE-COMPENSABLE-FINALITY-REQUIRED
/// Contract: admit_identity_stage_composition mandates Compensable finality on UpgradeCustodyInPlace and refuses Terminal and Resumable finality modes.
/// Arrange: UpgradeCustodyInPlace plan paired with member declarations declaring Terminal and Resumable finality on UpgradeCustodyInPlace.
/// Act: invoke admit_identity_stage_composition for both non-compensable declarations.
/// Assert: returns Err(CompensableFinalityRequired { operation: UpgradeCustodyInPlace, actual_finality_mode }) for Terminal and Resumable.
#[test]
fn refuses_non_compensable_finality_on_upgrade_custody_in_place() {
    // Arrange
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let cases = [
        (
            "BRANCH-ACCEPTANCE-COMPENSABLE-FINALITY-REQUIRED: terminal",
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    accepted_operations: Some(BTreeSet::from([
                        IdentityStageOperationKind::UpgradeCustodyInPlace,
                    ])),
                    operation_side_effects: Some(BTreeMap::from([(
                        IdentityStageOperationKind::UpgradeCustodyInPlace,
                        IdentityStageSideEffectDeclaration::Irreversible(
                            IdentityStageIrreversibleEffectDeclaration {
                                finality: IdentityStageFinalityDeclaration::Terminal {
                                    can_refuse_after_admission: false,
                                },
                                crash_repetition:
                                    IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
                            },
                        ),
                    )])),
                    ..Default::default()
                },
            ),
            IdentityStageFinalityMode::Terminal,
        ),
        (
            "BRANCH-ACCEPTANCE-COMPENSABLE-FINALITY-REQUIRED: resumable",
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    accepted_operations: Some(BTreeSet::from([
                        IdentityStageOperationKind::UpgradeCustodyInPlace,
                    ])),
                    operation_side_effects: Some(BTreeMap::from([(
                        IdentityStageOperationKind::UpgradeCustodyInPlace,
                        IdentityStageSideEffectDeclaration::Irreversible(
                            IdentityStageIrreversibleEffectDeclaration {
                                finality: IdentityStageFinalityDeclaration::Resumable {
                                    can_refuse_after_admission: true,
                                },
                                crash_repetition:
                                    IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
                            },
                        ),
                    )])),
                    ..Default::default()
                },
            ),
            IdentityStageFinalityMode::Resumable,
        ),
    ];

    // Act
    let actuals: Vec<_> = cases
        .iter()
        .map(|(case_name, decl, expected_mode)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                decl,
                &plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            ));
            (*case_name, *expected_mode, actual)
        })
        .collect();

    // Assert
    for (case_name, expected_mode, actual) in actuals {
        assert_eq!(
            actual,
            Err(
                IdentityStageCompositionRefusal::CompensableFinalityRequired {
                    operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
                    actual_finality_mode: expected_mode,
                }
            ),
            "case failed: {case_name}"
        );
    }
} // refuses_non_compensable_finality_on_upgrade_custody_in_place

/// Covers: IC-05, BRANCH-ACCEPTANCE-CRASH-REPETITION-NOT-ADMITTED
/// Contract: admit_identity_stage_composition refuses MayRepeatAfterCrash when plan_params.admit_crash_repetition() is false and admits when true.
/// Arrange: declaration marking BindIdentity MayRepeatAfterCrash paired with plans setting admit_crash_repetition to false and true.
/// Act: invoke admit_identity_stage_composition on both plans.
/// Assert: false plan returns Err(CrashRepetitionNotAdmitted { operation: BindIdentity }); true plan returns Ok.
#[test]
fn refuses_crash_repetition_unless_explicitly_admitted_by_plan() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([IdentityStageOperationKind::BindIdentity])),
            operation_side_effects: Some(BTreeMap::from([(
                IdentityStageOperationKind::BindIdentity,
                IdentityStageSideEffectDeclaration::Irreversible(
                    IdentityStageIrreversibleEffectDeclaration {
                        finality: IdentityStageFinalityDeclaration::Resumable {
                            can_refuse_after_admission: true,
                        },
                        crash_repetition: IdentityStageCrashRepetitionBehavior::MayRepeatAfterCrash,
                    },
                ),
            )])),
            ..Default::default()
        },
    );
    let refused_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            admit_crash_repetition: Some(false),
            ..Default::default()
        },
    );
    let admitted_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            admit_crash_repetition: Some(true),
            ..Default::default()
        },
    );

    // Act
    let refused = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &refused_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let admitted = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &admitted_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        refused,
        Err(
            IdentityStageCompositionRefusal::CrashRepetitionNotAdmitted {
                operation: IdentityStageOperationKind::BindIdentity,
            }
        )
    );
    assert!(admitted.is_ok());
} // refuses_crash_repetition_unless_explicitly_admitted_by_plan
