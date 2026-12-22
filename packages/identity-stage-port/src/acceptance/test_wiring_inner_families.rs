//! Unit tests covering inner-family selection refusal branch in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    AdmitDevicePlanParamsOverrides, BindIdentityPlanParamsOverrides,
    CoordinateQ17gPairingPlanParamsOverrides, IdentityCustodyCapability, IdentitySigningOrigin,
    IdentityStageCrashRepetitionBehavior, IdentityStageFinalityDeclaration,
    IdentityStageInnerFamilySelection, IdentityStageIrreversibleEffectDeclaration,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePlanParametersConstructorParamsOverrides,
    IdentityStageSideEffectDeclaration, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityPlanParamsOverrides, UpgradeCustodyInPlacePlanParamsOverrides,
    build_admit_device_plan_params, build_bind_identity_plan_params,
    build_coordinate_q17g_pairing_plan_params, build_identity_stage_member_declaration,
    build_identity_stage_plan_parameters, build_purge_revoked_device_plan_params,
    build_recover_identity_plan_params, build_upgrade_custody_in_place_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IC-05, IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION
/// Contract: admit_identity_stage_composition refuses declarations omitting mandatory inner families in canonical IdentityStageInnerFamilySelection::ALL ascending Ord order.
/// Arrange: declarations omitting Custody, PairingStage, Wallet (for external wallet), Identity, Chain, Submission, IdempotencyStore, AtRestCipher (on UpgradeCustodyInPlace and irreversible CoordinateQ17gPairing), and both Identity and Submission simultaneously on BindIdentity.
/// Act: invoke admit_identity_stage_composition for each omission case.
/// Assert: each returns Err(MissingInnerFamilySelection { operation, inner_family }) naming the earliest missing selection in canonical Ord order.
#[test]
fn refuses_missing_inner_family_selections_in_canonical_order() {
    // Arrange
    let all_inner = BTreeSet::from(IdentityStageInnerFamilySelection::ALL);
    let cases = [
        (
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_custody",
            IdentityStageOperationKind::BindIdentity,
            IdentityStageInnerFamilySelection::Custody,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| item != IdentityStageInnerFamilySelection::Custody)
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides::default(),
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_pairing_stage",
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityStageInnerFamilySelection::PairingStage,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| item != IdentityStageInnerFamilySelection::PairingStage)
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                        build_coordinate_q17g_pairing_plan_params(
                            CoordinateQ17gPairingPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_wallet",
            IdentityStageOperationKind::BindIdentity,
            IdentityStageInnerFamilySelection::Wallet,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| item != IdentityStageInnerFamilySelection::Wallet)
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    signing_origin: Some(IdentitySigningOrigin::ExternalWalletEip1193),
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_identity_and_submission_returns_earlier_identity",
            IdentityStageOperationKind::BindIdentity,
            IdentityStageInnerFamilySelection::Identity,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageInnerFamilySelection::Identity
                                    && item != IdentityStageInnerFamilySelection::Submission
                            })
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(IdentityStageOperationPlanParams::BindIdentity(
                        build_bind_identity_plan_params(BindIdentityPlanParamsOverrides::default()),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_chain",
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageInnerFamilySelection::Chain,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| item != IdentityStageInnerFamilySelection::Chain)
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                        build_recover_identity_plan_params(
                            RecoverIdentityPlanParamsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_submission",
            IdentityStageOperationKind::AdmitDevice,
            IdentityStageInnerFamilySelection::Submission,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| item != IdentityStageInnerFamilySelection::Submission)
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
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
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_idempotency_store",
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityStageInnerFamilySelection::IdempotencyStore,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageInnerFamilySelection::IdempotencyStore
                            })
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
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
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_at_rest_cipher_on_upgrade",
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            IdentityStageInnerFamilySelection::AtRestCipher,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| item != IdentityStageInnerFamilySelection::AtRestCipher)
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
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
            "BRANCH-ACCEPTANCE-MISSING-INNER-FAMILY-SELECTION: omit_at_rest_cipher_on_irreversible_pairing",
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityStageInnerFamilySelection::AtRestCipher,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    accepted_operations: Some(BTreeSet::from([
                        IdentityStageOperationKind::CoordinateQ17gPairing,
                    ])),
                    inner_family_selections: Some(
                        all_inner
                            .iter()
                            .copied()
                            .filter(|&item| item != IdentityStageInnerFamilySelection::AtRestCipher)
                            .collect(),
                    ),
                    operation_side_effects: Some(BTreeMap::from([(
                        IdentityStageOperationKind::CoordinateQ17gPairing,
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
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from(
                        IdentityCustodyCapability::ALL,
                    )),
                    operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                        build_coordinate_q17g_pairing_plan_params(
                            CoordinateQ17gPairingPlanParamsOverrides::default(),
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
        .map(|(case_name, op, expected_missing, decl, plan)| {
            let actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
                decl,
                plan,
                IdentityStageAcceptanceParamsOverrides::default(),
            ));
            (*case_name, *op, *expected_missing, actual)
        })
        .collect();

    // Assert
    for (case_name, op, expected_missing, actual) in actuals {
        assert_eq!(
            actual,
            Err(
                IdentityStageCompositionRefusal::MissingInnerFamilySelection {
                    operation: op,
                    inner_family: expected_missing,
                }
            ),
            "case failed: {case_name}"
        );
    }
} // refuses_missing_inner_family_selections_in_canonical_order
