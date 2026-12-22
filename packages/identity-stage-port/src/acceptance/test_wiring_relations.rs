//! Unit tests covering cross-slot relation refusal branch in [`super`].

use std::collections::BTreeSet;

use crate::declaration::{
    CoordinateQ17gPairingPlanParamsOverrides, IdentityCustodyCapability,
    IdentityStageCrossSlotRelation, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationKind, IdentityStageOperationPlanParams,
    IdentityStagePlanParametersConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysPlanParamsOverrides,
    RotateAuthorityPlanParamsOverrides, RotatePqKeyCommitmentPlanParamsOverrides,
    build_coordinate_q17g_pairing_plan_params, build_identity_stage_member_declaration,
    build_identity_stage_plan_parameters, build_purge_revoked_device_plan_params,
    build_recover_identity_plan_params, build_register_envelope_keys_plan_params,
    build_rotate_authority_plan_params, build_rotate_pq_key_commitment_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IC-05, IW-01, IW-03, IW-05, IW-06, IW-07, EC-04, LC-13, X33, BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION
/// Contract: admit_identity_stage_composition refuses declarations omitting mandatory cross-slot relations in canonical IdentityStageCrossSlotRelation::ALL ascending Ord order.
/// Arrange: declarations omitting each of the eight IdentityStageCrossSlotRelation variants for its owning operation, plus a multi-omission case omitting both EnvelopeKeyDisjointFromWalletKey and PopMatchesEnvelopePublicKeyAndPrincipal on RegisterEnvelopeKeys.
/// Act: invoke admit_identity_stage_composition on each fixture.
/// Assert: each returns Err(MissingCrossSlotRelation { operation, relation }) naming the earliest missing relation in canonical Ord order.
#[test]
fn refuses_missing_cross_slot_relations_in_canonical_order() {
    // Arrange
    let all_relations = BTreeSet::from(IdentityStageCrossSlotRelation::ALL);
    let cases = [
        (
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_principal_matches_chain_forms",
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageCrossSlotRelation::PrincipalMatchesChainForms,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::PrincipalMatchesChainForms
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
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_signed_intent_matches_chain_and_action",
            IdentityStageOperationKind::BindIdentity,
            IdentityStageCrossSlotRelation::SignedIntentMatchesChainAndAction,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::SignedIntentMatchesChainAndAction
                            })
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
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_disjoint_and_pop_returns_earlier_disjoint",
            IdentityStageOperationKind::RegisterEnvelopeKeys,
            IdentityStageCrossSlotRelation::EnvelopeKeyDisjointFromWalletKey,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::EnvelopeKeyDisjointFromWalletKey
                                    && item != IdentityStageCrossSlotRelation::PopMatchesEnvelopePublicKeyAndPrincipal
                            })
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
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
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_pop_matches_envelope_and_principal",
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityStageCrossSlotRelation::PopMatchesEnvelopePublicKeyAndPrincipal,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::PopMatchesEnvelopePublicKeyAndPrincipal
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
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_pq_rotation_signed_by_anchor",
            IdentityStageOperationKind::RotatePqKeyCommitment,
            IdentityStageCrossSlotRelation::PqRotationSignedByExistingMlDsa87Anchor,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::PqRotationSignedByExistingMlDsa87Anchor
                            })
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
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
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_pairwise_wrap_coins_match",
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityStageCrossSlotRelation::PairwiseWrapCoinsMatchPairwiseEnvelopeForm,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::PairwiseWrapCoinsMatchPairwiseEnvelopeForm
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
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_authority_rotation_preserves_binding",
            IdentityStageOperationKind::RotateAuthority,
            IdentityStageCrossSlotRelation::AuthorityRotationPreservesParameterSetAndAssetBinding,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::AuthorityRotationPreservesParameterSetAndAssetBinding
                            })
                            .collect(),
                    ),
                    ..Default::default()
                },
            ),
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
        (
            "BRANCH-ACCEPTANCE-MISSING-CROSS-SLOT-RELATION: omit_revoked_device_purge_matches_state_view",
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityStageCrossSlotRelation::RevokedDevicePurgeMatchesStateViewDevice,
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(
                        all_relations
                            .iter()
                            .copied()
                            .filter(|&item| {
                                item != IdentityStageCrossSlotRelation::RevokedDevicePurgeMatchesStateViewDevice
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
            Err(IdentityStageCompositionRefusal::MissingCrossSlotRelation {
                operation: op,
                relation: expected_missing,
            }),
            "case failed: {case_name}"
        );
    }
} // refuses_missing_cross_slot_relations_in_canonical_order
