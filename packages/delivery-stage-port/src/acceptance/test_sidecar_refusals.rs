//! Unit tests for `ClaimLineage(SidecarAddition)` hash-card and sidecar Merkle-root refusals in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    ClaimLineageFormConstructorParamsOverrides, ClaimLineageMode, DeliveryStageFormDescriptor,
    DeliveryStageInputSlot, DeliveryStageMemberDeclarationConstructorParamsOverrides,
    DeliveryStageOperationKind, DeliveryStageOutputInheritanceOverrides, DeliveryStageOutputSlot,
    DeliveryStageSlotRelation, build_claim_lineage_form, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration, build_delivery_stage_output_inheritance,
};

use super::admit_delivery_stage_composition;
use super::interface::DeliveryStageInputSlotForm;
use super::interface_error::DeliveryStageCompositionRefusal;
use super::mock::{
    DeliveryStageInputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: CD-06, CD-08, BRANCH-ADMIT-SIDECAR-HASH-CARD-REFUSED
/// Contract: admit_delivery_stage_composition refuses SidecarAddition with FirstFinderEscrowPublic on Entitlement source or ExplicitPublisherConfidential on non-lattice Evm claimant.
/// Arrange: table of two named SidecarAddition cases built directly via build_* builders.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row returns IncompatibleSidecarAdditionHashCard with exact hash_card_form, chain_forms, source_identity_scope, and claimant_capability.
#[test]
fn admit_refuses_incompatible_sidecar_addition_hash_card() {
    // Arrange
    let entitlement_sidecar =
        build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::SidecarAddition),
            source_parameter_set_form: Some(
                ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            ),
            replacement_statement_form: Some(None),
            ..Default::default()
        });
    let evm_sidecar = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::SidecarAddition),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        claim_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        source_parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
        claimant_parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let sidecar_input_slots = BTreeSet::from([
        DeliveryStageInputSlot::DeploymentHashCard,
        DeliveryStageInputSlot::ParameterSet,
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlot::ClaimVoucher,
        DeliveryStageInputSlot::SidecarMerkleRoot,
    ]);
    let sidecar_output_slots = BTreeSet::from([DeliveryStageOutputSlot::ClaimSidecarRoot]);
    let sidecar_inheritance = BTreeSet::from([build_delivery_stage_output_inheritance(
        DeliveryStageOutputInheritanceOverrides {
            output_slot: Some(DeliveryStageOutputSlot::ClaimSidecarRoot),
            source_input_slot: Some(DeliveryStageInputSlot::SignedIntent),
            relation: Some(DeliveryStageSlotRelation::SignedIntentBindsChainAndReplayMode),
        },
    )]);
    let sidecar_root = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let cases = [
        (
            "entitlement_source_with_first_finder_escrow_public",
            "BRANCH-ADMIT-SIDECAR-HASH-CARD-REFUSED",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ClaimLineage(entitlement_sidecar),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        sidecar_input_slots.clone(),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        sidecar_output_slots.clone(),
                    )])),
                    output_inheritances: Some(sidecar_inheritance.clone()),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(
                    entitlement_sidecar,
                )),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::DeploymentHashCard,
                        DeliveryStageInputSlotForm::DeploymentHashCard(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            entitlement_sidecar.claimant_parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: entitlement_sidecar.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ClaimVoucher,
                        DeliveryStageInputSlotForm::ClaimVoucher {
                            form: entitlement_sidecar.claim_voucher_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::SidecarMerkleRoot,
                        DeliveryStageInputSlotForm::SidecarMerkleRoot(sidecar_root),
                    ),
                ])),
            }),
            DeliveryStageCompositionRefusal::IncompatibleSidecarAdditionHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                source_identity_scope: IdentityScope::Entitlement,
                claimant_capability: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        ),
        (
            "evm_sidecar_with_explicit_publisher_confidential",
            "BRANCH-ADMIT-SIDECAR-HASH-CARD-REFUSED",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ClaimLineage(evm_sidecar),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        sidecar_input_slots,
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        sidecar_output_slots,
                    )])),
                    output_inheritances: Some(sidecar_inheritance),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(evm_sidecar)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::DeploymentHashCard,
                        DeliveryStageInputSlotForm::DeploymentHashCard(
                            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            evm_sidecar.claimant_parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: evm_sidecar.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ClaimVoucher,
                        DeliveryStageInputSlotForm::ClaimVoucher {
                            form: evm_sidecar.claim_voucher_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::SidecarMerkleRoot,
                        DeliveryStageInputSlotForm::SidecarMerkleRoot(sidecar_root),
                    ),
                ])),
            }),
            DeliveryStageCompositionRefusal::IncompatibleSidecarAdditionHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                source_identity_scope: IdentityScope::Asset,
                claimant_capability: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, branch_tag, declaration, params, inputs, expected)| {
                (
                    case_name,
                    branch_tag,
                    admit_delivery_stage_composition(&declaration, params, inputs),
                    expected,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, Err(expected), "{case_name} ({branch_tag})");
    }
} // admit_refuses_incompatible_sidecar_addition_hash_card

/// Covers: CD-06, BRANCH-ADMIT-SIDECAR-MERKLE-ROOT-REFUSED
/// Contract: admit_delivery_stage_composition refuses non-Sidecar Merkle root roles and mismatched commitment schemes on ClaimLineage(SidecarAddition).
/// Arrange: SidecarAddition declaration and a 2-row table built directly via build_* builders carrying Ciphertext role and Blake3Bao1k scheme.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row returns SidecarMerkleRootFormRefused with expected_scheme_id == CtMerkle512_4kV1 and exact actual_form.
#[test]
fn admit_refuses_non_sidecar_or_wrong_scheme_merkle_root() {
    // Arrange
    let sidecar_pq = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::SidecarAddition),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let declaration = build_delivery_stage_member_declaration(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            accepted_forms: Some(BTreeSet::from([DeliveryStageFormDescriptor::ClaimLineage(
                sidecar_pq,
            )])),
            accepted_input_slots: Some(BTreeMap::from([(
                DeliveryStageOperationKind::ClaimLineage,
                BTreeSet::from([
                    DeliveryStageInputSlot::DeploymentHashCard,
                    DeliveryStageInputSlot::ParameterSet,
                    DeliveryStageInputSlot::SignedIntent,
                    DeliveryStageInputSlot::ClaimVoucher,
                    DeliveryStageInputSlot::SidecarMerkleRoot,
                ]),
            )])),
            emitted_output_slots: Some(BTreeMap::from([(
                DeliveryStageOperationKind::ClaimLineage,
                BTreeSet::from([DeliveryStageOutputSlot::ClaimSidecarRoot]),
            )])),
            output_inheritances: Some(BTreeSet::from([build_delivery_stage_output_inheritance(
                DeliveryStageOutputInheritanceOverrides {
                    output_slot: Some(DeliveryStageOutputSlot::ClaimSidecarRoot),
                    source_input_slot: Some(DeliveryStageInputSlot::SignedIntent),
                    relation: Some(DeliveryStageSlotRelation::SignedIntentBindsChainAndReplayMode),
                },
            )])),
            finality_by_operation: Some(BTreeMap::from([(
                DeliveryStageOperationKind::ClaimLineage,
                build_delivery_stage_finality_declaration(Default::default()),
            )])),
            ..Default::default()
        },
    );
    let wrong_role_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let wrong_scheme_root = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let hash_card_slot = (
        DeliveryStageInputSlot::DeploymentHashCard,
        DeliveryStageInputSlotForm::DeploymentHashCard(
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        ),
    );
    let param_slot = (
        DeliveryStageInputSlot::ParameterSet,
        DeliveryStageInputSlotForm::ParameterSet(sidecar_pq.claimant_parameter_set_form()),
    );
    let intent_slot = (
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlotForm::SignedIntent {
            form: sidecar_pq.signed_intent_form(),
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
    );
    let voucher_slot = (
        DeliveryStageInputSlot::ClaimVoucher,
        DeliveryStageInputSlotForm::ClaimVoucher {
            form: sidecar_pq.claim_voucher_form(),
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
    );
    let cases = [
        (
            "sidecar_merkle_root_ciphertext_role",
            "BRANCH-ADMIT-SIDECAR-MERKLE-ROOT-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(sidecar_pq)),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    param_slot,
                    intent_slot,
                    voucher_slot,
                    (
                        DeliveryStageInputSlot::SidecarMerkleRoot,
                        DeliveryStageInputSlotForm::SidecarMerkleRoot(wrong_role_root),
                    ),
                ])),
            }),
            DeliveryStageCompositionRefusal::SidecarMerkleRootFormRefused {
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_form: wrong_role_root,
            },
        ),
        (
            "sidecar_merkle_root_blake3_bao1k_scheme",
            "BRANCH-ADMIT-SIDECAR-MERKLE-ROOT-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(sidecar_pq)),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    hash_card_slot,
                    param_slot,
                    intent_slot,
                    voucher_slot,
                    (
                        DeliveryStageInputSlot::SidecarMerkleRoot,
                        DeliveryStageInputSlotForm::SidecarMerkleRoot(wrong_scheme_root),
                    ),
                ])),
            }),
            DeliveryStageCompositionRefusal::SidecarMerkleRootFormRefused {
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_form: wrong_scheme_root,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, inputs, expected)| {
            (
                case_name,
                branch_tag,
                admit_delivery_stage_composition(&declaration, params, inputs),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, Err(expected), "{case_name} ({branch_tag})");
    }
} // admit_refuses_non_sidecar_or_wrong_scheme_merkle_root
