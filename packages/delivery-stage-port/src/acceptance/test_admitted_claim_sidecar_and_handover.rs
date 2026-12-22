//! Unit tests for admitted output-form emission on `ClaimLineage(SidecarAddition)` and `ClaimLineage(IssuanceSecretHandover)` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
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
use super::interface::{DeliveryStageInputSlotForm, DeliveryStageOutputSlotForm};
use super::mock::{
    DeliveryStageFinalityOrderingContextOverrides, DeliveryStageInputFormsOverrides,
    DeliveryStagePlanParamsOverrides, build_delivery_stage_finality_ordering_context,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, CD-06, CD-08, BRANCH-ADMIT-CLAIM-LINEAGE-SUCCESS
/// Contract: admit_delivery_stage_composition admits SidecarAddition and IssuanceSecretHandover with exact output slots, EncryptedSingleUseClaimOnce on HandedOverIssuanceSecret, None pq_anchor_form and verifier, DurableStoreCustody, and exact consumed single-use input slots.
/// Arrange: 2-row table built directly via build_* builders covering SidecarAddition and IssuanceSecretHandover.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row succeeds with exact output_slots, output_custody_modes, None pq_anchor_form, None verified_verifier_form, DurableStoreCustody single_use_commit_mode, and exact consumed_single_use_input_slots.
#[test]
fn admit_claim_lineage_emits_exact_outputs_for_sidecar_and_handover_modes() {
    // Arrange
    let sidecar_root = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let sidecar = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::SidecarAddition),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let handover = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let handover_cred = handover.source_parameter_set_form().credential_form();
    let handover_env = EnvelopeProductFormDescriptor::from_credential_form(handover_cred);

    let cases = [
        (
            "claim_lineage_sidecar_addition",
            "BRANCH-ADMIT-CLAIM-LINEAGE-SUCCESS",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ClaimLineage(sidecar),
                    ])),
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
                    output_inheritances: Some(BTreeSet::from([
                        build_delivery_stage_output_inheritance(
                            DeliveryStageOutputInheritanceOverrides {
                                output_slot: Some(DeliveryStageOutputSlot::ClaimSidecarRoot),
                                source_input_slot: Some(DeliveryStageInputSlot::SignedIntent),
                                relation: Some(
                                    DeliveryStageSlotRelation::SignedIntentBindsChainAndReplayMode,
                                ),
                            },
                        ),
                    ])),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(sidecar)),
                expected_verifier_form: Some(None),
                finality_ordering: Some(build_delivery_stage_finality_ordering_context(
                    DeliveryStageFinalityOrderingContextOverrides {
                        enforces_delivery_only_ownership_guard: Some(false),
                        ..Default::default()
                    },
                )),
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
                            sidecar.claimant_parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: sidecar.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ClaimVoucher,
                        DeliveryStageInputSlotForm::ClaimVoucher {
                            form: sidecar.claim_voucher_form(),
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
            BTreeMap::from([(
                DeliveryStageOutputSlot::ClaimSidecarRoot,
                DeliveryStageOutputSlotForm::ClaimSidecarRoot(sidecar_root),
            )]),
            BTreeMap::from([(
                DeliveryStageOutputSlot::ClaimSidecarRoot,
                OutputSlotCustodyMode::PublicMultiUse,
            )]),
            BTreeSet::from([
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlot::ClaimVoucher,
            ]),
        ),
        (
            "claim_lineage_issuance_secret_handover",
            "BRANCH-ADMIT-CLAIM-LINEAGE-SUCCESS",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ClaimLineage(handover),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        BTreeSet::from([
                            DeliveryStageInputSlot::ParameterSet,
                            DeliveryStageInputSlot::IssuanceSecret,
                            DeliveryStageInputSlot::RecipientEnvelopeKey,
                            DeliveryStageInputSlot::WrapCoins,
                            DeliveryStageInputSlot::SignedIntent,
                            DeliveryStageInputSlot::ClaimVoucher,
                        ]),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        BTreeSet::from([DeliveryStageOutputSlot::HandedOverIssuanceSecret]),
                    )])),
                    output_inheritances: Some(BTreeSet::from([
                        build_delivery_stage_output_inheritance(
                            DeliveryStageOutputInheritanceOverrides {
                                output_slot: Some(
                                    DeliveryStageOutputSlot::HandedOverIssuanceSecret,
                                ),
                                source_input_slot: Some(DeliveryStageInputSlot::SignedIntent),
                                relation: Some(
                                    DeliveryStageSlotRelation::SignedIntentBindsChainAndReplayMode,
                                ),
                            },
                        ),
                    ])),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover)),
                expected_verifier_form: Some(None),
                finality_ordering: Some(build_delivery_stage_finality_ordering_context(
                    DeliveryStageFinalityOrderingContextOverrides {
                        enforces_delivery_only_ownership_guard: Some(false),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            handover.source_parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::IssuanceSecret,
                        DeliveryStageInputSlotForm::IssuanceSecret {
                            form: IssuanceSecretFormDescriptor::from_credential_form(handover_cred),
                            single_use_scope: SingleUseScope::AssetScope,
                            custody_class: SecretCustodyClass::CustodyProtected,
                            material_kind: SecretMaterialKind::IssuanceSecret,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            EnvelopePublicKeyFormDescriptor::from_algebra(
                                EnvelopeAlgebraIdentifier::for_credential_form(handover_cred),
                            ),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: WrapCoinsFormDescriptor::from_envelope_form(handover_env),
                            single_use_scope: SingleUseScope::AssetScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: handover.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ClaimVoucher,
                        DeliveryStageInputSlotForm::ClaimVoucher {
                            form: handover.claim_voucher_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                        },
                    ),
                ])),
            }),
            BTreeMap::from([(
                DeliveryStageOutputSlot::HandedOverIssuanceSecret,
                DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
                    form: IssuanceSecretFormDescriptor::from_credential_form(handover_cred),
                    single_use_scope: SingleUseScope::AssetScope,
                },
            )]),
            BTreeMap::from([(
                DeliveryStageOutputSlot::HandedOverIssuanceSecret,
                OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
            )]),
            BTreeSet::from([
                DeliveryStageInputSlot::IssuanceSecret,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlot::ClaimVoucher,
            ]),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(
                case_name,
                branch_tag,
                declaration,
                params,
                inputs,
                expected_slots,
                expected_custody,
                expected_consumed,
            )| {
                (
                    case_name,
                    branch_tag,
                    admit_delivery_stage_composition(&declaration, params, inputs)
                        .expect("claim lineage sidecar/handover case must succeed"),
                    expected_slots,
                    expected_custody,
                    expected_consumed,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, out, expected_slots, expected_custody, expected_consumed) in
        outcomes
    {
        assert_eq!(
            out.output_slots, expected_slots,
            "{case_name} ({branch_tag}) output_slots"
        );
        assert_eq!(
            out.output_custody_modes, expected_custody,
            "{case_name} ({branch_tag}) output_custody_modes"
        );
        assert_eq!(
            out.pq_anchor_form, None,
            "{case_name} ({branch_tag}) pq_anchor_form"
        );
        assert_eq!(
            out.verified_verifier_form, None,
            "{case_name} ({branch_tag}) verified_verifier_form"
        );
        assert_eq!(
            out.single_use_commit_mode,
            Some(SingleUseCommitMode::DurableStoreCustody),
            "{case_name} ({branch_tag}) single_use_commit_mode"
        );
        assert_eq!(
            out.consumed_single_use_input_slots, expected_consumed,
            "{case_name} ({branch_tag}) consumed_single_use_input_slots"
        );
    }
} // admit_claim_lineage_emits_exact_outputs_for_sidecar_and_handover_modes
