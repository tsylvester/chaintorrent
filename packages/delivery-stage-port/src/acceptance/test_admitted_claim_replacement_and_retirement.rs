//! Unit tests for admitted output-form emission on `ClaimLineage(VoluntaryReplacement)` and `ClaimLineage(ParameterSetRetirement)` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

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

/// Covers: IC-05, CD-03, CD-06, LC-11, BRANCH-ADMIT-CLAIM-LINEAGE-SUCCESS
/// Contract: admit_delivery_stage_composition admits VoluntaryReplacement and ParameterSetRetirement with exact output slots, PublicMultiUse custody modes, InitialMlDsa87Anchor and verifier solely on VoluntaryReplacement, DurableStoreCustody, and exact consumed single-use input slots.
/// Arrange: 2-row table built directly via build_* builders covering VoluntaryReplacement and ParameterSetRetirement.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row succeeds with exact output_slots, output_custody_modes, pq_anchor_form, verified_verifier_form, DurableStoreCustody single_use_commit_mode, and exact consumed_single_use_input_slots.
#[test]
fn admit_claim_lineage_emits_exact_outputs_for_replacement_and_retirement_modes() {
    // Arrange
    let replacement = build_claim_lineage_form(Default::default());
    let replacement_cred = replacement.claimant_parameter_set_form().credential_form();
    let replacement_scope = replacement_cred.identity_scope().to_single_use_scope();
    let replacement_stmt = replacement
        .replacement_statement_form()
        .expect("VoluntaryReplacement carries replacement_statement_form");
    let replacement_env = EnvelopeProductFormDescriptor::from_credential_form(replacement_cred);
    let retirement = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::ParameterSetRetirement),
        replacement_statement_form: Some(None),
        ..Default::default()
    });

    let cases = [
        (
            "claim_lineage_voluntary_replacement",
            "BRANCH-ADMIT-CLAIM-LINEAGE-SUCCESS",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(replacement)),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            replacement.claimant_parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::IssuanceSecret,
                        DeliveryStageInputSlotForm::IssuanceSecret {
                            form: IssuanceSecretFormDescriptor::from_credential_form(
                                replacement_cred,
                            ),
                            single_use_scope: replacement_scope,
                            custody_class: SecretCustodyClass::CustodyProtected,
                            material_kind: SecretMaterialKind::IssuanceSecret,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlotForm::ReissueWitness {
                            form: ReissueWitnessFormDescriptor::resolve(
                                replacement_cred,
                                WitnessOrigin::MintIssuance,
                            ),
                            single_use_scope: replacement_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            replacement_stmt.recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: WrapCoinsFormDescriptor::from_envelope_form(replacement_env),
                            single_use_scope: replacement_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlotForm::DeliveryStatement(replacement_stmt),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: replacement.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ClaimVoucher,
                        DeliveryStageInputSlotForm::ClaimVoucher {
                            form: replacement.claim_voucher_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::TargetInterval,
                        DeliveryStageInputSlotForm::TargetInterval(
                            IntervalIndexFormDescriptor::PostGenesisPositive,
                        ),
                    ),
                ])),
            }),
            BTreeMap::from([
                (
                    DeliveryStageOutputSlot::DeliveredEnvelope,
                    DeliveryStageOutputSlotForm::DeliveredEnvelope(
                        replacement_stmt.envelope_form(),
                    ),
                ),
                (
                    DeliveryStageOutputSlot::DeliveryStatement,
                    DeliveryStageOutputSlotForm::DeliveryStatement(replacement_stmt),
                ),
                (
                    DeliveryStageOutputSlot::DeliveryProof,
                    DeliveryStageOutputSlotForm::DeliveryProof(
                        replacement_stmt.expected_proof_form(),
                    ),
                ),
                (
                    DeliveryStageOutputSlot::SettledInterval,
                    DeliveryStageOutputSlotForm::SettledInterval(
                        IntervalIndexFormDescriptor::PostGenesisPositive,
                    ),
                ),
            ]),
            BTreeMap::from([
                (
                    DeliveryStageOutputSlot::DeliveredEnvelope,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
                (
                    DeliveryStageOutputSlot::DeliveryStatement,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
                (
                    DeliveryStageOutputSlot::DeliveryProof,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
                (
                    DeliveryStageOutputSlot::SettledInterval,
                    OutputSlotCustodyMode::PublicMultiUse,
                ),
            ]),
            Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            Some(VerifierForm::Lnp22VeCat5RegimeB),
            BTreeSet::from([
                DeliveryStageInputSlot::IssuanceSecret,
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlot::ClaimVoucher,
            ]),
        ),
        (
            "claim_lineage_parameter_set_retirement",
            "BRANCH-ADMIT-CLAIM-LINEAGE-SUCCESS",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ClaimLineage(retirement),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        BTreeSet::from([
                            DeliveryStageInputSlot::ParameterSet,
                            DeliveryStageInputSlot::SignedIntent,
                            DeliveryStageInputSlot::ClaimVoucher,
                        ]),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ClaimLineage,
                        BTreeSet::from([DeliveryStageOutputSlot::RetiredParameterSet]),
                    )])),
                    output_inheritances: Some(BTreeSet::from([
                        build_delivery_stage_output_inheritance(
                            DeliveryStageOutputInheritanceOverrides {
                                output_slot: Some(DeliveryStageOutputSlot::RetiredParameterSet),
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
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(retirement)),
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
                            retirement.source_parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: retirement.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ClaimVoucher,
                        DeliveryStageInputSlotForm::ClaimVoucher {
                            form: retirement.claim_voucher_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                        },
                    ),
                ])),
            }),
            BTreeMap::from([(
                DeliveryStageOutputSlot::RetiredParameterSet,
                DeliveryStageOutputSlotForm::RetiredParameterSet(
                    retirement.source_parameter_set_form(),
                ),
            )]),
            BTreeMap::from([(
                DeliveryStageOutputSlot::RetiredParameterSet,
                OutputSlotCustodyMode::PublicMultiUse,
            )]),
            None,
            None,
            BTreeSet::from([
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
                expected_anchor,
                expected_verifier,
                expected_consumed,
            )| {
                (
                    case_name,
                    branch_tag,
                    admit_delivery_stage_composition(&declaration, params, inputs)
                        .expect("claim lineage replacement/retirement case must succeed"),
                    expected_slots,
                    expected_custody,
                    expected_anchor,
                    expected_verifier,
                    expected_consumed,
                )
            },
        )
        .collect();

    // Assert
    for (
        case_name,
        branch_tag,
        out,
        expected_slots,
        expected_custody,
        expected_anchor,
        expected_verifier,
        expected_consumed,
    ) in outcomes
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
            out.pq_anchor_form, expected_anchor,
            "{case_name} ({branch_tag}) pq_anchor_form"
        );
        assert_eq!(
            out.verified_verifier_form, expected_verifier,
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
} // admit_claim_lineage_emits_exact_outputs_for_replacement_and_retirement_modes
