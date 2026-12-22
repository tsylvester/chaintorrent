//! Unit tests for admitted output-form emission on `ResaleTransfer` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageInputSlot,
    DeliveryStageMemberDeclarationConstructorParamsOverrides, DeliveryStageOperationKind,
    DeliveryStageOutputSlot, DeliveryStageSlotRelation,
    ResaleTransferFormConstructorParamsOverrides, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration, build_resale_transfer_form,
};

use super::admit_delivery_stage_composition;
use super::interface::{DeliveryStageInputSlotForm, DeliveryStageOutputSlotForm};
use super::mock::{
    DeliveryStageInputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, CD-02, CD-03, LC-11, BRANCH-ADMIT-RESALE-SUCCESS
/// Contract: admit_delivery_stage_composition admits unchained priced and chained free ResaleTransfer without IssuanceSecret, emitting DurableStoreCustody, PostGenesisPositive SettledInterval, and SettledPaymentAsset solely when priced.
/// Arrange: 2-row table built directly via build_* builders for default unchained priced ChainPq ResaleTransfer and chained free Evm ResaleTransfer.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row succeeds with exact consumed_single_use_input_slots, DurableStoreCustody, PostGenesisPositive SettledInterval, expected SettledPaymentAsset presence, and InitialMlDsa87Anchor pq_anchor_form.
#[test]
fn admit_resale_emits_expected_outputs_for_unchained_priced_and_chained_free_forms() {
    // Arrange
    let resale_pq = build_resale_transfer_form(Default::default());
    let resale_pq_scope = resale_pq.identity_scope().to_single_use_scope();
    let resale_evm = build_resale_transfer_form(ResaleTransferFormConstructorParamsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        is_priced: Some(false),
        ..Default::default()
    });
    let resale_evm_scope = resale_evm.identity_scope().to_single_use_scope();
    let expected_consumed = BTreeSet::from([
        DeliveryStageInputSlot::HolderCredential,
        DeliveryStageInputSlot::ReissueWitness,
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlot::SignedIntent,
    ]);
    let cases = [
        (
            "resale_unchained_priced_chain_pq",
            "BRANCH-ADMIT-RESALE-SUCCESS",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(resale_pq)),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(resale_pq.parameter_set_form()),
                    ),
                    (
                        DeliveryStageInputSlot::HolderCredential,
                        DeliveryStageInputSlotForm::HolderCredential {
                            form: resale_pq.credential_product_form(),
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::DecryptedCredential,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlotForm::ReissueWitness {
                            form: resale_pq.reissue_witness_form(),
                            single_use_scope: resale_pq_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            resale_pq.statement_form().recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: resale_pq.wrap_coins_form(),
                            single_use_scope: resale_pq_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlotForm::DeliveryStatement(resale_pq.statement_form()),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: resale_pq.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::PaymentAsset,
                        DeliveryStageInputSlotForm::PaymentAsset(resale_pq.payment_asset_form()),
                    ),
                    (
                        DeliveryStageInputSlot::TargetInterval,
                        DeliveryStageInputSlotForm::TargetInterval(
                            IntervalIndexFormDescriptor::PostGenesisPositive,
                        ),
                    ),
                ])),
            }),
            true,
        ),
        (
            "resale_chained_free_evm",
            "BRANCH-ADMIT-RESALE-SUCCESS",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ResaleTransfer(resale_evm),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ResaleTransfer,
                        BTreeSet::from([
                            DeliveryStageInputSlot::ParameterSet,
                            DeliveryStageInputSlot::HolderCredential,
                            DeliveryStageInputSlot::ReissueWitness,
                            DeliveryStageInputSlot::RecipientEnvelopeKey,
                            DeliveryStageInputSlot::AuthorEnvelopeKey,
                            DeliveryStageInputSlot::PreviousEnvelope,
                            DeliveryStageInputSlot::WrapCoins,
                            DeliveryStageInputSlot::DeliveryStatement,
                            DeliveryStageInputSlot::SignedIntent,
                            DeliveryStageInputSlot::TargetInterval,
                        ]),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ResaleTransfer,
                        BTreeSet::from([
                            DeliveryStageOutputSlot::DeliveredEnvelope,
                            DeliveryStageOutputSlot::DeliveryStatement,
                            DeliveryStageOutputSlot::DeliveryProof,
                            DeliveryStageOutputSlot::SettledInterval,
                        ]),
                    )])),
                    slot_relations: Some(BTreeSet::from(DeliveryStageSlotRelation::ALL)),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ResaleTransfer,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(resale_evm)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(resale_evm.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(resale_evm.parameter_set_form()),
                    ),
                    (
                        DeliveryStageInputSlot::HolderCredential,
                        DeliveryStageInputSlotForm::HolderCredential {
                            form: resale_evm.credential_product_form(),
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::DecryptedCredential,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlotForm::ReissueWitness {
                            form: resale_evm.reissue_witness_form(),
                            single_use_scope: resale_evm_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            resale_evm.statement_form().recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::AuthorEnvelopeKey,
                        DeliveryStageInputSlotForm::AuthorEnvelopeKey(
                            resale_evm.statement_form().recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::PreviousEnvelope,
                        DeliveryStageInputSlotForm::PreviousEnvelope(resale_evm.envelope_form()),
                    ),
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: resale_evm.wrap_coins_form(),
                            single_use_scope: resale_evm_scope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlotForm::DeliveryStatement(resale_evm.statement_form()),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: resale_evm.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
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
            false,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, branch_tag, declaration, params, inputs, has_payment)| {
                (
                    case_name,
                    branch_tag,
                    admit_delivery_stage_composition(&declaration, params, inputs)
                        .expect("resale case must succeed"),
                    has_payment,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, out, has_payment) in outcomes {
        assert_eq!(
            out.consumed_single_use_input_slots, expected_consumed,
            "{case_name} ({branch_tag}) consumed_single_use_input_slots"
        );
        assert_eq!(
            out.single_use_commit_mode,
            Some(SingleUseCommitMode::DurableStoreCustody),
            "{case_name} ({branch_tag}) single_use_commit_mode"
        );
        assert_eq!(
            out.output_slots
                .get(&DeliveryStageOutputSlot::SettledInterval),
            Some(&DeliveryStageOutputSlotForm::SettledInterval(
                IntervalIndexFormDescriptor::PostGenesisPositive
            )),
            "{case_name} ({branch_tag}) SettledInterval"
        );
        assert_eq!(
            out.output_slots
                .contains_key(&DeliveryStageOutputSlot::SettledPaymentAsset),
            has_payment,
            "{case_name} ({branch_tag}) SettledPaymentAsset presence"
        );
        assert_eq!(
            out.pq_anchor_form,
            Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            "{case_name} ({branch_tag}) pq_anchor_form"
        );
    }
} // admit_resale_emits_expected_outputs_for_unchained_priced_and_chained_free_forms
