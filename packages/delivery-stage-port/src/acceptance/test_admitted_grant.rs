//! Unit tests for admitted output-form emission on `AssetScopeGrant` in [`super`].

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
    AssetScopeGrantFormConstructorParamsOverrides, DeliveryStageFormDescriptor,
    DeliveryStageInputSlot, DeliveryStageMemberDeclarationConstructorParamsOverrides,
    DeliveryStageOperationKind, DeliveryStageOutputSlot, DeliveryStageSlotRelation,
    build_asset_scope_grant_form, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration,
};

use super::admit_delivery_stage_composition;
use super::interface::{DeliveryStageInputSlotForm, DeliveryStageOutputSlotForm};
use super::mock::{
    DeliveryStageInputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, CD-03, CD-05, CD-08, LC-11, BRANCH-ADMIT-GRANT-SUCCESS
/// Contract: admit_delivery_stage_composition admits unchained and chained AssetScopeGrant without IssuanceSecret, emitting HolderAssistedGrantEmission, GenesisZero SettledInterval, and zero SettledPaymentAsset.
/// Arrange: 2-row table built directly via build_* builders for default unchained ChainPq AssetScopeGrant and chained Evm AssetScopeGrant.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row succeeds with exact consumed_single_use_input_slots, HolderAssistedGrantEmission, GenesisZero SettledInterval, absent SettledPaymentAsset, and InitialMlDsa87Anchor pq_anchor_form.
#[test]
fn admit_grant_emits_expected_outputs_for_unchained_and_chained_forms() {
    // Arrange
    let grant_pq = build_asset_scope_grant_form(Default::default());
    let grant_evm = build_asset_scope_grant_form(AssetScopeGrantFormConstructorParamsOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        ..Default::default()
    });
    let expected_consumed = BTreeSet::from([
        DeliveryStageInputSlot::HolderCredential,
        DeliveryStageInputSlot::ReissueWitness,
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlot::SignedIntent,
    ]);
    let cases = [
        (
            "grant_unchained_chain_pq",
            "BRANCH-ADMIT-GRANT-SUCCESS",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant_pq)),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::DeploymentHashCard,
                        DeliveryStageInputSlotForm::DeploymentHashCard(grant_pq.hash_card_form()),
                    ),
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(grant_pq.parameter_set_form()),
                    ),
                    (
                        DeliveryStageInputSlot::HolderCredential,
                        DeliveryStageInputSlotForm::HolderCredential {
                            form: grant_pq.credential_product_form(),
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::DecryptedCredential,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlotForm::ReissueWitness {
                            form: grant_pq.reissue_witness_form(),
                            single_use_scope: SingleUseScope::AssetScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            grant_pq.statement_form().recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: grant_pq.wrap_coins_form(),
                            single_use_scope: SingleUseScope::AssetScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlotForm::DeliveryStatement(grant_pq.statement_form()),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: grant_pq.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                ])),
            }),
        ),
        (
            "grant_chained_evm",
            "BRANCH-ADMIT-GRANT-SUCCESS",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::AssetScopeGrant(grant_evm),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::AssetScopeGrant,
                        BTreeSet::from([
                            DeliveryStageInputSlot::DeploymentHashCard,
                            DeliveryStageInputSlot::ParameterSet,
                            DeliveryStageInputSlot::HolderCredential,
                            DeliveryStageInputSlot::ReissueWitness,
                            DeliveryStageInputSlot::RecipientEnvelopeKey,
                            DeliveryStageInputSlot::AuthorEnvelopeKey,
                            DeliveryStageInputSlot::PreviousEnvelope,
                            DeliveryStageInputSlot::WrapCoins,
                            DeliveryStageInputSlot::DeliveryStatement,
                            DeliveryStageInputSlot::SignedIntent,
                        ]),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::AssetScopeGrant,
                        BTreeSet::from([
                            DeliveryStageOutputSlot::DeliveredEnvelope,
                            DeliveryStageOutputSlot::DeliveryStatement,
                            DeliveryStageOutputSlot::DeliveryProof,
                            DeliveryStageOutputSlot::SettledInterval,
                        ]),
                    )])),
                    slot_relations: Some(BTreeSet::from(DeliveryStageSlotRelation::ALL)),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::AssetScopeGrant,
                        build_delivery_stage_finality_declaration(Default::default()),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant_evm)),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(Some(grant_evm.verifier_form())),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::DeploymentHashCard,
                        DeliveryStageInputSlotForm::DeploymentHashCard(grant_evm.hash_card_form()),
                    ),
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(grant_evm.parameter_set_form()),
                    ),
                    (
                        DeliveryStageInputSlot::HolderCredential,
                        DeliveryStageInputSlotForm::HolderCredential {
                            form: grant_evm.credential_product_form(),
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::DecryptedCredential,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ReissueWitness,
                        DeliveryStageInputSlotForm::ReissueWitness {
                            form: grant_evm.reissue_witness_form(),
                            single_use_scope: SingleUseScope::AssetScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::RecipientEnvelopeKey,
                        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                            grant_evm.statement_form().recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::AuthorEnvelopeKey,
                        DeliveryStageInputSlotForm::AuthorEnvelopeKey(
                            grant_evm.statement_form().recipient_public_key_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::PreviousEnvelope,
                        DeliveryStageInputSlotForm::PreviousEnvelope(grant_evm.envelope_form()),
                    ),
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: grant_evm.wrap_coins_form(),
                            single_use_scope: SingleUseScope::AssetScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::DeliveryStatement,
                        DeliveryStageInputSlotForm::DeliveryStatement(grant_evm.statement_form()),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: grant_evm.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                ])),
            }),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, declaration, params, inputs)| {
            (
                case_name,
                branch_tag,
                admit_delivery_stage_composition(&declaration, params, inputs)
                    .expect("grant case must succeed"),
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, out) in outcomes {
        assert_eq!(
            out.consumed_single_use_input_slots, expected_consumed,
            "{case_name} ({branch_tag}) consumed_single_use_input_slots"
        );
        assert_eq!(
            out.single_use_commit_mode,
            Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            "{case_name} ({branch_tag}) single_use_commit_mode"
        );
        assert_eq!(
            out.output_slots
                .get(&DeliveryStageOutputSlot::SettledInterval),
            Some(&DeliveryStageOutputSlotForm::SettledInterval(
                IntervalIndexFormDescriptor::GenesisZero
            )),
            "{case_name} ({branch_tag}) SettledInterval"
        );
        assert!(
            !out.output_slots
                .contains_key(&DeliveryStageOutputSlot::SettledPaymentAsset),
            "{case_name} ({branch_tag}) SettledPaymentAsset absence"
        );
        assert_eq!(
            out.pq_anchor_form,
            Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            "{case_name} ({branch_tag}) pq_anchor_form"
        );
    }
} // admit_grant_emits_expected_outputs_for_unchained_and_chained_forms
