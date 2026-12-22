//! Unit tests for secret-custody and single-use scope/payload-kind discipline in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    ClaimLineageFormConstructorParamsOverrides, ClaimLineageMode, DeliveryStageFormDescriptor,
    DeliveryStageInputSlot, DeliveryStageMemberDeclarationConstructorParamsOverrides,
    DeliveryStageOperationKind, DeliveryStageOutputInheritanceOverrides, DeliveryStageOutputSlot,
    DeliveryStageSlotRelation, build_claim_lineage_form, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration, build_delivery_stage_output_inheritance,
    build_resale_transfer_form,
};

use super::admit_delivery_stage_composition;
use super::interface::DeliveryStageInputSlotForm;
use super::interface_error::DeliveryStageCompositionRefusal;
use super::mock::{
    DeliveryStageInputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, BRANCH-ADMIT-SECRET-CUSTODY-MISMATCH
/// Contract: admit_delivery_stage_composition refuses wrong SecretCustodyClass or SecretMaterialKind on IssuanceSecret, HolderCredential, ReissueWitness, and WrapCoins.
/// Arrange: table of three named cases built directly via build_* builders: Mint with MemoryOnly IssuanceSecret, Mint with EphemeralPairingSecret WrapCoins, and ResaleTransfer with CustodyProtected HolderCredential.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row returns SecretCustodyMismatch with exact expected and actual custody_class and material_kind.
#[test]
fn admit_refuses_secret_custody_and_material_kind_mismatches() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let mut bad_issuance = build_delivery_stage_input_forms(Default::default());
    bad_issuance.slots.insert(
        DeliveryStageInputSlot::IssuanceSecret,
        DeliveryStageInputSlotForm::IssuanceSecret {
            form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::IssuanceSecret,
        },
    );
    let mut bad_wrap = build_delivery_stage_input_forms(Default::default());
    bad_wrap.slots.insert(
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlotForm::WrapCoins {
            form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::EphemeralPairingSecret,
        },
    );
    let resale = build_resale_transfer_form(Default::default());
    let resale_scope = resale.identity_scope().to_single_use_scope();
    let bad_holder = build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
        slots: Some(BTreeMap::from([
            (
                DeliveryStageInputSlot::ParameterSet,
                DeliveryStageInputSlotForm::ParameterSet(resale.parameter_set_form()),
            ),
            (
                DeliveryStageInputSlot::HolderCredential,
                DeliveryStageInputSlotForm::HolderCredential {
                    form: resale.credential_product_form(),
                    custody_class: SecretCustodyClass::CustodyProtected,
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            ),
            (
                DeliveryStageInputSlot::ReissueWitness,
                DeliveryStageInputSlotForm::ReissueWitness {
                    form: resale.reissue_witness_form(),
                    single_use_scope: resale_scope,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
            ),
            (
                DeliveryStageInputSlot::RecipientEnvelopeKey,
                DeliveryStageInputSlotForm::RecipientEnvelopeKey(
                    resale.statement_form().recipient_public_key_form(),
                ),
            ),
            (
                DeliveryStageInputSlot::WrapCoins,
                DeliveryStageInputSlotForm::WrapCoins {
                    form: resale.wrap_coins_form(),
                    single_use_scope: resale_scope,
                    custody_class: SecretCustodyClass::MemoryOnly,
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
            ),
            (
                DeliveryStageInputSlot::DeliveryStatement,
                DeliveryStageInputSlotForm::DeliveryStatement(resale.statement_form()),
            ),
            (
                DeliveryStageInputSlot::SignedIntent,
                DeliveryStageInputSlotForm::SignedIntent {
                    form: resale.signed_intent_form(),
                    single_use_scope: SingleUseScope::Unscoped,
                    payload_kind: SingleUsePayloadKind::Public,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                },
            ),
            (
                DeliveryStageInputSlot::PaymentAsset,
                DeliveryStageInputSlotForm::PaymentAsset(resale.payment_asset_form()),
            ),
            (
                DeliveryStageInputSlot::TargetInterval,
                DeliveryStageInputSlotForm::TargetInterval(
                    IntervalIndexFormDescriptor::PostGenesisPositive,
                ),
            ),
        ])),
    });
    let cases = [
        (
            "mint_issuance_secret_memory_only",
            "BRANCH-ADMIT-SECRET-CUSTODY-MISMATCH",
            build_delivery_stage_plan_params(Default::default()),
            bad_issuance,
            DeliveryStageCompositionRefusal::SecretCustodyMismatch {
                slot: DeliveryStageInputSlot::IssuanceSecret,
                expected_custody_class: SecretCustodyClass::CustodyProtected,
                actual_custody_class: SecretCustodyClass::MemoryOnly,
                expected_material_kind: SecretMaterialKind::IssuanceSecret,
                actual_material_kind: SecretMaterialKind::IssuanceSecret,
            },
        ),
        (
            "mint_wrap_coins_ephemeral_pairing_secret",
            "BRANCH-ADMIT-SECRET-CUSTODY-MISMATCH",
            build_delivery_stage_plan_params(Default::default()),
            bad_wrap,
            DeliveryStageCompositionRefusal::SecretCustodyMismatch {
                slot: DeliveryStageInputSlot::WrapCoins,
                expected_custody_class: SecretCustodyClass::MemoryOnly,
                actual_custody_class: SecretCustodyClass::MemoryOnly,
                expected_material_kind: SecretMaterialKind::ProtocolWitness,
                actual_material_kind: SecretMaterialKind::EphemeralPairingSecret,
            },
        ),
        (
            "resale_holder_credential_custody_protected",
            "BRANCH-ADMIT-SECRET-CUSTODY-MISMATCH",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(resale)),
                ..Default::default()
            }),
            bad_holder,
            DeliveryStageCompositionRefusal::SecretCustodyMismatch {
                slot: DeliveryStageInputSlot::HolderCredential,
                expected_custody_class: SecretCustodyClass::MemoryOnly,
                actual_custody_class: SecretCustodyClass::CustodyProtected,
                expected_material_kind: SecretMaterialKind::DecryptedCredential,
                actual_material_kind: SecretMaterialKind::DecryptedCredential,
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
} // admit_refuses_secret_custody_and_material_kind_mismatches

/// Covers: IC-05, CD-08, BRANCH-ADMIT-SINGLE-USE-MISMATCH
/// Contract: admit_delivery_stage_composition refuses wrong single_use_scope or payload_kind on IssuanceSecret, ReissueWitness, WrapCoins (including Q17g pairwise with identity_scope() == None), SignedIntent, and ClaimVoucher.
/// Arrange: table of four named cases built directly via build_* builders: Mint ReissueWitness Unscoped, Mint Q17g WrapCoins Unscoped, Mint SignedIntent Secret payload_kind, and ParameterSetRetirement ClaimVoucher AssetScope.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row returns SingleUseDescriptorMismatch with exact expected and actual scope and payload_kind.
#[test]
fn admit_refuses_single_use_scope_and_payload_kind_mismatches() {
    // Arrange
    let mut bad_witness = build_delivery_stage_input_forms(Default::default());
    bad_witness.slots.insert(
        DeliveryStageInputSlot::ReissueWitness,
        DeliveryStageInputSlotForm::ReissueWitness {
            form: ReissueWitnessFormDescriptor::resolve(
                CredentialForm::C12MpCat5Asset,
                WitnessOrigin::MintIssuance,
            ),
            single_use_scope: SingleUseScope::Unscoped,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
    );
    let mut bad_q17g_wrap = build_delivery_stage_input_forms(Default::default());
    bad_q17g_wrap.slots.insert(
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlotForm::WrapCoins {
            form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            single_use_scope: SingleUseScope::Unscoped,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
    );
    let mut bad_intent = build_delivery_stage_input_forms(Default::default());
    bad_intent.slots.insert(
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlotForm::SignedIntent {
            form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Secret,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
    );
    let retire = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::ParameterSetRetirement),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let cases = [
        (
            "mint_reissue_witness_unscoped",
            "BRANCH-ADMIT-SINGLE-USE-MISMATCH",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(Default::default()),
            bad_witness,
            DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                slot: DeliveryStageInputSlot::ReissueWitness,
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::Unscoped,
                expected_payload_kind: SingleUsePayloadKind::Secret,
                actual_payload_kind: SingleUsePayloadKind::Secret,
            },
        ),
        (
            "mint_q17g_wrap_coins_unscoped",
            "BRANCH-ADMIT-SINGLE-USE-MISMATCH",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(Default::default()),
            bad_q17g_wrap,
            DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                slot: DeliveryStageInputSlot::WrapCoins,
                expected_scope: SingleUseScope::AssetScope,
                actual_scope: SingleUseScope::Unscoped,
                expected_payload_kind: SingleUsePayloadKind::Secret,
                actual_payload_kind: SingleUsePayloadKind::Secret,
            },
        ),
        (
            "mint_signed_intent_secret_payload",
            "BRANCH-ADMIT-SINGLE-USE-MISMATCH",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(Default::default()),
            bad_intent,
            DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                slot: DeliveryStageInputSlot::SignedIntent,
                expected_scope: SingleUseScope::Unscoped,
                actual_scope: SingleUseScope::Unscoped,
                expected_payload_kind: SingleUsePayloadKind::Public,
                actual_payload_kind: SingleUsePayloadKind::Secret,
            },
        ),
        (
            "retirement_claim_voucher_asset_scope",
            "BRANCH-ADMIT-SINGLE-USE-MISMATCH",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ClaimLineage(retire),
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
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(retire)),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            retire.source_parameter_set_form(),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::SignedIntent,
                        DeliveryStageInputSlotForm::SignedIntent {
                            form: retire.signed_intent_form(),
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                    (
                        DeliveryStageInputSlot::ClaimVoucher,
                        DeliveryStageInputSlotForm::ClaimVoucher {
                            form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                            single_use_scope: SingleUseScope::AssetScope,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                        },
                    ),
                ])),
            }),
            DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                slot: DeliveryStageInputSlot::ClaimVoucher,
                expected_scope: SingleUseScope::Unscoped,
                actual_scope: SingleUseScope::AssetScope,
                expected_payload_kind: SingleUsePayloadKind::Public,
                actual_payload_kind: SingleUsePayloadKind::Public,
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
} // admit_refuses_single_use_scope_and_payload_kind_mismatches
