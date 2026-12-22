//! Unit tests for replay-keying, priced-mint payment-asset, and exact slot-form mismatches in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::credential_forms::{
    CredentialForm, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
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
};

use super::admit_delivery_stage_composition;
use super::interface::DeliveryStageInputSlotForm;
use super::interface_error::DeliveryStageCompositionRefusal;
use super::mock::{
    DeliveryStageInputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, CD-01, CD-02, CD-05, CD-06, BRANCH-ADMIT-REPLAY-KEYING-MISMATCH
/// Contract: admit_delivery_stage_composition refuses wrong replay-keying modes on SignedIntent and ClaimVoucher.
/// Arrange: table of two named cases built directly via build_* builders: Mint with VoucherIdentifier on SignedIntent and ParameterSetRetirement with IntentCounter on ClaimVoucher.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row returns ReplayKeyingModeMismatch with exact slot, expected_mode, and actual_mode.
#[test]
fn admit_refuses_replay_keying_mode_mismatches() {
    // Arrange
    let mut bad_intent_replay = build_delivery_stage_input_forms(Default::default());
    bad_intent_replay.slots.insert(
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlotForm::SignedIntent {
            form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
    );
    let retire = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::ParameterSetRetirement),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let cases = [
        (
            "mint_signed_intent_voucher_identifier_replay_mode",
            "BRANCH-ADMIT-REPLAY-KEYING-MISMATCH",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(Default::default()),
            bad_intent_replay,
            DeliveryStageCompositionRefusal::ReplayKeyingModeMismatch {
                slot: DeliveryStageInputSlot::SignedIntent,
                expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
        ),
        (
            "retirement_claim_voucher_intent_counter_replay_mode",
            "BRANCH-ADMIT-REPLAY-KEYING-MISMATCH",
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
                            single_use_scope: SingleUseScope::Unscoped,
                            payload_kind: SingleUsePayloadKind::Public,
                            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        },
                    ),
                ])),
            }),
            DeliveryStageCompositionRefusal::ReplayKeyingModeMismatch {
                slot: DeliveryStageInputSlot::ClaimVoucher,
                expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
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
} // admit_refuses_replay_keying_mode_mismatches

/// Covers: CD-01, LC-11, BRANCH-ADMIT-PRICED-MINT-PAYMENT-ASSET-REFUSED
/// Contract: admit_delivery_stage_composition refuses PaymentAssetIdFormDescriptor::Digest on priced Mint settlements.
/// Arrange: default priced Mint declaration, plan params, and default inputs with PaymentAsset overridden to Digest.
/// Act: call admit_delivery_stage_composition.
/// Assert: returns Err(DeliveryStageCompositionRefusal::PricedMintRequiresCaip19PaymentAsset { actual_form: Digest }).
#[test]
fn admit_refuses_non_caip19_digest_payment_asset_on_priced_mint() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(Default::default());
    let mut inputs = build_delivery_stage_input_forms(Default::default());
    inputs.slots.insert(
        DeliveryStageInputSlot::PaymentAsset,
        DeliveryStageInputSlotForm::PaymentAsset(PaymentAssetIdFormDescriptor::Digest),
    );

    // Act
    let result = admit_delivery_stage_composition(&declaration, params, inputs);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageCompositionRefusal::PricedMintRequiresCaip19PaymentAsset {
                actual_form: PaymentAssetIdFormDescriptor::Digest,
            }
        )
    );
} // admit_refuses_non_caip19_digest_payment_asset_on_priced_mint

/// Covers: IC-05, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, LC-11, BRANCH-ADMIT-INPUT-SLOT-FORM-MISMATCH
/// Contract: admit_delivery_stage_composition fails closed when any exact-form input slot disagrees with the expected descriptor derived from selected_form.
/// Arrange: default Mint declaration and a 2-row table built directly via build_* builders substituting TransferReissue witness origin and Q17g pairwise WrapCoins.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row returns InputSlotFormMismatch with exact operation_kind, slot, expected_form, and actual_form.
#[test]
fn admit_refuses_exact_input_slot_form_mismatches() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let mut wrong_witness_origin = build_delivery_stage_input_forms(Default::default());
    let actual_witness = DeliveryStageInputSlotForm::ReissueWitness {
        form: ReissueWitnessFormDescriptor::resolve(
            CredentialForm::C12MpCat5Asset,
            WitnessOrigin::TransferReissue,
        ),
        single_use_scope: SingleUseScope::AssetScope,
        custody_class: SecretCustodyClass::MemoryOnly,
        material_kind: SecretMaterialKind::ProtocolWitness,
    };
    let expected_witness = *wrong_witness_origin
        .slots
        .get(&DeliveryStageInputSlot::ReissueWitness)
        .expect("default mint inputs contain ReissueWitness");
    wrong_witness_origin
        .slots
        .insert(DeliveryStageInputSlot::ReissueWitness, actual_witness);

    let mut wrong_q17g_wrap = build_delivery_stage_input_forms(Default::default());
    let expected_wrap = *wrong_q17g_wrap
        .slots
        .get(&DeliveryStageInputSlot::WrapCoins)
        .expect("default mint inputs contain WrapCoins");
    let actual_wrap = DeliveryStageInputSlotForm::WrapCoins {
        form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
        single_use_scope: SingleUseScope::AssetScope,
        custody_class: SecretCustodyClass::MemoryOnly,
        material_kind: SecretMaterialKind::ProtocolWitness,
    };
    wrong_q17g_wrap
        .slots
        .insert(DeliveryStageInputSlot::WrapCoins, actual_wrap);

    let cases = [
        (
            "mint_transfer_reissue_witness_origin",
            "BRANCH-ADMIT-INPUT-SLOT-FORM-MISMATCH",
            build_delivery_stage_plan_params(Default::default()),
            wrong_witness_origin,
            DeliveryStageCompositionRefusal::InputSlotFormMismatch {
                operation_kind: DeliveryStageOperationKind::Mint,
                slot: DeliveryStageInputSlot::ReissueWitness,
                expected_form: expected_witness,
                actual_form: actual_witness,
            },
        ),
        (
            "mint_q17g_pairwise_wrap_coins",
            "BRANCH-ADMIT-INPUT-SLOT-FORM-MISMATCH",
            build_delivery_stage_plan_params(Default::default()),
            wrong_q17g_wrap,
            DeliveryStageCompositionRefusal::InputSlotFormMismatch {
                operation_kind: DeliveryStageOperationKind::Mint,
                slot: DeliveryStageInputSlot::WrapCoins,
                expected_form: expected_wrap,
                actual_form: actual_wrap,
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
} // admit_refuses_exact_input_slot_form_mismatches
