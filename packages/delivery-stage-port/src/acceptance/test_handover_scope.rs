//! Unit tests for `CD-08` entitlement-scope refusals on escrow issuance-secret handover in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::credential_forms::{
    IdentityScope, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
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

/// Covers: CD-06, CD-08, BRANCH-ADMIT-HANDOVER-ENTITLEMENT-SCOPE-REFUSED
/// Contract: admit_delivery_stage_composition refuses IssuanceSecretHandover when ParameterSet, IssuanceSecret, or WrapCoins carries IdentityScope::Entitlement or SingleUseScope::EntitlementScope.
/// Arrange: ClaimLineage(IssuanceSecretHandover) declaration and a 3-row table calling build_delivery_stage_plan_params and build_delivery_stage_input_forms directly for ParameterSet, IssuanceSecret, and WrapCoins carrying Entitlement or EntitlementScope.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: every row returns Err(EscrowHandoverRequiresAssetScope { slot, actual_scope: Entitlement }).
#[test]
fn admit_refuses_entitlement_scope_on_all_three_handover_input_slots() {
    // Arrange
    let handover = build_claim_lineage_form(ClaimLineageFormConstructorParamsOverrides {
        lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let declaration = build_delivery_stage_member_declaration(
        DeliveryStageMemberDeclarationConstructorParamsOverrides {
            accepted_forms: Some(BTreeSet::from([DeliveryStageFormDescriptor::ClaimLineage(
                handover,
            )])),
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
            output_inheritances: Some(BTreeSet::from([build_delivery_stage_output_inheritance(
                DeliveryStageOutputInheritanceOverrides {
                    output_slot: Some(DeliveryStageOutputSlot::HandedOverIssuanceSecret),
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
    let source_cred = handover.source_parameter_set_form().credential_form();
    let source_env = EnvelopeProductFormDescriptor::from_credential_form(source_cred);
    let param_slot = (
        DeliveryStageInputSlot::ParameterSet,
        DeliveryStageInputSlotForm::ParameterSet(handover.source_parameter_set_form()),
    );
    let issuance_slot = (
        DeliveryStageInputSlot::IssuanceSecret,
        DeliveryStageInputSlotForm::IssuanceSecret {
            form: IssuanceSecretFormDescriptor::from_credential_form(source_cred),
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::CustodyProtected,
            material_kind: SecretMaterialKind::IssuanceSecret,
        },
    );
    let recipient_slot = (
        DeliveryStageInputSlot::RecipientEnvelopeKey,
        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
            EnvelopePublicKeyFormDescriptor::from_algebra(
                EnvelopeAlgebraIdentifier::for_credential_form(source_cred),
            ),
        ),
    );
    let wrap_slot = (
        DeliveryStageInputSlot::WrapCoins,
        DeliveryStageInputSlotForm::WrapCoins {
            form: WrapCoinsFormDescriptor::from_envelope_form(source_env),
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
    );
    let intent_slot = (
        DeliveryStageInputSlot::SignedIntent,
        DeliveryStageInputSlotForm::SignedIntent {
            form: handover.signed_intent_form(),
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
    );
    let voucher_slot = (
        DeliveryStageInputSlot::ClaimVoucher,
        DeliveryStageInputSlotForm::ClaimVoucher {
            form: handover.claim_voucher_form(),
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
    );
    let cases = [
        (
            "handover_parameter_set_entitlement",
            "BRANCH-ADMIT-HANDOVER-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover)),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                        ),
                    ),
                    issuance_slot,
                    recipient_slot,
                    wrap_slot,
                    intent_slot,
                    voucher_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::EscrowHandoverRequiresAssetScope {
                slot: DeliveryStageInputSlot::ParameterSet,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "handover_issuance_secret_entitlement_scope",
            "BRANCH-ADMIT-HANDOVER-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover)),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    param_slot,
                    (
                        DeliveryStageInputSlot::IssuanceSecret,
                        DeliveryStageInputSlotForm::IssuanceSecret {
                            form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                            single_use_scope: SingleUseScope::EntitlementScope,
                            custody_class: SecretCustodyClass::CustodyProtected,
                            material_kind: SecretMaterialKind::IssuanceSecret,
                        },
                    ),
                    recipient_slot,
                    wrap_slot,
                    intent_slot,
                    voucher_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::EscrowHandoverRequiresAssetScope {
                slot: DeliveryStageInputSlot::IssuanceSecret,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "handover_wrap_coins_entitlement_form",
            "BRANCH-ADMIT-HANDOVER-ENTITLEMENT-SCOPE-REFUSED",
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover)),
                expected_verifier_form: Some(None),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    param_slot,
                    issuance_slot,
                    recipient_slot,
                    (
                        DeliveryStageInputSlot::WrapCoins,
                        DeliveryStageInputSlotForm::WrapCoins {
                            form: WrapCoinsFormDescriptor::AlternativeDDualEntitlement,
                            single_use_scope: SingleUseScope::AssetScope,
                            custody_class: SecretCustodyClass::MemoryOnly,
                            material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                    ),
                    intent_slot,
                    voucher_slot,
                ])),
            }),
            DeliveryStageCompositionRefusal::EscrowHandoverRequiresAssetScope {
                slot: DeliveryStageInputSlot::WrapCoins,
                actual_scope: IdentityScope::Entitlement,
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
} // admit_refuses_entitlement_scope_on_all_three_handover_input_slots
