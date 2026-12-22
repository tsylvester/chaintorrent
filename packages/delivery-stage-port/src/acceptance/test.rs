//! Unit tests for closed-set ordering, slot-form projections, and function mock in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    DeliveryStageInputSlot, DeliveryStageOutputSlot, build_delivery_stage_member_declaration,
};

use super::interface::{
    DeliveryStageAcceptanceFn, DeliveryStageInputSlotForm, DeliveryStageOutputForms,
    DeliveryStageOutputSlotForm,
};
use super::mock::{
    DeliveryStageFinalityOrderingContextOverrides, DeliveryStageInputFormsOverrides,
    DeliveryStageOutputFormsOverrides, DeliveryStagePlanParamsOverrides,
    build_delivery_stage_finality_ordering_context, build_delivery_stage_input_forms,
    build_delivery_stage_output_forms, build_delivery_stage_plan_params,
    mock_admit_delivery_stage_composition,
};

/// Covers: IC-05, BRANCH-INPUT-SLOT-FORM-PROJECTION
/// Contract: DeliveryStageInputSlotForm::input_slot maps each of the 15 closed variants to its exact DeliveryStageInputSlot in ascending slot order.
/// Arrange: all 15 DeliveryStageInputSlotForm variants in declared order.
/// Act: project input_slot() on each variant.
/// Assert: projected slots match DeliveryStageInputSlot::ALL.
#[test]
fn input_slot_form_projects_canonical_input_slots() {
    // Arrange
    let input_variants: [DeliveryStageInputSlotForm; 15] = [
        DeliveryStageInputSlotForm::DeploymentHashCard(
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        ),
        DeliveryStageInputSlotForm::ParameterSet(ParameterSetFormDescriptor::C12MpCat5Asset),
        DeliveryStageInputSlotForm::IssuanceSecret {
            form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::CustodyProtected,
            material_kind: SecretMaterialKind::IssuanceSecret,
        },
        DeliveryStageInputSlotForm::HolderCredential {
            form: CredentialProductFormDescriptor::C12MpCat5Asset,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::DecryptedCredential,
        },
        DeliveryStageInputSlotForm::ReissueWitness {
            form: ReissueWitnessFormDescriptor::resolve(
                CredentialForm::C12MpCat5Asset,
                WitnessOrigin::MintIssuance,
            ),
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        DeliveryStageInputSlotForm::AuthorEnvelopeKey(
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        DeliveryStageInputSlotForm::PreviousEnvelope(
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        ),
        DeliveryStageInputSlotForm::WrapCoins {
            form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
        DeliveryStageInputSlotForm::DeliveryStatement(
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        ),
        DeliveryStageInputSlotForm::SignedIntent {
            form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
        DeliveryStageInputSlotForm::PaymentAsset(PaymentAssetIdFormDescriptor::Caip19Native),
        DeliveryStageInputSlotForm::ClaimVoucher {
            form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
        DeliveryStageInputSlotForm::TargetInterval(IntervalIndexFormDescriptor::GenesisZero),
        DeliveryStageInputSlotForm::SidecarMerkleRoot(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
    ];

    // Act
    let projected_inputs: Vec<DeliveryStageInputSlot> =
        input_variants.iter().map(|v| v.input_slot()).collect();

    // Assert
    assert_eq!(projected_inputs.as_slice(), &DeliveryStageInputSlot::ALL);
} // input_slot_form_projects_canonical_input_slots

/// Covers: IC-05, BRANCH-OUTPUT-SLOT-FORM-PROJECTIONS
/// Contract: DeliveryStageOutputSlotForm::output_slot and custody_mode map all 8 variants to exact slots and OutputSlotCustodyMode with EncryptedSingleUseClaimOnce solely on HandedOverIssuanceSecret.
/// Arrange: all 8 DeliveryStageOutputSlotForm variants in declared order.
/// Act: project output_slot() and custody_mode() on each variant.
/// Assert: projected slots match DeliveryStageOutputSlot::ALL, projected custody modes match DeliveryStageOutputSlot::outcome_custody_mode, and HandedOverIssuanceSecret projects EncryptedSingleUseClaimOnce.
#[test]
fn output_slot_form_projects_canonical_output_slots_and_custody_modes() {
    // Arrange
    let output_variants: [DeliveryStageOutputSlotForm; 8] = [
        DeliveryStageOutputSlotForm::DeliveredEnvelope(
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        ),
        DeliveryStageOutputSlotForm::DeliveryStatement(
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        ),
        DeliveryStageOutputSlotForm::DeliveryProof(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        DeliveryStageOutputSlotForm::SettledInterval(IntervalIndexFormDescriptor::GenesisZero),
        DeliveryStageOutputSlotForm::SettledPaymentAsset(
            PaymentAssetIdFormDescriptor::Caip19Native,
        ),
        DeliveryStageOutputSlotForm::ClaimSidecarRoot(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
            form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            single_use_scope: SingleUseScope::AssetScope,
        },
        DeliveryStageOutputSlotForm::RetiredParameterSet(
            ParameterSetFormDescriptor::C12MpCat5Asset,
        ),
    ];

    // Act
    let projected_outputs: Vec<DeliveryStageOutputSlot> =
        output_variants.iter().map(|v| v.output_slot()).collect();
    let projected_custody: Vec<OutputSlotCustodyMode> =
        output_variants.iter().map(|v| v.custody_mode()).collect();
    let expected_custody: Vec<OutputSlotCustodyMode> = DeliveryStageOutputSlot::ALL
        .iter()
        .map(|s| s.outcome_custody_mode())
        .collect();

    // Assert
    assert_eq!(projected_outputs.as_slice(), &DeliveryStageOutputSlot::ALL);
    assert_eq!(projected_custody, expected_custody);
    assert_eq!(
        DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
            form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            single_use_scope: SingleUseScope::AssetScope,
        }
        .custody_mode(),
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
    );
} // output_slot_form_projects_canonical_output_slots_and_custody_modes

/// Covers: IC-05, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders DeliveryStageInputSlotForm and DeliveryStageOutputSlotForm strictly in canonical slot order and orders same-variant descriptors and all four owned structs deterministically by field order.
/// Arrange: all 15 input-slot form variants, all 8 output-slot form variants, same-variant pairs, and single-field-differing instances of all four owned structs via direct build_* calls.
/// Act: compare adjacent variants, same-variant pairs, and each owned struct pair via Ord::cmp.
/// Assert: input and output variants order strictly ascending, same-variant pairs order Less, and all four owned struct pairs order Less.
#[test]
fn derived_ord_agrees_with_canonical_slot_and_struct_order() {
    // Arrange
    let input_variants: [DeliveryStageInputSlotForm; 15] = [
        DeliveryStageInputSlotForm::DeploymentHashCard(
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        ),
        DeliveryStageInputSlotForm::ParameterSet(ParameterSetFormDescriptor::C12MpCat5Asset),
        DeliveryStageInputSlotForm::IssuanceSecret {
            form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::CustodyProtected,
            material_kind: SecretMaterialKind::IssuanceSecret,
        },
        DeliveryStageInputSlotForm::HolderCredential {
            form: CredentialProductFormDescriptor::C12MpCat5Asset,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::DecryptedCredential,
        },
        DeliveryStageInputSlotForm::ReissueWitness {
            form: ReissueWitnessFormDescriptor::resolve(
                CredentialForm::C12MpCat5Asset,
                WitnessOrigin::MintIssuance,
            ),
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
        DeliveryStageInputSlotForm::RecipientEnvelopeKey(
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        DeliveryStageInputSlotForm::AuthorEnvelopeKey(
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        DeliveryStageInputSlotForm::PreviousEnvelope(
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        ),
        DeliveryStageInputSlotForm::WrapCoins {
            form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::ProtocolWitness,
        },
        DeliveryStageInputSlotForm::DeliveryStatement(
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        ),
        DeliveryStageInputSlotForm::SignedIntent {
            form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
        DeliveryStageInputSlotForm::PaymentAsset(PaymentAssetIdFormDescriptor::Caip19Native),
        DeliveryStageInputSlotForm::ClaimVoucher {
            form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        },
        DeliveryStageInputSlotForm::TargetInterval(IntervalIndexFormDescriptor::GenesisZero),
        DeliveryStageInputSlotForm::SidecarMerkleRoot(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
    ];
    let output_variants: [DeliveryStageOutputSlotForm; 8] = [
        DeliveryStageOutputSlotForm::DeliveredEnvelope(
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        ),
        DeliveryStageOutputSlotForm::DeliveryStatement(
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        ),
        DeliveryStageOutputSlotForm::DeliveryProof(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        DeliveryStageOutputSlotForm::SettledInterval(IntervalIndexFormDescriptor::GenesisZero),
        DeliveryStageOutputSlotForm::SettledPaymentAsset(
            PaymentAssetIdFormDescriptor::Caip19Native,
        ),
        DeliveryStageOutputSlotForm::ClaimSidecarRoot(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
            form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            single_use_scope: SingleUseScope::AssetScope,
        },
        DeliveryStageOutputSlotForm::RetiredParameterSet(
            ParameterSetFormDescriptor::C12MpCat5Asset,
        ),
    ];
    let ctx_a = build_delivery_stage_finality_ordering_context(
        DeliveryStageFinalityOrderingContextOverrides {
            enforces_delivery_only_ownership_guard: Some(false),
            ..Default::default()
        },
    );
    let ctx_b = build_delivery_stage_finality_ordering_context(
        DeliveryStageFinalityOrderingContextOverrides {
            enforces_delivery_only_ownership_guard: Some(true),
            ..Default::default()
        },
    );
    let params_a = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        ..Default::default()
    });
    let params_b = build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        ..Default::default()
    });
    let inputs_a = build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
        slots: Some(BTreeMap::new()),
    });
    let inputs_b = build_delivery_stage_input_forms(Default::default());
    let outputs_a = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        ..Default::default()
    });
    let outputs_b = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        ..Default::default()
    });

    // Act
    let inputs_ascending = input_variants.windows(2).all(|w| w[0] < w[1]);
    let outputs_ascending = output_variants.windows(2).all(|w| w[0] < w[1]);
    let same_variant_input_cmp = DeliveryStageInputSlotForm::TargetInterval(
        IntervalIndexFormDescriptor::GenesisZero,
    )
    .cmp(&DeliveryStageInputSlotForm::TargetInterval(
        IntervalIndexFormDescriptor::PostGenesisPositive,
    ));
    let same_variant_output_cmp = DeliveryStageOutputSlotForm::SettledInterval(
        IntervalIndexFormDescriptor::GenesisZero,
    )
    .cmp(&DeliveryStageOutputSlotForm::SettledInterval(
        IntervalIndexFormDescriptor::PostGenesisPositive,
    ));

    // Assert
    assert!(inputs_ascending);
    assert!(outputs_ascending);
    assert_eq!(same_variant_input_cmp, std::cmp::Ordering::Less);
    assert_eq!(same_variant_output_cmp, std::cmp::Ordering::Less);
    assert!(ctx_a < ctx_b);
    assert!(params_a < params_b);
    assert!(inputs_a < inputs_b);
    assert!(outputs_a < outputs_b);
} // derived_ord_agrees_with_canonical_slot_and_struct_order

/// Covers: IC-05, CD-01, BRANCH-ADMIT-MINT-SUCCESS
/// Contract: mock_admit_delivery_stage_composition and admit_delivery_stage_composition both satisfy DeliveryStageAcceptanceFn and return matching default DeliveryStageOutputForms.
/// Arrange: default member declaration, default plan params, default input forms, and DeliveryStageAcceptanceFn bindings to mock and production entrypoints.
/// Act: invoke both function pointers with the default fixture.
/// Assert: both return Ok(build_delivery_stage_output_forms(Default::default())).
#[test]
fn mock_and_production_acceptance_match_fn_signature_and_default_mint_output() {
    // Arrange
    let declaration = build_delivery_stage_member_declaration(Default::default());
    let params = build_delivery_stage_plan_params(Default::default());
    let inputs = build_delivery_stage_input_forms(Default::default());
    let mock_fn: DeliveryStageAcceptanceFn = mock_admit_delivery_stage_composition;
    let prod_fn: DeliveryStageAcceptanceFn = super::admit_delivery_stage_composition;
    let expected: DeliveryStageOutputForms = build_delivery_stage_output_forms(Default::default());

    // Act
    let mock_result = mock_fn(&declaration, params.clone(), inputs.clone());
    let prod_result = prod_fn(&declaration, params, inputs);

    // Assert
    assert_eq!(mock_result, Ok(expected.clone()));
    assert_eq!(prod_result, Ok(expected));
} // mock_and_production_acceptance_match_fn_signature_and_default_mint_output
