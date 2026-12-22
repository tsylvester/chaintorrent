//! Unit tests for move-only [`ReplaceCredentialInput`] validation, pre-effect single-use recovery, non-decoding slot form projections, and secret-free diagnostics in [`super`].

use std::error::Error;

use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides, build_parameter_set_product,
    build_reissue_witness_product, build_single_use_credential_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, build_entitlement_id,
    build_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
    build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{ClaimStageInputSlot, ClaimStageOperation};
use crate::error::{
    ClaimStageError, ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
    ClaimStageSlot, ClaimStageUnconsumedInputs, ReplaceCredentialUnconsumedInputsOverrides,
    build_replace_credential_unconsumed_inputs,
};

use super::interface::{ReplaceCredentialInput, ReplaceCredentialInputConstructorParams};
use super::mock::{
    ReplaceCredentialInputConstructorParamsOverrides,
    build_replace_credential_input_constructor_params,
};

struct ReplaceRefusalCase {
    name: &'static str,
    branch_tag: &'static str,
    params: ReplaceCredentialInputConstructorParams,
    expected_slot: ClaimStageInputSlot,
    expected_intent: SignedIntentFormDescriptor,
    expected_credential: CredentialProductFormDescriptor,
    expected_witness: ReissueWitnessFormDescriptor,
    expected_wrap_coins: WrapCoinsFormDescriptor,
}

fn assert_pre_effect_refusal(
    case_name: &str,
    actual: ClaimStageError,
    expected_slot: ClaimStageInputSlot,
    expected_for_outer: ClaimStageUnconsumedInputs,
    expected_for_extract: ClaimStageUnconsumedInputs,
) {
    let expected = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::ReplaceCredential,
            expected_slot: ClaimStageSlot::Input(expected_slot),
        },
        unconsumed_inputs: expected_for_outer,
    });
    assert_eq!(actual, expected, "case `{case_name}` outer error mismatch");
    assert!(
        actual.source().is_none(),
        "case `{case_name}` expected source() == None"
    );
    assert_eq!(
        actual.into_unconsumed_inputs(),
        expected_for_extract,
        "case `{case_name}` extracted unconsumed inputs mismatch"
    );
}

/// Covers: CD-06, X33, BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE, BRANCH-REPLACE-CREDENTIAL-INPUT-VALID
/// Contract: ReplaceCredentialInput::try_new refuses chain/entitlement width mismatch, non-PostGenesisPositive interval, statement/proof/purpose/envelope/wrap-coins/witness/credential-form mismatches while returning moved intent, credential, witness, and wrap_coins intact, and admits valid inputs projecting 4 slots.
/// Arrange: invalid ReplaceCredentialInputConstructorParams covering each refusal condition plus valid params.
/// Act: call ReplaceCredentialInput::try_new on each invalid case and on the valid case.
/// Assert: every refusal matches the whole expected ClaimStageError with source() == None and exact recovered ReplaceCredential unconsumed inputs; valid input exposes readers, 4 slots, secret-free Display/Debug, and exact recovered wrappers.
#[test]
fn replace_credential_input_validates_all_invariants_and_recovers_single_use_wrappers() {
    // Arrange
    let invalid_cases = [
        ReplaceRefusalCase {
            name: "chain_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::Intent,
            expected_intent: SignedIntentFormDescriptor::EvmEip712,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "entitlement_width_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    entitlement_id: Some(build_entitlement_id(
                        EntitlementIdConstructorParamsOverrides {
                            form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "genesis_zero_interval",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    target_interval: Some(build_interval_index(
                        IntervalIndexConstructorParamsOverrides {
                            form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "statement_proof_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    delivery_proof: Some(build_delivery_proof_product(
                        DeliveryProofConstructorParamsOverrides {
                            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "disallowed_replacement_purpose",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    claimant_parameter_set: Some(build_parameter_set_product(
                        ParameterSetProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            view: None,
                        },
                    )),
                    delivery_statement: Some(build_delivery_statement_product(
                        DeliveryStatementConstructorParamsOverrides {
                            form_descriptor: Some(
                                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                            ),
                            view: None,
                        },
                    )),
                    delivery_proof: Some(build_delivery_proof_product(
                        DeliveryProofConstructorParamsOverrides {
                            form_descriptor: Some(
                                DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
                            ),
                            view: None,
                        },
                    )),
                    target_envelope: Some(build_envelope_product(
                        EnvelopeProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                            ),
                            view: None,
                        },
                    )),
                    credential: Some(build_single_use_credential_product(
                        SingleUseCredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            view: None,
                        },
                    )),
                    witness: Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                            ),
                            view: None,
                        },
                    )),
                    wrap_coins: Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                            ),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            expected_witness: ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        },
        ReplaceRefusalCase {
            name: "target_envelope_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    target_envelope: Some(build_envelope_product(
                        EnvelopeProductConstructorParamsOverrides {
                            form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
                            view: None,
                        },
                    )),
                    wrap_coins: Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "wrap_coins_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    wrap_coins: Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "witness_origin_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    witness: Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                            ),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "claimant_parameter_set_form_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    claimant_parameter_set: Some(build_parameter_set_product(
                        ParameterSetProductConstructorParamsOverrides {
                            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ClaimantParameterSet,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat5Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
        ReplaceRefusalCase {
            name: "credential_form_mismatch",
            branch_tag: "BRANCH-REPLACE-CREDENTIAL-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            params: build_replace_credential_input_constructor_params(
                ReplaceCredentialInputConstructorParamsOverrides {
                    credential: Some(build_single_use_credential_product(
                        SingleUseCredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            expected_slot: ClaimStageInputSlot::ReplacementDelivery,
            expected_intent: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_credential: CredentialProductFormDescriptor::C12MpCat3Asset,
            expected_witness: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            expected_wrap_coins: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
    ];
    let valid_params = build_replace_credential_input_constructor_params(Default::default());

    // Act
    let expected = build_replace_credential_input_constructor_params(Default::default());
    let refusal_cases = invalid_cases.map(|case| {
        (
            case.name,
            case.branch_tag,
            ReplaceCredentialInput::try_new(case.params).unwrap_err(),
            case.expected_slot,
            case.expected_intent,
            case.expected_credential,
            case.expected_witness,
            case.expected_wrap_coins,
        )
    });
    let valid = ReplaceCredentialInput::try_new(valid_params).expect("valid replace credential");
    let forms = valid.input_slot_forms();
    let rendered = valid.to_string();
    let debug_rendered = format!("{valid:?}");

    // Assert
    for (
        case_name,
        _branch_tag,
        err,
        expected_slot,
        expected_intent,
        expected_credential,
        expected_witness,
        expected_wrap_coins,
    ) in refusal_cases
    {
        let [expected_outer, expected_extract] = std::array::from_fn(|_| {
            ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(
                build_replace_credential_unconsumed_inputs(
                    ReplaceCredentialUnconsumedInputsOverrides {
                        intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides {
                                form_descriptor: Some(expected_intent),
                                view: None,
                            },
                        )),
                        credential: Some(build_single_use_credential_product(
                            SingleUseCredentialProductConstructorParamsOverrides {
                                form_descriptor: Some(expected_credential),
                                view: None,
                            },
                        )),
                        witness: Some(build_reissue_witness_product(
                            ReissueWitnessProductConstructorParamsOverrides {
                                form_descriptor: Some(expected_witness),
                                view: None,
                            },
                        )),
                        wrap_coins: Some(build_wrap_coins_product(
                            WrapCoinsProductConstructorParamsOverrides {
                                form_descriptor: Some(expected_wrap_coins),
                                view: None,
                            },
                        )),
                    },
                ),
            ))
        });
        assert_pre_effect_refusal(
            case_name,
            err,
            expected_slot,
            expected_outer,
            expected_extract,
        );
    }
    assert_eq!(valid.escrow_hash_card(), &expected.escrow_hash_card);
    assert_eq!(
        valid.claimant_parameter_set(),
        &expected.claimant_parameter_set
    );
    assert_eq!(valid.delivery_statement(), &expected.delivery_statement);
    assert_eq!(valid.delivery_proof(), &expected.delivery_proof);
    assert_eq!(valid.target_envelope(), &expected.target_envelope);
    assert_eq!(valid.entitlement_id(), &expected.entitlement_id);
    assert_eq!(valid.target_interval(), &expected.target_interval);
    assert_eq!(valid.intent(), &expected.intent);
    assert_eq!(valid.credential(), &expected.credential);
    assert_eq!(valid.witness(), &expected.witness);
    assert_eq!(valid.wrap_coins(), &expected.wrap_coins);
    assert_eq!(forms.len(), 4);
    assert_eq!(
        rendered,
        format!(
            "ReplaceCredentialInput(intent={}, statement={}, credential={}, interval={})",
            SignedIntentFormDescriptor::PqNativeMlDsa87.name(),
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset.name(),
            CredentialProductFormDescriptor::C12MpCat5Asset.name(),
            IntervalIndexFormDescriptor::PostGenesisPositive.name()
        )
    );
    assert!(debug_rendered.contains("ReplaceCredentialInput"));
    assert!(!debug_rendered.contains("bytes"));
    assert_eq!(
        valid.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(
            build_replace_credential_unconsumed_inputs(
                ReplaceCredentialUnconsumedInputsOverrides {
                    intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                            view: None,
                        },
                    )),
                    credential: Some(build_single_use_credential_product(
                        SingleUseCredentialProductConstructorParamsOverrides {
                            form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    )),
                    witness: Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint,),
                            view: None,
                        },
                    )),
                    wrap_coins: Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                            view: None,
                        },
                    )),
                },
            )
        ))
    );
} // replace_credential_input_validates_all_invariants_and_recovers_single_use_wrappers
