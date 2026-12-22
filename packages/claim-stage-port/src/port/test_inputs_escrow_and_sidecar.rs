//! Unit tests for move-only [`ClaimEscrowInput`] validation, pre-effect single-use recovery, non-decoding slot form projections, and secret-free diagnostics in [`super`].

use std::error::Error;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    build_delivery_proof_product,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    SignatureSchemeId, build_handshake_key_commitment, build_handshake_key_commitment_view,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{ClaimStageInputSlot, ClaimStageOperation};
use crate::error::{
    ClaimEscrowUnconsumedInputsOverrides, ClaimStageError, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageSlot, ClaimStageUnconsumedInputs,
    build_claim_escrow_unconsumed_inputs,
};

use super::interface::ClaimEscrowInput;
use super::mock::{
    ClaimEscrowHandoverInputOverrides, ClaimEscrowInputConstructorParamsOverrides,
    ClaimStageEscrowHashCardSlotConstructorParamsOverrides,
    ClaimVerifierKeyRecordConstructorParamsOverrides, build_claim_escrow_handover_input,
    build_claim_escrow_input_constructor_params, build_claim_stage_escrow_hash_card_slot,
    build_claim_verifier_key_record,
};

fn assert_receipt_form_refusal(
    case_name: &str,
    actual: ClaimStageError,
    operation: ClaimStageOperation,
    expected_slot: ClaimStageInputSlot,
    expected_for_outer: ClaimStageUnconsumedInputs,
    expected_for_extract: ClaimStageUnconsumedInputs,
) {
    let expected = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation,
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

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, X33, BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE
/// Contract: ClaimEscrowInput::try_new refuses chain mismatch, missing/unexpected/duplicate classical verifier key, non-ML-DSA-87 verifier key, empty/mixed/chain-mismatched hash cards, non-Asset handover secret, and mismatched handover proof while returning moved voucher, intent, and optional handover secret unchanged.
/// Arrange: invalid ClaimEscrowInputConstructorParams covering every refusal condition, including paired handover secret recovery.
/// Act: call ClaimEscrowInput::try_new on each invalid configuration and extract unconsumed single-use inputs via into_unconsumed_inputs.
/// Assert: every refusal matches the whole expected ClaimStageError with source() == None and returns ClaimStageUnconsumedInputs::ClaimEscrow equal to the moved voucher, intent, and optional handover secret.
#[test]
fn claim_escrow_input_refuses_invalid_inputs_and_recovers_single_use_wrappers() {
    // Arrange
    let chain_mismatch =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
            handover: Some(Some(build_claim_escrow_handover_input(Default::default()))),
            ..Default::default()
        });
    let unexpected_classical_on_pq =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            classical_verifier_key: Some(Some(build_claim_verifier_key_record(
                ClaimVerifierKeyRecordConstructorParamsOverrides {
                    verifier_key_id: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let missing_classical_on_base =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            voucher: Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                    view: None,
                },
            )),
            intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
            escrow_hash_cards: Some(vec![build_claim_stage_escrow_hash_card_slot(
                ClaimStageEscrowHashCardSlotConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    ..Default::default()
                },
            )]),
            classical_verifier_key: Some(None),
            ..Default::default()
        });
    let duplicate_classical_id_on_base =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            voucher: Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                    view: None,
                },
            )),
            intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
            escrow_hash_cards: Some(vec![build_claim_stage_escrow_hash_card_slot(
                ClaimStageEscrowHashCardSlotConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    ..Default::default()
                },
            )]),
            classical_verifier_key: Some(Some(build_claim_verifier_key_record(Default::default()))),
            ..Default::default()
        });
    let non_mldsa87_verifier =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            verifier_key: Some(build_claim_verifier_key_record(
                ClaimVerifierKeyRecordConstructorParamsOverrides {
                    commitment: Some(build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            view: Some(build_handshake_key_commitment_view(
                                HandshakeKeyCommitmentViewOverrides {
                                    scheme_id: Some(SignatureSchemeId::MlDsa65),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    verifier_scheme: Some(SignatureSchemeId::MlDsa65),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let empty_cards =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            escrow_hash_cards: Some(Vec::new()),
            ..Default::default()
        });
    let mixed_cards =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            escrow_hash_cards: Some(vec![
                build_claim_stage_escrow_hash_card_slot(Default::default()),
                build_claim_stage_escrow_hash_card_slot(
                    ClaimStageEscrowHashCardSlotConstructorParamsOverrides {
                        geometry_form: Some(PieceGeometryForm::EvmAbi {
                            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                            extent_width: ExtentWireWidth::SixtyFour,
                        }),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        });
    let wrong_chain_card =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            escrow_hash_cards: Some(vec![build_claim_stage_escrow_hash_card_slot(
                ClaimStageEscrowHashCardSlotConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });
    let non_asset_handover =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            handover: Some(Some(build_claim_escrow_handover_input(
                ClaimEscrowHandoverInputOverrides {
                    issuance_secret: Some(build_issuance_secret_product(
                        IssuanceSecretProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
                            ),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let mismatched_handover_proof =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            handover: Some(Some(build_claim_escrow_handover_input(
                ClaimEscrowHandoverInputOverrides {
                    compatibility_proof: Some(build_delivery_proof_product(
                        DeliveryProofConstructorParamsOverrides {
                            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });

    // Act
    let cases = [
        (
            "chain_mismatch",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(chain_mismatch).unwrap_err(),
            ClaimStageInputSlot::Intent,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::EvmEip712,
            Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        ),
        (
            "unexpected_classical_on_pq",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(unexpected_classical_on_pq).unwrap_err(),
            ClaimStageInputSlot::VerifierKey,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            None,
        ),
        (
            "missing_classical_on_base",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(missing_classical_on_base).unwrap_err(),
            ClaimStageInputSlot::VerifierKey,
            ClaimVoucherFormDescriptor::BaseDualSigned,
            SignedIntentFormDescriptor::EvmEip712,
            None,
        ),
        (
            "duplicate_classical_id_on_base",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(duplicate_classical_id_on_base).unwrap_err(),
            ClaimStageInputSlot::VerifierKey,
            ClaimVoucherFormDescriptor::BaseDualSigned,
            SignedIntentFormDescriptor::EvmEip712,
            None,
        ),
        (
            "non_mldsa87_verifier",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(non_mldsa87_verifier).unwrap_err(),
            ClaimStageInputSlot::VerifierKey,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            None,
        ),
        (
            "empty_cards",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(empty_cards).unwrap_err(),
            ClaimStageInputSlot::EscrowHashCard,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            None,
        ),
        (
            "mixed_cards",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(mixed_cards).unwrap_err(),
            ClaimStageInputSlot::EscrowHashCard,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            None,
        ),
        (
            "wrong_chain_card",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(wrong_chain_card).unwrap_err(),
            ClaimStageInputSlot::EscrowHashCard,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            None,
        ),
        (
            "non_asset_handover",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(non_asset_handover).unwrap_err(),
            ClaimStageInputSlot::HandoverSecret,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement),
        ),
        (
            "mismatched_handover_proof",
            "BRANCH-CLAIM-ESCROW-INPUT-REFUSED-RECOVERING-SINGLE-USE",
            ClaimEscrowInput::try_new(mismatched_handover_proof).unwrap_err(),
            ClaimStageInputSlot::HandoverProof,
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
            Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        ),
    ];

    // Assert
    for (case_name, _branch_tag, err, expected_slot, voucher_form, intent_form, handover_form) in
        cases
    {
        let [expected_outer, expected_extract] = std::array::from_fn(|_| {
            ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(build_claim_escrow_unconsumed_inputs(
                ClaimEscrowUnconsumedInputsOverrides {
                    voucher: Some(build_claim_voucher_product(
                        ClaimVoucherConstructorParamsOverrides {
                            form_descriptor: Some(voucher_form),
                            view: None,
                        },
                    )),
                    intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(intent_form),
                            view: None,
                        },
                    )),
                    handover_secret: Some(handover_form.map(|form| {
                        build_issuance_secret_product(
                            IssuanceSecretProductConstructorParamsOverrides {
                                form_descriptor: Some(form),
                                view: None,
                            },
                        )
                    })),
                },
            )))
        });
        assert_receipt_form_refusal(
            case_name,
            err,
            ClaimStageOperation::ClaimEscrow,
            expected_slot,
            expected_outer,
            expected_extract,
        );
    }
} // claim_escrow_input_refuses_invalid_inputs_and_recovers_single_use_wrappers

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, X33, BRANCH-CLAIM-ESCROW-INPUT-VALID
/// Contract: ClaimEscrowInput::try_new admits valid ChainPq (with optional handover) and BaseDualSigned (with distinct classical verifier key) inputs, projects exact input_slot_forms without decoding, formats secret-free Debug/Display, and moves single-use wrappers via into_unconsumed_inputs.
/// Arrange: valid ChainPq ClaimEscrowInput with paired handover and valid BaseDualSigned ClaimEscrowInput with distinct Ed25519 classical verifier key.
/// Act: construct both via try_new, inspect readers, input_slot_forms, Debug/Display, and consume via into_unconsumed_inputs.
/// Assert: all slots including HandoverSecret/HandoverProof appear on the handover input, BaseDualSigned exposes classical_verifier_key, Debug/Display render only form metadata without secret payload bytes, and into_unconsumed_inputs equals the moved wrappers.
#[test]
fn claim_escrow_input_admits_pq_with_handover_and_base_dual_signed() {
    // Arrange
    let pq_params =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            handover: Some(Some(build_claim_escrow_handover_input(Default::default()))),
            ..Default::default()
        });
    let classical_key =
        build_claim_verifier_key_record(ClaimVerifierKeyRecordConstructorParamsOverrides {
            verifier_key_id: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            commitment: Some(build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides {
                    view: Some(build_handshake_key_commitment_view(
                        HandshakeKeyCommitmentViewOverrides {
                            scheme_id: Some(SignatureSchemeId::Ed25519),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            verifier_scheme: Some(SignatureSchemeId::Ed25519),
            ..Default::default()
        });
    let base_params =
        build_claim_escrow_input_constructor_params(ClaimEscrowInputConstructorParamsOverrides {
            voucher: Some(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                    view: None,
                },
            )),
            intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
            classical_verifier_key: Some(Some(classical_key.clone())),
            escrow_hash_cards: Some(vec![build_claim_stage_escrow_hash_card_slot(
                ClaimStageEscrowHashCardSlotConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });

    // Act
    let pq_input = ClaimEscrowInput::try_new(pq_params).expect("valid pq escrow input");
    let pq_forms = pq_input.input_slot_forms();
    let pq_display = pq_input.to_string();
    let pq_debug = format!("{pq_input:?}");
    let base_input = ClaimEscrowInput::try_new(base_params).expect("valid base escrow input");
    let base_forms = base_input.input_slot_forms();

    // Assert
    assert_eq!(pq_forms.len(), 8);
    assert!(pq_forms.contains_key(&ClaimStageInputSlot::HandoverSecret));
    assert!(pq_forms.contains_key(&ClaimStageInputSlot::HandoverProof));
    assert_eq!(pq_input.escrow_hash_cards().len(), 1);
    assert!(pq_input.handover().is_some());
    assert!(pq_input.classical_verifier_key().is_none());
    assert_eq!(
        pq_display,
        format!(
            "ClaimEscrowInput(voucher={}, intent={}, cards=1, handover=true)",
            ClaimVoucherFormDescriptor::PqPureMlDsa87.name(),
            SignedIntentFormDescriptor::PqNativeMlDsa87.name()
        )
    );
    assert!(pq_debug.contains("ClaimEscrowInput"));
    assert!(pq_debug.contains("slot_forms"));
    assert!(!pq_debug.contains("bytes"));
    assert_eq!(base_forms.len(), 6);
    assert_eq!(base_input.classical_verifier_key(), Some(&classical_key));
    assert_eq!(
        pq_input.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(build_claim_escrow_unconsumed_inputs(
            ClaimEscrowUnconsumedInputsOverrides {
                voucher: Some(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        view: None,
                    },
                )),
                intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    },
                )),
                handover_secret: Some(Some(build_issuance_secret_product(
                    IssuanceSecretProductConstructorParamsOverrides {
                        form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                        view: None,
                    },
                ))),
            },
        )))
    );
    assert_eq!(
        base_input.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(build_claim_escrow_unconsumed_inputs(
            ClaimEscrowUnconsumedInputsOverrides {
                voucher: Some(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                        view: None,
                    },
                )),
                intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: None,
                    },
                )),
                handover_secret: Some(None),
            },
        )))
    );
} // claim_escrow_input_admits_pq_with_handover_and_base_dual_signed
