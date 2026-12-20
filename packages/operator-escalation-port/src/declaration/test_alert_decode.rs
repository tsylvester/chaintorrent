//! Unit tests for [`super::OperatorEscalationAlertProduct`] valid round-trip encoding/decoding across all six forms and fail-closed `decode_receipt` framing and domain conformance refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, IntentAndVoucherDomain, IntentAndVoucherFormsError,
    VoucherNonceConstructorParamsOverrides, build_voucher_nonce,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use super::{
    CustodiedMaterialSummaryOverrides, EscalationDiagnosticContextOverrides,
    EscalationReplayWitness, MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParamsOverrides,
    OperatorEscalationAlertProductReceiptParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationDeclarationError, ProtocolEscalationAnchorOverrides,
    ProtocolUnresolvableLeaseAlertViewOverrides, build_chain_pq_protocol_escalation_anchor,
    build_custodied_material_summary, build_escalation_diagnostic_context,
    build_evm_protocol_escalation_anchor, build_operator_escalation_alert_product,
    build_operator_escalation_alert_product_constructor_params,
    build_operator_escalation_alert_product_receipt_params,
    build_protocol_unresolvable_lease_alert_view, build_raw_operator_escalation_alert_product,
};

/// Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-TRY-NEW-VALID, BRANCH-ALERT-INSPECT-FORM-DESCRIPTOR, BRANCH-ALERT-DECODE-RECEIPT-VALID
/// Contract: OperatorEscalationAlertProduct::try_new encodes all 6 closed alert forms (including secret-backed SingleUseFormDescriptor, CAIP-19 payment assets, and all 3 replay witness variants) within 1..=8192 bytes, exposes form_descriptor(), and round-trips the exact OperatorEscalationAlertView through decode_receipt.
/// Arrange: valid alert constructor parameters across all 6 OperatorEscalationAlertFormDescriptor::ALL variants plus EscrowClaimVoucher and AnchorKeyRotation witnesses and Caip19ContractAsset payment asset.
/// Act: encode via try_new, inspect form_descriptor(), and decode via decode_receipt.
/// Assert: every product fits within 1..=MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, form_descriptor matches, and decode_receipt reproduces the exact view.
#[test]
fn alert_try_new_and_decode_receipt_round_trip_all_six_forms_and_witness_variants() {
    // Arrange
    for form in OperatorEscalationAlertFormDescriptor::ALL {
        let params = build_operator_escalation_alert_product_constructor_params(
            OperatorEscalationAlertProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view.clone();

        // Act
        let product = OperatorEscalationAlertProduct::try_new(params)
            .expect("valid alert params construct alert product");
        let inspected_form = product.form_descriptor();
        let decoded =
            product.decode_receipt(build_operator_escalation_alert_product_receipt_params(
                OperatorEscalationAlertProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ));

        // Assert
        assert!(!product.encoding.is_empty());
        assert!(product.encoding.len() <= MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES);
        assert_eq!(inspected_form, form);
        assert_eq!(decoded, Ok(expected_view));
    }

    // Arrange — secret-backed SingleUseFormDescriptor, Caip19ContractAsset, EscrowClaimVoucher, and AnchorKeyRotation
    let secret_backed_custody =
        build_custodied_material_summary(CustodiedMaterialSummaryOverrides {
            custodied_single_use_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                },
            })),
            ..CustodiedMaterialSummaryOverrides::default()
        });
    let diag = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        custodied_material: Some(secret_backed_custody),
        ..EscalationDiagnosticContextOverrides::default()
    });
    let evm_voucher_view = OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
        build_protocol_unresolvable_lease_alert_view(ProtocolUnresolvableLeaseAlertViewOverrides {
            diagnostic: Some(diag),
            protocol_anchor: Some(build_evm_protocol_escalation_anchor(
                ProtocolEscalationAnchorOverrides {
                    payment_asset_id: Some(Some(build_payment_asset_id(
                        PaymentAssetIdConstructorParamsOverrides {
                            form_descriptor: Some(
                                PaymentAssetIdFormDescriptor::Caip19ContractAsset,
                            ),
                            view: None,
                        },
                    ))),
                    replay_witness: Some(Some(EscalationReplayWitness::EscrowClaimVoucher {
                        proof_class: ClaimProofClassIdentifier::Provenance,
                        voucher_nonce: build_voucher_nonce(
                            VoucherNonceConstructorParamsOverrides::default(),
                        ),
                    })),
                    ..ProtocolEscalationAnchorOverrides::default()
                },
            )),
        }),
    );
    let pq_rotation_view = OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
        build_protocol_unresolvable_lease_alert_view(ProtocolUnresolvableLeaseAlertViewOverrides {
            diagnostic: Some(diag),
            protocol_anchor: Some(build_chain_pq_protocol_escalation_anchor(
                ProtocolEscalationAnchorOverrides {
                    replay_witness: Some(Some(EscalationReplayWitness::AnchorKeyRotation {
                        rotation_counter: 9,
                        replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                    })),
                    ..ProtocolEscalationAnchorOverrides::default()
                },
            )),
        }),
    );

    // Act
    let evm_product = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
            ),
            view: Some(evm_voucher_view.clone()),
        },
    );
    let pq_product = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
            ),
            view: Some(pq_rotation_view.clone()),
        },
    );

    // Assert
    assert_eq!(
        evm_product.decode_receipt(build_operator_escalation_alert_product_receipt_params(
            OperatorEscalationAlertProductReceiptParamsOverrides {
                accepted_form: Some(
                    OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease,
                ),
            },
        )),
        Ok(evm_voucher_view)
    );
    assert_eq!(
        pq_product.decode_receipt(build_operator_escalation_alert_product_receipt_params(
            OperatorEscalationAlertProductReceiptParamsOverrides {
                accepted_form: Some(
                    OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease,
                ),
            },
        )),
        Ok(pq_rotation_view)
    );
} // alert_try_new_and_decode_receipt_round_trip_all_six_forms_and_witness_variants

/// Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-DECODE-RECEIPT-FORM-MISMATCH, BRANCH-ALERT-DECODE-RECEIPT-FRAMING-OR-CONFORMANCE-REFUSED
/// Contract: OperatorEscalationAlertProduct::decode_receipt refuses accepted_form mismatches before inspecting bytes and refuses empty, oversized, unsupported-version, embedded-form-mismatch, truncated, trailing-byte, invalid-option/secret/single-use/public-material/merkle-role/replay-witness/UTF-8, and domain-violating canonical frames.
/// Arrange: valid EvmProtocolCompensationAlert product encoding plus targeted single-byte and length corruptions exercising every canonical framing tag, UTF-8 slice, trailing byte, and upstream constructor refusal.
/// Act: invoke decode_receipt on the form-mismatch wrapper and every corrupted alert wrapper.
/// Assert: each corrupted wrapper fails with its exact whole OperatorEscalationDeclarationError variant.
#[test]
fn alert_decode_receipt_refuses_form_mismatch_and_every_framing_tag_utf8_and_conformance_violation()
{
    // Arrange
    let form = OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert;
    let valid = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        },
    );
    let seed = valid.encoding.clone();

    let mut bad_ver = seed.clone();
    bad_ver[0] = 0_u8;
    let mut bad_embedded_form = seed.clone();
    bad_embedded_form[1] =
        OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease.wire_code();
    let mut bad_option_tag = seed.clone();
    bad_option_tag[191] = 2_u8;
    let mut bad_secret_tag = seed.clone();
    bad_secret_tag[199] = 0_u8;
    let mut memory_only_secret = seed.clone();
    memory_only_secret[199] = SecretMaterialKind::DecryptedCredential.tag();
    let mut bad_su_form_tag = seed.clone();
    bad_su_form_tag[209] = 9_u8;
    let mut bad_pub_su_tag = seed.clone();
    bad_pub_su_tag[210] = 0_u8;
    let mut bad_merkle_role = seed.clone();
    bad_merkle_role[220] = 0_u8;
    let mut bad_merkle_scheme = seed.clone();
    bad_merkle_scheme[221] = 0_u8;
    // Byte 286..290 is u32le(caip2_chain_id.len()), followed by UTF-8 bytes of "eip155:8453" (11 bytes: 290..301).
    let mut bad_utf8 = seed.clone();
    bad_utf8[290] = 0xFF_u8;
    // Replay witness is the final optional field of ProtocolEscalationAnchor (1B variant tag + 1B action + 1B mode + 8B counter = 11B) right ahead of u32le(compensation_steps.len()) (4B) + 1 step (116B = 105 + 8 + 1 + 2).
    let replay_tag_idx = seed.len() - 120 - 11;
    let mut bad_replay_tag = seed.clone();
    bad_replay_tag[replay_tag_idx] = 99_u8;
    let mut bad_intent_action_code = seed.clone();
    bad_intent_action_code[replay_tag_idx + 1] = 99_u8;
    let mut zero_fencing = seed.clone();
    zero_fencing[107..115].fill(0_u8);
    let mut trailing = seed.clone();
    trailing.push(0x7F);

    let accept_params = build_operator_escalation_alert_product_receipt_params(
        OperatorEscalationAlertProductReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    );

    // Act
    let mismatch_res =
        valid.decode_receipt(build_operator_escalation_alert_product_receipt_params(
            OperatorEscalationAlertProductReceiptParamsOverrides {
                accepted_form: Some(
                    OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                ),
            },
        ));

    // Assert
    assert_eq!(
        mismatch_res,
        Err(
            OperatorEscalationDeclarationError::AlertReceiptFormMismatch {
                accepted_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                actual_form: form,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, Vec::new()).decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(
            form,
            vec![1_u8; MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1],
        )
        .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::ProductEncodingExceedsMaximum {
                actual_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES + 1,
                max_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_ver).decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_embedded_form)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::AlertReceiptFormMismatch {
                accepted_form: form,
                actual_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, seed[..5].to_vec())
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                expected_min_bytes: 32,
                remaining_bytes: 2,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, trailing).decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::TrailingCanonicalBytes { trailing_bytes: 1 })
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_option_tag)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::MalformedCanonicalOptionTag { tag_value: 2_u8 })
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_secret_tag)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::MalformedSecretMaterialTag { tag_value: 0_u8 })
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, memory_only_secret)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::MemoryOnlyCustodySecretForbidden {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_su_form_tag)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::MalformedSingleUseFormTag { tag_value: 9_u8 })
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_pub_su_tag)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::MalformedPublicSingleUseMaterialTag {
                tag_value: 0_u8,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_merkle_role)
            .decode_receipt(accept_params),
        Err(
            OperatorEscalationDeclarationError::MalformedMerkleObjectRoleWireCode {
                wire_code: 0_u8,
            }
        )
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_merkle_scheme)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::MerkleCommitment(
            MerkleCommitmentError::UnknownCommitmentSchemeWireCode {
                unrecognized_wire_code: 0_u8,
            },
        ))
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_utf8).decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::MalformedCanonicalUtf8 { byte_length: 11 })
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_replay_tag)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::MalformedReplayWitnessTag { tag_value: 99_u8 })
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, bad_intent_action_code)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::IntentAndVoucherForms(
            IntentAndVoucherFormsError::UnknownU8WireCode {
                domain: IntentAndVoucherDomain::IntentAction,
                wire_code: 99_u8,
            },
        ))
    );
    assert_eq!(
        build_raw_operator_escalation_alert_product(form, zero_fencing)
            .decode_receipt(accept_params),
        Err(OperatorEscalationDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroFencingToken,
        ))
    );
} // alert_decode_receipt_refuses_form_mismatch_and_every_framing_tag_utf8_and_conformance_violation
