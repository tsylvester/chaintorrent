//! Unit tests covering `Fresh` input-form, plan-alignment, funding/expiry, and slot-form pre-dispatch branches of [`super::call_payment`].

use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, PaymentAssetId,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    SettlementTierIdentifier, build_caip19_payment_asset_view, build_entitlement_id,
    build_payment_asset_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_signed_intent_product,
};

use crate::declaration::{
    CreatePaymentLockRequestOverrides, ExpiryRefundTrigger, PaymentCallEnvelope,
    PaymentCallPayloadOverrides, PaymentDeclarationError, PaymentFreshInput, PaymentFundingMode,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentOperationKind,
    PaymentPlanParamsOverrides, PublishedLockExpiryWindowConstructorParamsOverrides,
    RefundPaymentOnExpiryRequestOverrides, ReleasePaymentOnDeliveryRequestOverrides,
    build_create_payment_lock_request, build_payment_call_payload, build_payment_plan_params,
    build_published_lock_expiry_window, build_refund_payment_on_expiry_request,
    build_release_payment_on_delivery_request,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};

use super::test_call_pre_dispatch::{build_single_member_deps, expected_refusal};
use super::test_harness::poll_ready;
use super::{PaymentCallParamsOverrides, build_payment_call_params, call_payment};

fn distinct_native_asset() -> PaymentAssetId {
    build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: Some(PaymentAssetIdView::Caip19Native(
            build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                asset_kind: Some(PaymentAssetKindIdentifier::Native),
                asset_id: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
            }),
        )),
    })
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-FRESH-INPUT-FORM-INVALID@v2
/// Contract: call_payment refuses a Fresh envelope whose input_form.validate_form() fails, returning ValueRefusal Declaration(err) with intact UnconsumedPaymentInputs.
/// Arrange: Native CreateLock payload carrying an invalid LockCreation descriptor pairing Native with Caip19ContractAsset.
/// Act: invoke call_payment and inspect error and unconsumed input recovery.
/// Assert: port invoke count stays 0, error equals ValueRefusal Declaration(PaymentAssetFormMismatch), and EvmEip712 signed intent is recovered intact.
#[test]
fn call_payment_refuses_invalid_fresh_input_form() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::Native);
    let params = build_payment_call_params(PaymentCallParamsOverrides::default());
    let bad_form = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let req = build_create_payment_lock_request(CreatePaymentLockRequestOverrides {
        input_form: Some(bad_form),
        ..CreatePaymentLockRequestOverrides::default()
    });
    let lock_id = req.lock_id;
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Lock(req),
        ))),
        ..PaymentCallPayloadOverrides::default()
    });

    // Act
    let res = poll_ready(call_payment(&deps, params, payload));

    // Assert
    assert_eq!(port.invoke_call_count(), 0);
    assert!(matches!(res, Ok(Err(_))));
    if let Ok(Err(actual)) = res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::ValueRefusal,
                PaymentIdentifier::Native,
                PaymentOperationKind::CreateLock,
                lock_id,
                PaymentRefusalDetail::Declaration(
                    PaymentDeclarationError::PaymentAssetFormMismatch {
                        payment_identifier: PaymentIdentifier::Native,
                        expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
                        actual_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
                    }
                ),
                Some(SignedIntentFormDescriptor::EvmEip712),
            )
        );
        assert!(actual.into_unconsumed_inputs().is_some());
    }
} // call_payment_refuses_invalid_fresh_input_form

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-FRESH-PLAN-ALIGNMENT-REFUSED@v2
/// Contract: call_payment refuses valid Fresh input_forms misaligned with variant, member_id, chain_namespace, minimum_settlement_tier, or Refund refund_trigger, returning ValueRefusal ReceiptFormRefusal(InputForm) and recovering unconsumed inputs.
/// Arrange: five misaligned Fresh payloads covering variant disagreement, wrong member_id, wrong chain_namespace, weaker settlement tier, and wrong Refund trigger.
/// Act: invoke call_payment on all five cases.
/// Assert: port invoke count stays 0 and every case returns ValueRefusal ReceiptFormRefusal(InputForm) with intact UnconsumedPaymentInputs.
#[test]
fn call_payment_refuses_fresh_plan_alignment_mismatches() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::Native);
    let release_form = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let contract_lock_form = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let pq_lock_form = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let freeze_refund_form = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };

    let cases = [
        (
            build_payment_call_params(PaymentCallParamsOverrides {
                plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
                    operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
                    ..PaymentPlanParamsOverrides::default()
                })),
                ..PaymentCallParamsOverrides::default()
            }),
            PaymentFreshInput::Lock(build_create_payment_lock_request(
                CreatePaymentLockRequestOverrides {
                    input_form: Some(release_form),
                    ..CreatePaymentLockRequestOverrides::default()
                },
            )),
            PaymentOperationKind::ReleaseOnDelivery,
        ),
        (
            build_payment_call_params(PaymentCallParamsOverrides::default()),
            PaymentFreshInput::Lock(build_create_payment_lock_request(
                CreatePaymentLockRequestOverrides {
                    input_form: Some(contract_lock_form),
                    ..CreatePaymentLockRequestOverrides::default()
                },
            )),
            PaymentOperationKind::CreateLock,
        ),
        (
            build_payment_call_params(PaymentCallParamsOverrides::default()),
            PaymentFreshInput::Lock(build_create_payment_lock_request(
                CreatePaymentLockRequestOverrides {
                    input_form: Some(pq_lock_form),
                    ..CreatePaymentLockRequestOverrides::default()
                },
            )),
            PaymentOperationKind::CreateLock,
        ),
        (
            build_payment_call_params(PaymentCallParamsOverrides {
                plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
                    minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
                    ..PaymentPlanParamsOverrides::default()
                })),
                ..PaymentCallParamsOverrides::default()
            }),
            PaymentFreshInput::Lock(build_create_payment_lock_request(
                CreatePaymentLockRequestOverrides::default(),
            )),
            PaymentOperationKind::CreateLock,
        ),
        (
            build_payment_call_params(PaymentCallParamsOverrides {
                plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
                    operation_kind: Some(PaymentOperationKind::RefundOnExpiry),
                    ..PaymentPlanParamsOverrides::default()
                })),
                ..PaymentCallParamsOverrides::default()
            }),
            PaymentFreshInput::Refund(build_refund_payment_on_expiry_request(
                RefundPaymentOnExpiryRequestOverrides {
                    input_form: Some(freeze_refund_form),
                    refund_trigger: Some(ExpiryRefundTrigger::DeadlineLapsed),
                    ..RefundPaymentOnExpiryRequestOverrides::default()
                },
            )),
            PaymentOperationKind::RefundOnExpiry,
        ),
    ];

    // Act & Assert
    for (params, fresh, expected_op) in cases {
        let lock_id = fresh.lock_id();
        let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
            envelope: Some(PaymentCallEnvelope::Fresh(Box::new(fresh))),
            ..PaymentCallPayloadOverrides::default()
        });
        let res = poll_ready(call_payment(&deps, params, payload));
        assert!(matches!(res, Ok(Err(_))));
        if let Ok(Err(actual)) = res {
            assert_eq!(
                actual,
                expected_refusal(
                    PaymentDisposition::ValueRefusal,
                    PaymentIdentifier::Native,
                    expected_op,
                    lock_id,
                    PaymentRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PaymentReceiptSlot::InputForm,
                    },
                    Some(SignedIntentFormDescriptor::EvmEip712),
                )
            );
            assert!(actual.into_unconsumed_inputs().is_some());
        }
    }
    assert_eq!(port.invoke_call_count(), 0);
} // call_payment_refuses_fresh_plan_alignment_mismatches

/// Covers: RO-02@v2, LC-10@v2, BRANCH-CALL-FRESH-FUNDING-OR-EXPIRY-REFUSED@v2
/// Contract: call_payment refuses Lock requests with SponsoredSubsidy funding or expiry_window exceeding plan_params.max_lock_expiry_window_seconds, returning ValueRefusal Declaration(..) and recovering buyer_signed_intent by move.
/// Arrange: valid BuyerSelfFunded plan with max_lock_expiry_window_seconds 3600 paired with a SponsoredSubsidy Lock request and a 7200-second Lock request.
/// Act: invoke call_payment on both Lock payloads.
/// Assert: port invoke count stays 0, errors match exact SponsoredPaidAcquisitionRefused and ExpiryWindowExceedsMaximum PaymentError values, and both recover EvmEip712 unconsumed inputs.
#[test]
fn call_payment_refuses_fresh_lock_sponsored_funding_and_over_ceiling_expiry() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::Native);
    let params = build_payment_call_params(PaymentCallParamsOverrides::default());
    let sponsored_req = build_create_payment_lock_request(CreatePaymentLockRequestOverrides {
        funding_mode: Some(PaymentFundingMode::SponsoredSubsidy),
        ..CreatePaymentLockRequestOverrides::default()
    });
    let sponsored_lock_id = sponsored_req.lock_id;
    let long_window =
        build_published_lock_expiry_window(PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(1_700_000_000),
            expires_at_unix_seconds: Some(1_700_007_200),
        });
    let over_expiry_req = build_create_payment_lock_request(CreatePaymentLockRequestOverrides {
        expiry_window: Some(long_window),
        ..CreatePaymentLockRequestOverrides::default()
    });
    let over_expiry_lock_id = over_expiry_req.lock_id;

    // Act
    let sponsored_res = poll_ready(call_payment(
        &deps,
        params.clone(),
        build_payment_call_payload(PaymentCallPayloadOverrides {
            envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
                PaymentFreshInput::Lock(sponsored_req),
            ))),
            ..PaymentCallPayloadOverrides::default()
        }),
    ));
    let over_expiry_res = poll_ready(call_payment(
        &deps,
        params,
        build_payment_call_payload(PaymentCallPayloadOverrides {
            envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
                PaymentFreshInput::Lock(over_expiry_req),
            ))),
            ..PaymentCallPayloadOverrides::default()
        }),
    ));

    // Assert
    assert_eq!(port.invoke_call_count(), 0);
    assert!(matches!(sponsored_res, Ok(Err(_))));
    if let Ok(Err(actual)) = sponsored_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::ValueRefusal,
                PaymentIdentifier::Native,
                PaymentOperationKind::CreateLock,
                sponsored_lock_id,
                PaymentRefusalDetail::Declaration(
                    PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
                        funding_mode: PaymentFundingMode::SponsoredSubsidy,
                    }
                ),
                Some(SignedIntentFormDescriptor::EvmEip712),
            )
        );
        assert!(actual.into_unconsumed_inputs().is_some());
    }
    assert!(matches!(over_expiry_res, Ok(Err(_))));
    if let Ok(Err(actual)) = over_expiry_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::ValueRefusal,
                PaymentIdentifier::Native,
                PaymentOperationKind::CreateLock,
                over_expiry_lock_id,
                PaymentRefusalDetail::Declaration(
                    PaymentDeclarationError::ExpiryWindowExceedsMaximum {
                        duration_seconds: 7_200,
                        max_seconds: 3_600,
                    }
                ),
                Some(SignedIntentFormDescriptor::EvmEip712),
            )
        );
        assert!(actual.into_unconsumed_inputs().is_some());
    }
} // call_payment_refuses_fresh_lock_sponsored_funding_and_over_ceiling_expiry

/// Covers: LC-05@v2, LC-10@v2, BS28@v2, BRANCH-CALL-FRESH-SLOT-FORM-MISMATCH@v2
/// Contract: call_payment refuses every mismatched Fresh boundary slot (PaymentAsset, BuyerPrincipal, SellerPrincipal, Entitlement, DeliveryStatement, DeliveryProof, SignedIntent) in canonical PaymentReceiptSlot precedence order and recovers the unconsumed intent.
/// Arrange: single-slot mismatches for all seven slots plus a multi-slot mismatch combining BuyerPrincipal and SignedIntent on ReleaseOnDelivery.
/// Act: invoke call_payment across every mismatch case.
/// Assert: port invoke count stays 0, each case returns ValueRefusal ReceiptFormRefusal naming the exact canonical expected_slot, multi-slot mismatch reports BuyerPrincipal ahead of SignedIntent, and each recovers its moved SignedIntentProduct.
#[test]
fn call_payment_refuses_fresh_slot_form_mismatches_in_canonical_order() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::Native);
    let release_params = build_payment_call_params(PaymentCallParamsOverrides {
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
            ..PaymentPlanParamsOverrides::default()
        })),
        ..PaymentCallParamsOverrides::default()
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let pq_entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let wrong_statement =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint),
            view: None,
        });
    let wrong_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
        view: None,
    });
    let pq_intent = || {
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: None,
        })
    };

    let cases: Vec<(
        ReleasePaymentOnDeliveryRequestOverrides,
        PaymentReceiptSlot,
        SignedIntentFormDescriptor,
    )> = vec![
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                payment_asset_id: Some(distinct_native_asset()),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::PaymentAsset,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                buyer_principal: Some(pq_principal.clone()),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::BuyerPrincipal,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                seller_principal: Some(pq_principal.clone()),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::SellerPrincipal,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                entitlement_id: Some(pq_entitlement),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::Entitlement,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                delivery_statement: Some(wrong_statement),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::DeliveryStatement,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                delivery_proof: Some(wrong_proof),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::DeliveryProof,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                release_signed_intent: Some(pq_intent()),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::SignedIntent,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ),
        (
            ReleasePaymentOnDeliveryRequestOverrides {
                buyer_principal: Some(pq_principal),
                release_signed_intent: Some(pq_intent()),
                ..ReleasePaymentOnDeliveryRequestOverrides::default()
            },
            PaymentReceiptSlot::BuyerPrincipal,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ),
    ];

    // Act & Assert
    for (overrides, expected_slot, expected_intent_form) in cases {
        let req = build_release_payment_on_delivery_request(overrides);
        let lock_id = req.lock_id;
        let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
            envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
                PaymentFreshInput::Release(req),
            ))),
            ..PaymentCallPayloadOverrides::default()
        });
        let res = poll_ready(call_payment(&deps, release_params.clone(), payload));
        assert!(matches!(res, Ok(Err(_))));
        if let Ok(Err(actual)) = res {
            assert_eq!(
                actual,
                expected_refusal(
                    PaymentDisposition::ValueRefusal,
                    PaymentIdentifier::Native,
                    PaymentOperationKind::ReleaseOnDelivery,
                    lock_id,
                    PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
                    Some(expected_intent_form),
                )
            );
            let recovered = actual.into_unconsumed_inputs();
            assert_eq!(
                recovered.as_ref().map(|u| u.signed_intent_form()),
                Some(expected_intent_form)
            );
        }
    }
    assert_eq!(port.invoke_call_count(), 0);
} // call_payment_refuses_fresh_slot_form_mismatches_in_canonical_order
