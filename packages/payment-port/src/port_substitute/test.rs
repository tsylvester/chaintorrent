//! Shared test helpers and closed-set ordering and spelling/wire-code admission unit tests for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, build_execution_stage_idempotency_key, build_fencing_token,
    build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::delivery_statements::{
    ChainedSchnorrMintStatementViewOverrides, DeliveryProofFormDescriptor,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementView,
    RelatedDeliveryStatementProofPairOverrides, build_chained_schnorr_mint_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_related_delivery_statement_proof_pair,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides,
    DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    EvmBytes20PrincipalViewOverrides, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, IntervalIndexViewOverrides, PaymentAssetId,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
    build_caip19_payment_asset_view, build_deployment_id, build_entitlement_id,
    build_evm_bytes20_principal_view, build_interval_index, build_interval_index_view,
    build_payment_asset_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides,
    EvmSignedIntentViewOverrides, IntentActionKind, IntentNonceConstructorParamsOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentView, build_eip155_caip2_chain_id, build_evm_signed_intent_view,
    build_intent_nonce, build_signed_intent_product,
};

use crate::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides, CreatePaymentLockRequest,
    ExpiryRefundTrigger, PAYMENT_LOCK_ID_BYTES, PaymentCallEnvelope, PaymentCallPayload,
    PaymentExecutionContext, PaymentFreshInput, PaymentFundingMode, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentLockId, PaymentLockIdConstructorParamsOverrides,
    PaymentOperationKind, PaymentPlanParams, PaymentPlanParamsOverrides,
    PublishedLockExpiryWindowConstructorParamsOverrides, RefundPaymentOnExpiryRequest,
    ReleasePaymentOnDeliveryRequest, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParamsOverrides, build_checked_payment_amount,
    build_payment_lock_id, build_payment_plan_params, build_published_lock_expiry_window,
    build_unconsumed_payment_inputs,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentRefusalDetail,
    PaymentRefusalErrorParams,
};

use super::{
    PaymentAccountAssetKey, PaymentPortContractCheck, PaymentSubstituteDomain,
    PaymentSubstituteServiceState, PaymentSubstituteSetupError,
};

pub(super) const TEST_BASE_UNIX_SECONDS: u64 = 1_700_000_000_u64;
pub(super) const TEST_BASE_ISSUED_MILLIS: u64 = 1_700_000_000_000_u64;

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("port_substitute test future unexpectedly returned Pending"),
    }
}

pub(super) fn test_evm_principal(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([fill; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

pub(super) fn test_lock_id(fill: u8) -> PaymentLockId {
    build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
        bytes: Some([fill; PAYMENT_LOCK_ID_BYTES]),
    })
}

pub(super) fn test_native_asset(fill: u8) -> PaymentAssetId {
    build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: Some(PaymentAssetIdView::Caip19Native(
            build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                asset_kind: Some(PaymentAssetKindIdentifier::Native),
                asset_id: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
            }),
        )),
    })
}

pub(super) fn test_amount(minor_units: u128) -> CheckedPaymentAmount {
    build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(minor_units),
    })
}

pub(super) fn test_context(
    seed: u8,
    fencing_seq: u64,
    observed_at_unix_seconds: u64,
) -> PaymentExecutionContext {
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([seed; 32]),
            stage_identity_digest: Some([seed.wrapping_add(1).max(1); 64]),
            issued_at_unix_millis: Some(TEST_BASE_ISSUED_MILLIS.saturating_add(u64::from(seed))),
        },
    );
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(fencing_seq),
    });
    let fingerprint = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([seed.wrapping_add(2).max(1); KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    PaymentExecutionContext {
        idempotency_key: key,
        fencing_token: token,
        input_fingerprint: fingerprint,
        observed_at_unix_seconds,
    }
}

pub(super) fn test_evm_signed_intent(
    action_kind: IntentActionKind,
    nonce_counter: u64,
    sig_fill: u8,
) -> SignedIntentProduct {
    let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(nonce_counter),
        ..Default::default()
    });
    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                chain_id: Some(8_453),
                action_kind: Some(action_kind),
                intent_nonce: Some(nonce),
                signature_bytes: Some(vec![sig_fill; 65]),
                ..Default::default()
            },
        ))),
    })
}

pub(super) fn test_native_plan(operation_kind: PaymentOperationKind) -> PaymentPlanParams {
    build_payment_plan_params(PaymentPlanParamsOverrides {
        member_id: Some(PaymentIdentifier::Native),
        operation_kind: Some(operation_kind),
        chain_id: Some(
            build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
                chain_id: Some(8_453),
            })
            .into_caip2_chain_id(),
        ),
        payment_asset_id: Some(test_native_asset(0x71)),
        minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
        max_lock_expiry_window_seconds: Some(3_600),
        call_deadline_millis: Some(5_000),
        outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
        ..Default::default()
    })
}

pub(super) fn test_lock_payload(
    lock_id: PaymentLockId,
    amount: CheckedPaymentAmount,
    nonce_counter: u64,
    context: PaymentExecutionContext,
) -> PaymentCallPayload {
    PaymentCallPayload {
        context,
        envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Lock(
            CreatePaymentLockRequest {
                input_form: PaymentInputFormDescriptor::LockCreation {
                    payment_identifier: PaymentIdentifier::Native,
                    chain_namespace: Caip2ChainNamespace::Eip155,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                    payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                    signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                    minimum_settlement_tier: SettlementTierIdentifier::Soft,
                },
                lock_id,
                payment_asset_id: test_native_asset(0x71),
                amount,
                funding_mode: PaymentFundingMode::BuyerSelfFunded,
                buyer_principal: test_evm_principal(0x11),
                seller_principal: test_evm_principal(0x22),
                entitlement_id: build_entitlement_id(
                    EntitlementIdConstructorParamsOverrides::default(),
                ),
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
                expiry_window: build_published_lock_expiry_window(
                    PublishedLockExpiryWindowConstructorParamsOverrides {
                        created_at_unix_seconds: Some(TEST_BASE_UNIX_SECONDS),
                        expires_at_unix_seconds: Some(TEST_BASE_UNIX_SECONDS + 3_600),
                    },
                ),
                buyer_signed_intent: test_evm_signed_intent(
                    IntentActionKind::Lock,
                    nonce_counter,
                    0x66,
                ),
            },
        ))),
    }
}

pub(super) fn test_release_payload(
    lock_id: PaymentLockId,
    amount: CheckedPaymentAmount,
    entitlement_id: EntitlementId,
    nonce_counter: u64,
    context: PaymentExecutionContext,
) -> PaymentCallPayload {
    let buyer = test_evm_principal(0x11);
    let seller = test_evm_principal(0x22);
    let contract = test_evm_principal(0x31);
    let old_iv = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(0),
        })),
    });
    let new_iv = old_iv.clone();
    let stmt_form = DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint;
    let common = build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
        purpose: Some(protocol_products::delivery_statements::DeliveryPurpose::Mint),
        chain_id: Some(8_453),
        entitlement_contract: Some(contract),
        source_entitlement: Some(entitlement_id.clone()),
        target_entitlement: Some(entitlement_id.clone()),
        old_interval: Some(old_iv.clone()),
        new_interval: Some(new_iv.clone()),
        author_principal: Some(seller.clone()),
        recipient_principal: Some(buyer.clone()),
        ..Default::default()
    });
    let stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(stmt_form),
        view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
            build_chained_schnorr_mint_statement_view(ChainedSchnorrMintStatementViewOverrides {
                verifier_form: Some(stmt_form.verifier_form()),
                credential_form: Some(stmt_form.credential_form()),
                common: Some(common),
                ..Default::default()
            }),
        )),
    });
    let pair =
        build_related_delivery_statement_proof_pair(RelatedDeliveryStatementProofPairOverrides {
            statement: Some(stmt),
            proof: None,
        });
    PaymentCallPayload {
        context,
        envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Release(
            ReleasePaymentOnDeliveryRequest {
                input_form: PaymentInputFormDescriptor::DeliveryRelease {
                    payment_identifier: PaymentIdentifier::Native,
                    chain_namespace: Caip2ChainNamespace::Eip155,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                    payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                    signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                    delivery_statement_form: stmt_form,
                    delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
                    minimum_settlement_tier: SettlementTierIdentifier::Soft,
                },
                lock_id,
                payment_asset_id: test_native_asset(0x71),
                amount,
                buyer_principal: buyer,
                seller_principal: seller,
                entitlement_id,
                old_interval: old_iv,
                new_interval: new_iv,
                delivery_statement: pair.statement,
                delivery_proof: pair.proof,
                release_signed_intent: test_evm_signed_intent(
                    IntentActionKind::Deliver,
                    nonce_counter,
                    0x67,
                ),
            },
        ))),
    }
}

pub(super) fn test_refund_payload(
    lock_id: PaymentLockId,
    amount: CheckedPaymentAmount,
    trigger: ExpiryRefundTrigger,
    observed_at_unix_seconds: u64,
    nonce_counter: u64,
    context: PaymentExecutionContext,
) -> PaymentCallPayload {
    PaymentCallPayload {
        context,
        envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Refund(
            RefundPaymentOnExpiryRequest {
                input_form: PaymentInputFormDescriptor::ExpiryRefund {
                    payment_identifier: PaymentIdentifier::Native,
                    chain_namespace: Caip2ChainNamespace::Eip155,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                    payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                    signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                    refund_trigger: trigger,
                    minimum_settlement_tier: SettlementTierIdentifier::Soft,
                },
                lock_id,
                payment_asset_id: test_native_asset(0x71),
                amount,
                buyer_principal: test_evm_principal(0x11),
                seller_principal: test_evm_principal(0x22),
                entitlement_id: build_entitlement_id(
                    EntitlementIdConstructorParamsOverrides::default(),
                ),
                refund_trigger: trigger,
                observed_at_unix_seconds,
                refund_signed_intent: test_evm_signed_intent(
                    IntentActionKind::WithdrawLapsedLock,
                    nonce_counter,
                    0x68,
                ),
            },
        ))),
    }
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: PaymentSubstituteDomain, PaymentSubstituteServiceState, and PaymentPortContractCheck maintain strictly ascending ALL/Ord/wire_code order, total snake-case spellings, TryFrom<&str>/TryFrom<u8> round-trips, and fail-closed unknown-name and 0/out-of-range wire-code refusals alongside deterministic PaymentAccountAssetKey ordering.
/// Arrange: ALL slices of all three closed identifiers, reversed sets, distinct PaymentAccountAssetKey values, unknown names, and 0/out-of-range wire codes.
/// Act: compare BTreeSet ordering with ALL, check wire codes and spellings, round-trip every variant through try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and probe invalid inputs.
/// Assert: every BTreeSet matches ALL, wire codes are 1..=N, every known name and code round-trips, every invalid input returns the exact domain-tagged setup error, and PaymentAccountAssetKey orders by (principal, asset_key).
#[test]
fn closed_set_identifiers_and_account_keys_enforce_canonical_order_and_admission() {
    // Arrange
    let domains = PaymentSubstituteDomain::ALL;
    let states = PaymentSubstituteServiceState::ALL;
    let checks = PaymentPortContractCheck::ALL;
    let k1 = PaymentAccountAssetKey {
        principal: test_evm_principal(0x10),
        asset_key: [0x71; BYTES64_IDENTIFIER_BYTES],
    };
    let k2 = PaymentAccountAssetKey {
        principal: test_evm_principal(0x10),
        asset_key: [0x72; BYTES64_IDENTIFIER_BYTES],
    };
    let k3 = PaymentAccountAssetKey {
        principal: test_evm_principal(0x20),
        asset_key: [0x71; BYTES64_IDENTIFIER_BYTES],
    };

    // Act
    let domain_set: Vec<_> = BTreeSet::from(domains).into_iter().collect();
    let state_set: Vec<_> = BTreeSet::from(states).into_iter().collect();
    let check_set: Vec<_> = BTreeSet::from(checks).into_iter().collect();

    // Assert
    assert_eq!(domain_set.as_slice(), &domains);
    assert_eq!(state_set.as_slice(), &states);
    assert_eq!(check_set.as_slice(), &checks);
    assert!(k1 < k2 && k2 < k3);

    for (idx, item) in domains.iter().copied().enumerate() {
        let code = u8::try_from(idx + 1).expect("domain wire code fits u8");
        assert_eq!(item.wire_code(), code);
        assert_eq!(
            PaymentSubstituteDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(PaymentSubstituteDomain::try_from(item.name()), Ok(item));
        assert_eq!(PaymentSubstituteDomain::try_from_wire_code(code), Ok(item));
        assert_eq!(PaymentSubstituteDomain::try_from(code), Ok(item));
    }
    for (idx, item) in states.iter().copied().enumerate() {
        let code = u8::try_from(idx + 1).expect("state wire code fits u8");
        assert_eq!(item.wire_code(), code);
        assert_eq!(
            PaymentSubstituteServiceState::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            PaymentSubstituteServiceState::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            PaymentSubstituteServiceState::try_from_wire_code(code),
            Ok(item)
        );
        assert_eq!(PaymentSubstituteServiceState::try_from(code), Ok(item));
    }
    for (idx, item) in checks.iter().copied().enumerate() {
        let code = u8::try_from(idx + 1).expect("check wire code fits u8");
        assert_eq!(item.wire_code(), code);
        assert_eq!(
            PaymentPortContractCheck::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(PaymentPortContractCheck::try_from(item.name()), Ok(item));
        assert_eq!(PaymentPortContractCheck::try_from_wire_code(code), Ok(item));
        assert_eq!(PaymentPortContractCheck::try_from(code), Ok(item));
    }

    assert_eq!(
        PaymentSubstituteDomain::try_from_name("bad"),
        Err(PaymentSubstituteSetupError::UnknownIdentifierName {
            domain: PaymentSubstituteDomain::Domain,
            unrecognized_name: "bad".to_owned(),
        })
    );
    assert_eq!(
        PaymentSubstituteServiceState::try_from_name("bad"),
        Err(PaymentSubstituteSetupError::UnknownIdentifierName {
            domain: PaymentSubstituteDomain::ServiceState,
            unrecognized_name: "bad".to_owned(),
        })
    );
    assert_eq!(
        PaymentPortContractCheck::try_from_name("bad"),
        Err(PaymentSubstituteSetupError::UnknownIdentifierName {
            domain: PaymentSubstituteDomain::ContractCheck,
            unrecognized_name: "bad".to_owned(),
        })
    );
    assert_eq!(
        PaymentSubstituteDomain::try_from_wire_code(0),
        Err(PaymentSubstituteSetupError::UnknownWireCode {
            domain: PaymentSubstituteDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        PaymentSubstituteServiceState::try_from_wire_code(99),
        Err(PaymentSubstituteSetupError::UnknownWireCode {
            domain: PaymentSubstituteDomain::ServiceState,
            wire_code: 99,
        })
    );
    assert_eq!(
        PaymentPortContractCheck::try_from_wire_code(0),
        Err(PaymentSubstituteSetupError::UnknownWireCode {
            domain: PaymentSubstituteDomain::ContractCheck,
            wire_code: 0,
        })
    );
} // closed_set_identifiers_and_account_keys_enforce_canonical_order_and_admission

pub(super) fn test_balances_map(
    entries: impl IntoIterator<Item = (PaymentAccountAssetKey, u128)>,
) -> BTreeMap<PaymentAccountAssetKey, u128> {
    entries.into_iter().collect()
}

pub(super) fn test_expected_unconsumed_evm(
    action_kind: IntentActionKind,
    nonce_counter: u64,
    sig_fill: u8,
) -> UnconsumedPaymentInputs {
    build_unconsumed_payment_inputs(UnconsumedPaymentInputsConstructorParamsOverrides {
        signed_intent: Some(test_evm_signed_intent(action_kind, nonce_counter, sig_fill)),
    })
}

pub(super) fn assert_payment_refusal_error(
    err: PaymentError,
    disposition: PaymentDisposition,
    member_id: Option<PaymentIdentifier>,
    operation_kind: Option<PaymentOperationKind>,
    lock_id: Option<PaymentLockId>,
    detail: PaymentRefusalDetail,
    expected_unconsumed: Option<UnconsumedPaymentInputs>,
) {
    let expected_outer = PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
        disposition,
        member_id,
        operation_kind,
        lock_id,
        detail,
        unconsumed_inputs: expected_unconsumed
            .as_ref()
            .map(|_| test_expected_unconsumed_evm(IntentActionKind::Lock, 1, 0x01)),
    })
    .expect("expected refusal PaymentError parameters satisfy invariants");
    assert_eq!(err, expected_outer);
    assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
}

pub(super) fn assert_payment_member_error<E>(
    err: PaymentError,
    disposition: PaymentDisposition,
    member_id: Option<PaymentIdentifier>,
    operation_kind: Option<PaymentOperationKind>,
    lock_id: Option<PaymentLockId>,
    expected_member_err: E,
    expected_unconsumed: Option<UnconsumedPaymentInputs>,
) where
    E: std::error::Error + PartialEq + std::fmt::Debug + Send + Sync + Clone + 'static,
{
    let expected_outer = PaymentError::try_from_member_source(PaymentMemberErrorParams {
        disposition,
        member_id,
        operation_kind,
        lock_id,
        source: Box::new(expected_member_err.clone()),
        unconsumed_inputs: expected_unconsumed
            .as_ref()
            .map(|_| test_expected_unconsumed_evm(IntentActionKind::Lock, 1, 0x01)),
    })
    .expect("expected member PaymentError parameters satisfy invariants");
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source::<E>(),
        Some(&expected_member_err)
    );
    assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
}
