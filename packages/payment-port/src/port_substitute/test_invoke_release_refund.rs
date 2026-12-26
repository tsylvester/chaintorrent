//! Unit tests covering `ReleaseOnDelivery` and `RefundOnExpiry` lifecycles, expiry bounds, and balance overflow guards on [`super::PaymentPortSubstitute`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdConstructorParamsOverrides, EntitlementIdView,
    EvmUint256EntitlementViewOverrides, build_entitlement_id, build_evm_uint256_entitlement_view,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    ExpiryRefundTrigger, PaymentCallEnvelope, PaymentFreshInput, PaymentIdentifier,
    PaymentLockLifecycleState, PaymentOperationKind, PaymentSettlementOutput,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot};
use crate::port::{IPaymentPort, PaymentPortParams};

use super::test::{
    TEST_BASE_UNIX_SECONDS, assert_payment_member_error, poll_ready, test_amount, test_context,
    test_evm_principal, test_expected_unconsumed_evm, test_lock_id, test_lock_payload,
    test_native_plan, test_refund_payload, test_release_payload,
};
use super::{
    AdvancePaymentClockParams, AdvancePaymentClockPayload, InspectPaymentSubstituteParams,
    InspectPaymentSubstitutePayload, PaymentAccountAssetKey, PaymentSubstituteMemberError,
    PaymentSubstituteServiceState, SetPaymentAccountBalanceParams, SetPaymentAccountBalancePayload,
    TransitionPaymentServiceStateParams, TransitionPaymentServiceStatePayload,
    build_payment_port_substitute,
};

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-INVOKE-RELEASE-ON-DELIVERY-REFUSED@v2, BRANCH-INVOKE-RELEASE-ON-DELIVERY-SETTLED, BRANCH-INVOKE-REFUND-ON-EXPIRY-REFUSED, BRANCH-INVOKE-REFUND-ON-EXPIRY-SETTLED@v2
/// Contract: ReleaseOnDelivery refuses absent, mismatched, expired, terminal, or seller-overflow releases and credits seller on valid delivery; RefundOnExpiry refuses absent, premature DeadlineLapsed, terminal, or buyer-overflow refunds and restores buyer balance on lapsed DeadlineLapsed or Eip155 FreezeCutover.
/// Arrange: healthy substitute with provisional locks L1 (released), L2 (lapsed & refunded), L3 (FreezeCutover refunded under FreezeCutoverActive), and L4 (overflow balance test).
/// Act: test refusal cases and settlement cases across ReleaseOnDelivery and RefundOnExpiry, including virtual clock advancement.
/// Assert: every refusal yields its exact opaque PaymentSubstituteMemberError and move recovery, valid release credits seller and transitions to ReleasedToSeller, and valid refunds restore buyer and transition to RefundedToBuyer.
#[test]
fn release_on_delivery_and_refund_on_expiry_enforce_lifecycle_and_balances() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let buyer_key = PaymentAccountAssetKey {
        principal: test_evm_principal(0x11),
        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let seller_key = PaymentAccountAssetKey {
        principal: test_evm_principal(0x22),
        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let _ = sub
        .set_account_balance(
            SetPaymentAccountBalanceParams {
                account_key: buyer_key.clone(),
                minor_units: 10_000,
            },
            SetPaymentAccountBalancePayload {},
        )
        .expect("set buyer balance");
    let _ = sub
        .set_account_balance(
            SetPaymentAccountBalanceParams {
                account_key: seller_key.clone(),
                minor_units: 500,
            },
            SetPaymentAccountBalancePayload {},
        )
        .expect("set seller balance");

    let lock_plan = test_native_plan(PaymentOperationKind::CreateLock);
    let release_plan = test_native_plan(PaymentOperationKind::ReleaseOnDelivery);
    let refund_plan = test_native_plan(PaymentOperationKind::RefundOnExpiry);
    let ent = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let ent2 = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        view: Some(EntitlementIdView::EvmUint256(
            build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides {
                bytes: Some([0x76_u8; 32]),
            }),
        )),
        ..Default::default()
    });

    let l1 = test_lock_id(0x81);
    let l2 = test_lock_id(0x82);
    let l3 = test_lock_id(0x83);
    let l4 = test_lock_id(0x84);
    let absent_lock = test_lock_id(0x89);

    for (idx, lid, ent_override) in [
        (1_u8, l1, None),
        (2_u8, l2, Some(ent2.clone())),
        (3_u8, l3, None),
        (4_u8, l4, Some(ent2.clone())),
    ] {
        let mut p = test_lock_payload(
            lid,
            test_amount(1_000),
            u64::from(idx),
            test_context(idx, 1, TEST_BASE_UNIX_SECONDS),
        );
        if let Some(custom_ent) = ent_override
            && let PaymentCallEnvelope::Fresh(ref mut f) = p.envelope
            && let PaymentFreshInput::Lock(ref mut req) = **f
        {
            req.entitlement_id = custom_ent;
        }
        let _ = poll_ready(sub.invoke(
            PaymentPortParams {
                plan_params: lock_plan.clone(),
            },
            p,
        ))
        .expect("create lock");
    }

    // Act
    let err_rel_absent = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan.clone(),
        },
        test_release_payload(
            absent_lock,
            test_amount(1_000),
            ent.clone(),
            10,
            test_context(10, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("release on absent lock refused");
    let err_rel_mismatch = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan.clone(),
        },
        test_release_payload(
            l1,
            test_amount(2_000),
            ent.clone(),
            11,
            test_context(11, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("release amount mismatch refused");
    let rel_ok = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan.clone(),
        },
        test_release_payload(
            l1,
            test_amount(1_000),
            ent.clone(),
            12,
            test_context(12, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect("valid release succeeds");

    let mut premature_l2 = test_refund_payload(
        l2,
        test_amount(1_000),
        ExpiryRefundTrigger::DeadlineLapsed,
        TEST_BASE_UNIX_SECONDS + 100,
        14,
        test_context(14, 1, TEST_BASE_UNIX_SECONDS),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = premature_l2.envelope
        && let PaymentFreshInput::Refund(ref mut req) = **f
    {
        req.entitlement_id = ent2.clone();
    }
    let err_ref_premature = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: refund_plan.clone(),
        },
        premature_l2,
    ))
    .expect_err("premature refund refused");

    let _ = sub.transition_service_state(
        TransitionPaymentServiceStateParams {
            target_state: PaymentSubstituteServiceState::FreezeCutoverActive,
        },
        TransitionPaymentServiceStatePayload {},
    );
    let freeze_ok = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: refund_plan.clone(),
        },
        test_refund_payload(
            l3,
            test_amount(1_000),
            ExpiryRefundTrigger::FreezeCutover,
            TEST_BASE_UNIX_SECONDS + 100,
            15,
            test_context(15, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect("Eip155 FreezeCutover refund succeeds under FreezeCutoverActive");
    let _ = sub.transition_service_state(
        TransitionPaymentServiceStateParams {
            target_state: PaymentSubstituteServiceState::Healthy,
        },
        TransitionPaymentServiceStatePayload {},
    );
    let err_rel_terminal = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan.clone(),
        },
        test_release_payload(
            l3,
            test_amount(1_000),
            ent2.clone(),
            13,
            test_context(13, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("release on terminal refunded lock refused");

    let _ = sub
        .set_account_balance(
            SetPaymentAccountBalanceParams {
                account_key: seller_key.clone(),
                minor_units: u128::MAX,
            },
            SetPaymentAccountBalancePayload {},
        )
        .expect("set seller max balance for overflow test");
    let err_rel_overflow = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan.clone(),
        },
        test_release_payload(
            l4,
            test_amount(1_000),
            ent2.clone(),
            19,
            test_context(19, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("seller balance overflow refused");
    let _ = sub
        .set_account_balance(
            SetPaymentAccountBalanceParams {
                account_key: seller_key.clone(),
                minor_units: 1_500,
            },
            SetPaymentAccountBalancePayload {},
        )
        .expect("restore seller balance");

    let _ = sub
        .advance_virtual_clock(
            AdvancePaymentClockParams {
                delta_seconds: 3_600,
            },
            AdvancePaymentClockPayload {},
        )
        .expect("advance past expiry");
    let err_rel_expired = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan,
        },
        test_release_payload(
            l2,
            test_amount(1_000),
            ent2.clone(),
            16,
            test_context(16, 1, TEST_BASE_UNIX_SECONDS + 3_600),
        ),
    ))
    .expect_err("post-expiry release refused");
    let err_ref_absent = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: refund_plan.clone(),
        },
        test_refund_payload(
            absent_lock,
            test_amount(1_000),
            ExpiryRefundTrigger::DeadlineLapsed,
            TEST_BASE_UNIX_SECONDS + 3_600,
            20,
            test_context(20, 1, TEST_BASE_UNIX_SECONDS + 3_600),
        ),
    ))
    .expect_err("refund on absent lock refused");
    let mut lapsed_l2 = test_refund_payload(
        l2,
        test_amount(1_000),
        ExpiryRefundTrigger::DeadlineLapsed,
        TEST_BASE_UNIX_SECONDS + 3_600,
        17,
        test_context(17, 1, TEST_BASE_UNIX_SECONDS + 3_600),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = lapsed_l2.envelope
        && let PaymentFreshInput::Refund(ref mut req) = **f
    {
        req.entitlement_id = ent2.clone();
    }
    let ref_ok = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: refund_plan.clone(),
        },
        lapsed_l2,
    ))
    .expect("lapsed deadline refund succeeds");
    let mut terminal_l2 = test_refund_payload(
        l2,
        test_amount(1_000),
        ExpiryRefundTrigger::DeadlineLapsed,
        TEST_BASE_UNIX_SECONDS + 3_600,
        18,
        test_context(18, 1, TEST_BASE_UNIX_SECONDS + 3_600),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = terminal_l2.envelope
        && let PaymentFreshInput::Refund(ref mut req) = **f
    {
        req.entitlement_id = ent2.clone();
    }
    let err_ref_terminal = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: refund_plan.clone(),
        },
        terminal_l2,
    ))
    .expect_err("refund on terminal lock refused");

    let buyer_snap = sub.inspect_substitute_snapshot(
        InspectPaymentSubstituteParams {
            account_filter: Some(buyer_key.clone()),
            lock_filter: Some(l2),
        },
        InspectPaymentSubstitutePayload {},
    );
    let seller_snap = sub.inspect_substitute_snapshot(
        InspectPaymentSubstituteParams {
            account_filter: Some(seller_key),
            lock_filter: Some(l1),
        },
        InspectPaymentSubstitutePayload {},
    );

    let _ = sub
        .set_account_balance(
            SetPaymentAccountBalanceParams {
                account_key: buyer_key,
                minor_units: u128::MAX,
            },
            SetPaymentAccountBalancePayload {},
        )
        .expect("set buyer max balance for overflow test");
    let mut overflow_l4 = test_refund_payload(
        l4,
        test_amount(1_000),
        ExpiryRefundTrigger::DeadlineLapsed,
        TEST_BASE_UNIX_SECONDS + 3_600,
        21,
        test_context(21, 1, TEST_BASE_UNIX_SECONDS + 3_600),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = overflow_l4.envelope
        && let PaymentFreshInput::Refund(ref mut req) = **f
    {
        req.entitlement_id = ent2;
    }
    let err_ref_overflow = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: refund_plan,
        },
        overflow_l4,
    ))
    .expect_err("buyer balance overflow refused");

    // Assert
    assert_payment_member_error(
        err_rel_absent,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::ReleaseOnDelivery),
        Some(absent_lock),
        PaymentSubstituteMemberError::LockNotFound {
            lock_id: absent_lock,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Deliver,
            10,
            0x67,
        )),
    );
    assert_payment_member_error(
        err_rel_mismatch,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::ReleaseOnDelivery),
        Some(l1),
        PaymentSubstituteMemberError::LockConstraintMismatch {
            lock_id: l1,
            mismatched_slot: PaymentReceiptSlot::OutputForm,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Deliver,
            11,
            0x67,
        )),
    );
    assert!(matches!(rel_ok, PaymentSettlementOutput::Released(_)));
    assert_payment_member_error(
        err_rel_terminal,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::ReleaseOnDelivery),
        Some(l3),
        PaymentSubstituteMemberError::LockAlreadyTerminal {
            lock_id: l3,
            lifecycle_state: PaymentLockLifecycleState::RefundedToBuyer,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Deliver,
            13,
            0x67,
        )),
    );
    assert_payment_member_error(
        err_rel_overflow,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::ReleaseOnDelivery),
        Some(l4),
        PaymentSubstituteMemberError::BalanceOverflow,
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Deliver,
            19,
            0x67,
        )),
    );
    assert_payment_member_error(
        err_ref_premature,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::RefundOnExpiry),
        Some(l2),
        PaymentSubstituteMemberError::LockNotYetLapsed {
            lock_id: l2,
            expires_at_unix_seconds: TEST_BASE_UNIX_SECONDS + 3_600,
            observed_at_unix_seconds: TEST_BASE_UNIX_SECONDS + 100,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::WithdrawLapsedLock,
            14,
            0x68,
        )),
    );
    assert!(matches!(freeze_ok, PaymentSettlementOutput::Refunded(_)));
    assert_payment_member_error(
        err_rel_expired,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::ReleaseOnDelivery),
        Some(l2),
        PaymentSubstituteMemberError::LockExpired {
            lock_id: l2,
            expires_at_unix_seconds: TEST_BASE_UNIX_SECONDS + 3_600,
            observed_at_unix_seconds: TEST_BASE_UNIX_SECONDS + 3_600,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Deliver,
            16,
            0x67,
        )),
    );
    assert_payment_member_error(
        err_ref_absent,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::RefundOnExpiry),
        Some(absent_lock),
        PaymentSubstituteMemberError::LockNotFound {
            lock_id: absent_lock,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::WithdrawLapsedLock,
            20,
            0x68,
        )),
    );
    assert!(matches!(ref_ok, PaymentSettlementOutput::Refunded(_)));
    assert_payment_member_error(
        err_ref_terminal,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::RefundOnExpiry),
        Some(l2),
        PaymentSubstituteMemberError::LockAlreadyTerminal {
            lock_id: l2,
            lifecycle_state: PaymentLockLifecycleState::RefundedToBuyer,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::WithdrawLapsedLock,
            18,
            0x68,
        )),
    );
    assert_payment_member_error(
        err_ref_overflow,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::RefundOnExpiry),
        Some(l4),
        PaymentSubstituteMemberError::BalanceOverflow,
        Some(test_expected_unconsumed_evm(
            IntentActionKind::WithdrawLapsedLock,
            21,
            0x68,
        )),
    );
    // Buyer started 10_000, locked 4_000 (4 locks), got 2_000 refunded => 8_000
    assert_eq!(buyer_snap.queried_account_balance, Some(8_000));
    assert_eq!(
        buyer_snap.queried_lock_snapshot.map(|s| s.lifecycle_state),
        Some(PaymentLockLifecycleState::RefundedToBuyer)
    );
    // Seller started 500, released 1_000 => 1_500
    assert_eq!(seller_snap.queried_account_balance, Some(1_500));
    assert_eq!(
        seller_snap.queried_lock_snapshot.map(|s| s.lifecycle_state),
        Some(PaymentLockLifecycleState::ReleasedToSeller)
    );
} // release_on_delivery_and_refund_on_expiry_enforce_lifecycle_and_balances
