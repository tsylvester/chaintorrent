//! Unit tests covering `CreateLock` and `inspect_lock_status` lifecycles on [`super::PaymentPortSubstitute`].

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    PaymentDeclarationError, PaymentIdentifier, PaymentLockLifecycleState, PaymentLockStatusQuery,
    PaymentOperationKind, PaymentSettlementOutput,
};
use crate::error::{PaymentDisposition, PaymentRefusalDetail};
use crate::port::{IPaymentPort, PaymentPortParams};

use super::test::{
    TEST_BASE_UNIX_SECONDS, assert_payment_member_error, assert_payment_refusal_error, poll_ready,
    test_amount, test_context, test_evm_principal, test_expected_unconsumed_evm, test_lock_id,
    test_lock_payload, test_native_plan,
};
use super::{
    InspectPaymentSubstituteParams, InspectPaymentSubstitutePayload, PaymentAccountAssetKey,
    PaymentSubstituteMemberError, PaymentSubstituteServiceState, SetPaymentAccountBalanceParams,
    SetPaymentAccountBalancePayload, TransitionPaymentServiceStateParams,
    TransitionPaymentServiceStatePayload, build_payment_port_substitute,
};

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-INVOKE-CREATE-LOCK-REFUSED-OR-INSUFFICIENT-BALANCE, BRANCH-INVOKE-CREATE-LOCK-SETTLED, BRANCH-INSPECT-LOCK-ABSENT, BRANCH-INSPECT-LOCK-PRESENT, BRANCH-INSPECT-LOCK-INVALID-OR-UNAVAILABLE
/// Contract: CreateLock refuses insufficient buyer balance and duplicate lock IDs with ValueRefusal and move recovery, settles valid locks debiting buyer balance (or returning SettledPostEffectFailure on NotificationDropped), and inspect_lock_status reports Absent, Present, and Invalid/Unavailable accurately.
/// Arrange: healthy substitute with buyer balance 2_500, target locks L1 and L2.
/// Act: inspect Absent L1, attempt unfunded CreateLock (5_000), settle valid CreateLock L1 (2_000), attempt duplicate L1, inspect Present L1, test NotificationDropped on L2, and test inspect_lock_status under zero timestamp and BackendOffline.
/// Assert: unfunded and duplicate locks fail with ValueRefusal + recovery, valid lock debits buyer to 500, NotificationDropped still persists L2 while returning SettledPostEffectFailure without unconsumed inputs, and inspect_lock_status matches every snapshot/error rule.
#[test]
fn create_lock_and_inspect_lock_status_enforce_funding_uniqueness_and_notification_drop() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let buyer_key = PaymentAccountAssetKey {
        principal: test_evm_principal(0x11),
        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let _ = sub
        .set_account_balance(
            SetPaymentAccountBalanceParams {
                account_key: buyer_key.clone(),
                minor_units: 2_500,
            },
            SetPaymentAccountBalancePayload {},
        )
        .expect("set balance");
    let plan = test_native_plan(PaymentOperationKind::CreateLock);
    let lock1 = test_lock_id(0x71);
    let lock2 = test_lock_id(0x72);

    // Act
    let absent = poll_ready(sub.inspect_lock_status(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        PaymentLockStatusQuery {
            lock_id: lock1,
            observed_at_unix_seconds: TEST_BASE_UNIX_SECONDS,
        },
    ))
    .expect("absent inspect succeeds");
    let err_unfunded = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        test_lock_payload(
            lock1,
            test_amount(5_000),
            1,
            test_context(1, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("unfunded lock refused");
    let settled_lock = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        test_lock_payload(
            lock1,
            test_amount(2_000),
            2,
            test_context(2, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect("funded lock succeeds");
    let buyer_after_lock1 = sub.inspect_substitute_snapshot(
        InspectPaymentSubstituteParams {
            account_filter: Some(buyer_key.clone()),
            lock_filter: None,
        },
        InspectPaymentSubstitutePayload {},
    );
    let err_dup = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        test_lock_payload(
            lock1,
            test_amount(100),
            3,
            test_context(3, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("duplicate lock refused");
    let present = poll_ready(sub.inspect_lock_status(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        PaymentLockStatusQuery {
            lock_id: lock1,
            observed_at_unix_seconds: TEST_BASE_UNIX_SECONDS,
        },
    ))
    .expect("present inspect succeeds");

    let _ = sub.transition_service_state(
        TransitionPaymentServiceStateParams {
            target_state: PaymentSubstituteServiceState::NotificationDropped,
        },
        TransitionPaymentServiceStatePayload {},
    );
    let err_dropped = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        test_lock_payload(
            lock2,
            test_amount(500),
            4,
            test_context(4, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("notification dropped returns SettledPostEffectFailure");
    let present2 = poll_ready(sub.inspect_lock_status(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        PaymentLockStatusQuery {
            lock_id: lock2,
            observed_at_unix_seconds: TEST_BASE_UNIX_SECONDS,
        },
    ))
    .expect("lock2 is persisted despite notification drop");

    let buyer_after_lock2 = sub.inspect_substitute_snapshot(
        InspectPaymentSubstituteParams {
            account_filter: Some(buyer_key),
            lock_filter: None,
        },
        InspectPaymentSubstitutePayload {},
    );
    let err_inspect_zero = poll_ready(sub.inspect_lock_status(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        PaymentLockStatusQuery {
            lock_id: lock1,
            observed_at_unix_seconds: 0,
        },
    ))
    .expect_err("zero timestamp inspect refused");
    let _ = sub.transition_service_state(
        TransitionPaymentServiceStateParams {
            target_state: PaymentSubstituteServiceState::BackendOffline,
        },
        TransitionPaymentServiceStatePayload {},
    );
    let err_inspect_offline = poll_ready(sub.inspect_lock_status(
        PaymentPortParams { plan_params: plan },
        PaymentLockStatusQuery {
            lock_id: lock1,
            observed_at_unix_seconds: TEST_BASE_UNIX_SECONDS,
        },
    ))
    .expect_err("offline inspect refused");

    // Assert
    assert_eq!(absent.lifecycle_state, PaymentLockLifecycleState::Absent);
    assert!(absent.payment_asset_id.is_none());
    assert_payment_member_error(
        err_unfunded,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(lock1),
        PaymentSubstituteMemberError::InsufficientBuyerBalance {
            available_minor_units: 2_500,
            required_minor_units: 5_000,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Lock,
            1,
            0x66,
        )),
    );
    assert!(matches!(settled_lock, PaymentSettlementOutput::Locked(_)));
    assert_eq!(buyer_after_lock1.queried_account_balance, Some(500));
    assert_payment_member_error(
        err_dup,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(lock1),
        PaymentSubstituteMemberError::LockAlreadyExists { lock_id: lock1 },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Lock,
            3,
            0x66,
        )),
    );
    assert_eq!(
        present.lifecycle_state,
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert_eq!(present.amount, Some(test_amount(2_000)));
    assert_payment_member_error(
        err_dropped,
        PaymentDisposition::SettledPostEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(lock2),
        PaymentSubstituteMemberError::PostSettlementNotificationLost {
            operation_kind: PaymentOperationKind::CreateLock,
        },
        None,
    );
    assert_eq!(
        present2.lifecycle_state,
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert_eq!(buyer_after_lock2.queried_account_balance, Some(0));
    assert_payment_refusal_error(
        err_inspect_zero,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(lock1),
        PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroExpiryTimestamp),
        None,
    );
    assert_payment_member_error(
        err_inspect_offline,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(lock1),
        PaymentSubstituteMemberError::SettlementBackendUnavailable {
            operation_kind: PaymentOperationKind::CreateLock,
        },
        None,
    );
} // create_lock_and_inspect_lock_status_enforce_funding_uniqueness_and_notification_drop
