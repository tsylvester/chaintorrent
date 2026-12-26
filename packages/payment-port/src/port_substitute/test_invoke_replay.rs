//! Unit tests covering explicit `IntentNonce` and delivery-interval replay refusal in [`super::PaymentPortSubstitute`].

use protocol_products::deployment_identity::{
    EntitlementIdConstructorParamsOverrides, build_entitlement_id,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{PaymentCallEnvelope, PaymentFreshInput, PaymentOperationKind};
use crate::error::PaymentDisposition;
use crate::port::{IPaymentPort, PaymentPortParams};

use super::test::{
    TEST_BASE_UNIX_SECONDS, poll_ready, test_amount, test_context, test_evm_signed_intent,
    test_lock_id, test_lock_payload, test_native_plan, test_release_payload,
};
use super::{PaymentSubstituteMemberError, build_payment_port_substitute};

/// Covers: LC-05@v2, BRANCH-INVOKE-FRESH-REPLAY-REFUSED
/// Contract: re-using a spent (chain_id, acting_identity, intent_nonce) with different signature bytes yields ValueRefusal IntentNonceReplayed, and re-using a spent (chain_id, entitlement, old_interval, new_interval) yields ValueRefusal DeliveryIntervalReplayed, both returning UnconsumedPaymentInputs intact by move.
/// Arrange: healthy substitute with one settled lock (nonce 100) and one released lock (nonce 101, interval 0->0) plus a second provisional lock on the same entitlement.
/// Act: attempt CreateLock reusing nonce 100 with distinct signature bytes, and attempt ReleaseOnDelivery on the second lock reusing interval (0, 0) with fresh nonce 103.
/// Assert: nonce replay yields IntentNonceReplayed and interval replay yields DeliveryIntervalReplayed, both with ValueRefusal and intact UnconsumedPaymentInputs.
#[test]
fn invoke_refuses_intent_nonce_and_delivery_interval_replays_independent_of_signature() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let ent = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let lock1 = test_lock_id(0x61);
    let lock2 = test_lock_id(0x62);
    let lock_plan = test_native_plan(PaymentOperationKind::CreateLock);
    let release_plan = test_native_plan(PaymentOperationKind::ReleaseOnDelivery);

    let _ = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        test_lock_payload(
            lock1,
            test_amount(1_000),
            100,
            test_context(61, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect("first lock succeeds");
    let _ = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan.clone(),
        },
        test_release_payload(
            lock1,
            test_amount(1_000),
            ent.clone(),
            101,
            test_context(62, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect("first release succeeds");
    let _ = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        test_lock_payload(
            lock2,
            test_amount(1_000),
            102,
            test_context(63, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect("second lock succeeds");

    let mut nonce_replay_payload = test_lock_payload(
        test_lock_id(0x63),
        test_amount(1_000),
        100,
        test_context(64, 1, TEST_BASE_UNIX_SECONDS),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = nonce_replay_payload.envelope
        && let PaymentFreshInput::Lock(ref mut req) = **f
    {
        req.buyer_signed_intent = test_evm_signed_intent(IntentActionKind::Lock, 100, 0x99);
    }

    // Act
    let err_nonce = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan,
        },
        nonce_replay_payload,
    ))
    .expect_err("intent nonce replay refused");
    let err_interval = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: release_plan,
        },
        test_release_payload(
            lock2,
            test_amount(1_000),
            ent,
            103,
            test_context(65, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("delivery interval replay refused");

    // Assert
    assert_eq!(err_nonce.disposition(), PaymentDisposition::ValueRefusal);
    assert!(matches!(
        err_nonce.downcast_member_source::<PaymentSubstituteMemberError>(),
        Some(PaymentSubstituteMemberError::IntentNonceReplayed {
            chain_id: 8_453,
            ..
        })
    ));
    assert!(err_nonce.into_unconsumed_inputs().is_some());

    assert_eq!(err_interval.disposition(), PaymentDisposition::ValueRefusal);
    assert_eq!(
        err_interval.downcast_member_source::<PaymentSubstituteMemberError>(),
        Some(&PaymentSubstituteMemberError::DeliveryIntervalReplayed {
            old_interval: 0,
            new_interval: 0,
        })
    );
    assert!(err_interval.into_unconsumed_inputs().is_some());
} // invoke_refuses_intent_nonce_and_delivery_interval_replays_independent_of_signature
