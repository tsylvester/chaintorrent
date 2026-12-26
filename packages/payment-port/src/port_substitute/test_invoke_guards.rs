//! Unit tests covering pre-effect guards, asset admission, outer-edge service states, idempotency/fencing checks, fresh form/receipt decoding, and replay protection in [`super::PaymentPortSubstitute`].

use boundary_wrappers::idempotency_primitives::FencingTokenConstructorParamsOverrides;
use boundary_wrappers::idempotency_primitives::build_fencing_token;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides,
    EntitlementIdConstructorParamsOverrides, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdView, PaymentAssetKindIdentifier,
    SettlementTierIdentifier, build_caip19_payment_asset_view, build_entitlement_id,
    build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    ChainPqCaip2ChainIdConstructorParamsOverrides, IntentActionKind, build_chain_pq_caip2_chain_id,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentCallEnvelope, PaymentDeclarationError, PaymentFreshInput,
    PaymentFundingMode, PaymentIdentifier, PaymentOperationKind, PaymentPlanParamsOverrides,
    PublishedLockExpiryWindowConstructorParamsOverrides, build_payment_plan_params,
    build_published_lock_expiry_window,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::{IPaymentPort, PaymentPortParams};

use super::test::{
    TEST_BASE_UNIX_SECONDS, assert_payment_member_error, assert_payment_refusal_error, poll_ready,
    test_amount, test_context, test_evm_signed_intent, test_expected_unconsumed_evm, test_lock_id,
    test_lock_payload, test_native_asset, test_native_plan, test_refund_payload,
    test_release_payload,
};
use super::{
    InspectPaymentSubstituteParams, InspectPaymentSubstitutePayload,
    PaymentPortSubstituteConstructorParamsOverrides, PaymentSubstituteMemberError,
    PaymentSubstituteServiceState, TransitionPaymentServiceStateParams,
    TransitionPaymentServiceStatePayload, build_payment_port_substitute,
};

fn assert_native_evm_refusal(
    err: crate::error::PaymentError,
    disposition: PaymentDisposition,
    operation_kind: PaymentOperationKind,
    lock_id: crate::declaration::PaymentLockId,
    detail: PaymentRefusalDetail,
    intent: (IntentActionKind, u64, u8),
) {
    assert_payment_refusal_error(
        err,
        disposition,
        Some(PaymentIdentifier::Native),
        Some(operation_kind),
        Some(lock_id),
        detail,
        Some(test_expected_unconsumed_evm(intent.0, intent.1, intent.2)),
    );
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-INVOKE-PLAN-OR-MEMBER-INVALID, BRANCH-INVOKE-UNBOUND-PAYMENT-ASSET, BRANCH-INVOKE-OPERATION-MISMATCH
/// Contract: IPaymentPort::invoke fails closed on invalid or out-of-declaration plan parameters (PreEffectFailure), unbound CAIP-19 payment assets (ValueRefusal with opaque UnboundPaymentAsset), and operation-envelope mismatches (ValueRefusal ReceiptFormRefusal), returning Fresh single-use inputs intact by move.
/// Arrange: healthy Native PaymentPortSubstitute with plan variations (sponsored funding, wrong member_id, over-cap expiry/deadline, unbound asset, and mismatched operation envelope).
/// Act: invoke IPaymentPort::invoke across each invalid variation.
/// Assert: every call returns its exact disposition, refusal detail or opaque PaymentSubstituteMemberError, and intact recoverable EvmEip712 UnconsumedPaymentInputs.
#[test]
fn invoke_refuses_invalid_plan_unbound_asset_and_operation_mismatch_with_recovery() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let lock_id = test_lock_id(0x51);

    let mut sponsored_plan = test_native_plan(PaymentOperationKind::CreateLock);
    sponsored_plan.funding_mode = PaymentFundingMode::SponsoredSubsidy;

    let mut wrong_member_plan = test_native_plan(PaymentOperationKind::CreateLock);
    wrong_member_plan.member_id = PaymentIdentifier::ContractAsset;
    wrong_member_plan.payment_asset_id =
        build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
            view: Some(PaymentAssetIdView::Caip19ContractAsset(
                build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                    asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                    asset_id: Some([0x72_u8; BYTES64_IDENTIFIER_BYTES]),
                    caip19_asset_type: Some(
                        "eip155:8453/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".to_owned(),
                    ),
                }),
            )),
        });

    let mut over_cap_plan = test_native_plan(PaymentOperationKind::CreateLock);
    over_cap_plan.max_lock_expiry_window_seconds = 7_200;

    let mut unbound_asset_plan = test_native_plan(PaymentOperationKind::CreateLock);
    unbound_asset_plan.payment_asset_id = test_native_asset(0xCC);

    let release_plan = test_native_plan(PaymentOperationKind::ReleaseOnDelivery);

    // Act
    let [
        err_sponsored,
        err_member,
        err_cap,
        err_unbound,
        err_op_mismatch,
    ] = [
        (sponsored_plan, 1_u8, "sponsored plan refused"),
        (wrong_member_plan, 2, "wrong member plan refused"),
        (over_cap_plan, 3, "over-cap expiry plan refused"),
        (unbound_asset_plan, 4, "unbound asset refused"),
        (release_plan, 5, "operation mismatch refused"),
    ]
    .map(|(plan_params, seed, msg)| {
        poll_ready(sub.invoke(
            PaymentPortParams { plan_params },
            test_lock_payload(
                lock_id,
                test_amount(1_000),
                u64::from(seed),
                test_context(seed, 1, TEST_BASE_UNIX_SECONDS),
            ),
        ))
        .expect_err(msg)
    });

    // Assert
    assert_native_evm_refusal(
        err_sponsored,
        PaymentDisposition::PreEffectFailure,
        PaymentOperationKind::CreateLock,
        lock_id,
        PaymentRefusalDetail::Declaration(
            PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
                funding_mode: PaymentFundingMode::SponsoredSubsidy,
            },
        ),
        (IntentActionKind::Lock, 1, 0x66),
    );
    assert_native_evm_refusal(
        err_member,
        PaymentDisposition::PreEffectFailure,
        PaymentOperationKind::CreateLock,
        lock_id,
        PaymentRefusalDetail::Declaration(PaymentDeclarationError::MemberIdentifierMismatch {
            expected_member: PaymentIdentifier::Native,
            actual_member: PaymentIdentifier::ContractAsset,
        }),
        (IntentActionKind::Lock, 2, 0x66),
    );
    assert_native_evm_refusal(
        err_cap,
        PaymentDisposition::PreEffectFailure,
        PaymentOperationKind::CreateLock,
        lock_id,
        PaymentRefusalDetail::Declaration(PaymentDeclarationError::ExpiryWindowExceedsMaximum {
            duration_seconds: 7_200,
            max_seconds: 3_600,
        }),
        (IntentActionKind::Lock, 3, 0x66),
    );
    assert_payment_member_error(
        err_unbound,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(lock_id),
        PaymentSubstituteMemberError::UnboundPaymentAsset {
            member_id: PaymentIdentifier::Native,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Lock,
            4,
            0x66,
        )),
    );
    assert_native_evm_refusal(
        err_op_mismatch,
        PaymentDisposition::ValueRefusal,
        PaymentOperationKind::CreateLock,
        lock_id,
        PaymentRefusalDetail::ReceiptFormRefusal {
            expected_slot: PaymentReceiptSlot::InputForm,
        },
        (IntentActionKind::Lock, 5, 0x66),
    );
} // invoke_refuses_invalid_plan_unbound_asset_and_operation_mismatch_with_recovery

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, RO-02@v2, BRANCH-INVOKE-OUTER-EDGE-SERVICE-STATE@v2
/// Contract: outer-edge service states (BackendOffline, PolicyRefused, InFlightTimedOut, FreezeCutoverActive on Eip155 CreateLock/Release) return their exact disposition and opaque PaymentSubstituteMemberError, preserving unconsumed inputs on BackendOffline/PolicyRefused/FreezeCutoverActive and returning None on InFlightTimedOut.
/// Arrange: PaymentPortSubstitute transitioned sequentially through BackendOffline, PolicyRefused, InFlightTimedOut, and FreezeCutoverActive.
/// Act: invoke CreateLock under each outer-edge state.
/// Assert: dispositions, opaque member sources, and unconsumed-input recovery match the branch contract with zero balance or lock mutation.
#[test]
fn invoke_enforces_outer_edge_service_state_refusals_and_timeout_recovery() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let plan = test_native_plan(PaymentOperationKind::CreateLock);
    let cases = [
        (
            PaymentSubstituteServiceState::BackendOffline,
            PaymentDisposition::PreEffectFailure,
            PaymentSubstituteMemberError::SettlementBackendUnavailable {
                operation_kind: PaymentOperationKind::CreateLock,
            },
            true,
        ),
        (
            PaymentSubstituteServiceState::PolicyRefused,
            PaymentDisposition::ValueRefusal,
            PaymentSubstituteMemberError::AdapterPolicyRefused {
                operation_kind: PaymentOperationKind::CreateLock,
            },
            true,
        ),
        (
            PaymentSubstituteServiceState::InFlightTimedOut,
            PaymentDisposition::AmbiguousInFlightFailure,
            PaymentSubstituteMemberError::InFlightSettlementTimeout {
                operation_kind: PaymentOperationKind::CreateLock,
            },
            false,
        ),
        (
            PaymentSubstituteServiceState::FreezeCutoverActive,
            PaymentDisposition::ValueRefusal,
            PaymentSubstituteMemberError::FreezeCutoverBlocksOperation {
                operation_kind: PaymentOperationKind::CreateLock,
            },
            true,
        ),
    ];

    // Act
    let mut results = Vec::new();
    for (idx, (state, expected_disp, expected_member_err, expect_recovery)) in
        cases.into_iter().enumerate()
    {
        let _ = sub.transition_service_state(
            TransitionPaymentServiceStateParams {
                target_state: state,
            },
            TransitionPaymentServiceStatePayload {},
        );
        let seed = u8::try_from(idx + 10).expect("seed fits u8");
        let err = poll_ready(sub.invoke(
            PaymentPortParams {
                plan_params: plan.clone(),
            },
            test_lock_payload(
                test_lock_id(seed),
                test_amount(1_000),
                u64::from(seed),
                test_context(seed, 1, TEST_BASE_UNIX_SECONDS),
            ),
        ))
        .expect_err("outer-edge state must refuse");
        results.push((
            seed,
            err,
            expected_disp,
            expected_member_err,
            expect_recovery,
        ));
    }
    let snap = sub.inspect_substitute_snapshot(
        InspectPaymentSubstituteParams {
            account_filter: None,
            lock_filter: None,
        },
        InspectPaymentSubstitutePayload {},
    );

    // Assert
    for (seed, err, expected_disp, expected_member_err, expect_recovery) in results {
        let expected_unconsumed = expect_recovery
            .then(|| test_expected_unconsumed_evm(IntentActionKind::Lock, u64::from(seed), 0x66));
        assert_payment_member_error(
            err,
            expected_disp,
            Some(PaymentIdentifier::Native),
            Some(PaymentOperationKind::CreateLock),
            Some(test_lock_id(seed)),
            expected_member_err,
            expected_unconsumed,
        );
    }
    assert_eq!(snap.tracked_lock_count, 0);
    assert_eq!(snap.tracked_account_count, 0);
} // invoke_enforces_outer_edge_service_state_refusals_and_timeout_recovery

/// Covers: XA-03@v2, BRANCH-INVOKE-IDEMPOTENCY-CONFLICT-OR-SUPERSEDED-TOKEN
/// Contract: re-presenting an existing ExecutionStageIdempotencyKey with a conflicting InputFingerprint yields ValueRefusal KeyPayloadMismatch, and presenting a superseded FencingToken yields PreEffectFailure SupersededFencingToken, both returning Fresh unconsumed inputs intact by move.
/// Arrange: healthy PaymentPortSubstitute with one settled lock execution under key K, fingerprint F1, and fencing token 2.
/// Act: invoke again under key K with conflicting fingerprint F2 (token 2) and with matching fingerprint F1 and superseded token 1.
/// Assert: conflicting fingerprint returns KeyPayloadMismatch and superseded token returns opaque SupersededFencingToken, both recovering UnconsumedPaymentInputs.
#[test]
fn invoke_refuses_idempotency_fingerprint_conflict_and_superseded_fencing_token() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let plan = test_native_plan(PaymentOperationKind::CreateLock);
    let ctx_initial = test_context(20, 2, TEST_BASE_UNIX_SECONDS);
    let _ = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        test_lock_payload(test_lock_id(0x20), test_amount(1_000), 10, ctx_initial),
    ))
    .expect("initial lock succeeds");

    let mut ctx_conflict = ctx_initial;
    ctx_conflict.input_fingerprint = test_context(21, 2, TEST_BASE_UNIX_SECONDS).input_fingerprint;

    let mut ctx_superseded = ctx_initial;
    ctx_superseded.fencing_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(1) });

    // Act
    let err_conflict = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: plan.clone(),
        },
        test_lock_payload(test_lock_id(0x21), test_amount(1_000), 11, ctx_conflict),
    ))
    .expect_err("fingerprint conflict refused");
    let err_superseded = poll_ready(sub.invoke(
        PaymentPortParams { plan_params: plan },
        test_lock_payload(test_lock_id(0x22), test_amount(1_000), 12, ctx_superseded),
    ))
    .expect_err("superseded token refused");

    // Assert
    assert_native_evm_refusal(
        err_conflict,
        PaymentDisposition::ValueRefusal,
        PaymentOperationKind::CreateLock,
        test_lock_id(0x21),
        PaymentRefusalDetail::KeyPayloadMismatch,
        (IntentActionKind::Lock, 11, 0x66),
    );
    assert_payment_member_error(
        err_superseded,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(test_lock_id(0x22)),
        PaymentSubstituteMemberError::SupersededFencingToken {
            presented: ctx_superseded.fencing_token,
            current_grant: ctx_initial.fencing_token,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Lock,
            12,
            0x66,
        )),
    );
} // invoke_refuses_idempotency_fingerprint_conflict_and_superseded_fencing_token

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-INVOKE-FRESH-FORM-OR-RECEIPT-REFUSED
/// Contract: Fresh inputs failing tier minimum, sponsored lock funding, lock expiry cap, wrong intent action, zero refund timestamp, or delivery-statement alignment are refused with ValueRefusal and move-only UnconsumedPaymentInputs recovery.
/// Arrange: substitute configured below Soft tier for tier refusal, plus healthy substitute with sponsored lock, over-cap lock expiry, wrong intent action, zero refund timestamp, and cross-chain/cross-entitlement delivery statement.
/// Act: invoke each invalid Fresh request.
/// Assert: every call returns ValueRefusal with exact opaque/detail refusal and intact EvmEip712 UnconsumedPaymentInputs.
#[test]
fn invoke_refuses_fresh_form_tier_and_receipt_mismatches_with_recovery() {
    // Arrange
    let low_tier_sub =
        build_payment_port_substitute(PaymentPortSubstituteConstructorParamsOverrides {
            observed_settlement_tier: Some(SettlementTierIdentifier::Included),
            ..Default::default()
        });
    let healthy_sub = build_payment_port_substitute(Default::default());
    let lock_plan = test_native_plan(PaymentOperationKind::CreateLock);
    let refund_plan = test_native_plan(PaymentOperationKind::RefundOnExpiry);
    let release_plan = test_native_plan(PaymentOperationKind::ReleaseOnDelivery);

    let mut sponsored_lock = test_lock_payload(
        test_lock_id(0x31),
        test_amount(1_000),
        31,
        test_context(31, 1, TEST_BASE_UNIX_SECONDS),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = sponsored_lock.envelope
        && let PaymentFreshInput::Lock(ref mut req) = **f
    {
        req.funding_mode = PaymentFundingMode::SponsoredSubsidy;
    }

    let mut over_expiry_lock = test_lock_payload(
        test_lock_id(0x32),
        test_amount(1_000),
        32,
        test_context(32, 1, TEST_BASE_UNIX_SECONDS),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = over_expiry_lock.envelope
        && let PaymentFreshInput::Lock(ref mut req) = **f
    {
        req.expiry_window = build_published_lock_expiry_window(
            PublishedLockExpiryWindowConstructorParamsOverrides {
                created_at_unix_seconds: Some(TEST_BASE_UNIX_SECONDS),
                expires_at_unix_seconds: Some(TEST_BASE_UNIX_SECONDS + 7_200),
            },
        );
    }

    let mut wrong_action_lock = test_lock_payload(
        test_lock_id(0x33),
        test_amount(1_000),
        33,
        test_context(33, 1, TEST_BASE_UNIX_SECONDS),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = wrong_action_lock.envelope
        && let PaymentFreshInput::Lock(ref mut req) = **f
    {
        req.buyer_signed_intent = test_evm_signed_intent(IntentActionKind::Deliver, 33, 0x69);
    }

    let zero_ts_refund = test_refund_payload(
        test_lock_id(0x34),
        test_amount(1_000),
        ExpiryRefundTrigger::DeadlineLapsed,
        0,
        34,
        test_context(34, 1, TEST_BASE_UNIX_SECONDS),
    );

    let mut pq_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        member_id: Some(PaymentIdentifier::Native),
        operation_kind: Some(PaymentOperationKind::CreateLock),
        chain_id: Some(
            build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
                .into_caip2_chain_id(),
        ),
        payment_asset_id: Some(test_native_asset(0x71)),
        ..Default::default()
    });
    pq_plan.max_lock_expiry_window_seconds = 3_600;

    let mut mismatched_entitlement_release = test_release_payload(
        test_lock_id(0x35),
        test_amount(1_000),
        build_entitlement_id(EntitlementIdConstructorParamsOverrides::default()),
        35,
        test_context(35, 1, TEST_BASE_UNIX_SECONDS),
    );
    if let PaymentCallEnvelope::Fresh(ref mut f) = mismatched_entitlement_release.envelope
        && let PaymentFreshInput::Release(ref mut req) = **f
    {
        req.buyer_principal = super::test::test_evm_principal(0x99);
    }

    // Act
    let err_tier = poll_ready(low_tier_sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        test_lock_payload(
            test_lock_id(0x30),
            test_amount(1_000),
            30,
            test_context(30, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("below-min tier refused");
    let err_sponsored = poll_ready(healthy_sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        sponsored_lock,
    ))
    .expect_err("sponsored fresh lock refused");
    let err_expiry = poll_ready(healthy_sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        over_expiry_lock,
    ))
    .expect_err("over-cap expiry refused");
    let err_action = poll_ready(healthy_sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan,
        },
        wrong_action_lock,
    ))
    .expect_err("wrong intent action refused");
    let err_zero_ts = poll_ready(healthy_sub.invoke(
        PaymentPortParams {
            plan_params: refund_plan,
        },
        zero_ts_refund,
    ))
    .expect_err("zero refund timestamp refused");
    let err_rel_align = poll_ready(healthy_sub.invoke(
        PaymentPortParams {
            plan_params: release_plan,
        },
        mismatched_entitlement_release,
    ))
    .expect_err("misaligned delivery statement refused");
    let err_cross_chain = poll_ready(healthy_sub.invoke(
        PaymentPortParams {
            plan_params: pq_plan,
        },
        test_lock_payload(
            test_lock_id(0x36),
            test_amount(1_000),
            36,
            test_context(36, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect_err("cross-chain lock refused");

    // Assert
    assert_payment_member_error(
        err_tier,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(test_lock_id(0x30)),
        PaymentSubstituteMemberError::SettlementTierBelowMinimum {
            observed_tier: SettlementTierIdentifier::Included,
            minimum_tier: SettlementTierIdentifier::Soft,
        },
        Some(test_expected_unconsumed_evm(
            IntentActionKind::Lock,
            30,
            0x66,
        )),
    );
    let fresh_refusal_cases = [
        (
            err_sponsored,
            PaymentOperationKind::CreateLock,
            0x31_u8,
            PaymentRefusalDetail::Declaration(
                PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
                    funding_mode: PaymentFundingMode::SponsoredSubsidy,
                },
            ),
            (IntentActionKind::Lock, 31_u64, 0x66_u8),
        ),
        (
            err_expiry,
            PaymentOperationKind::CreateLock,
            0x32,
            PaymentRefusalDetail::Declaration(
                PaymentDeclarationError::ExpiryWindowExceedsMaximum {
                    duration_seconds: 7_200,
                    max_seconds: 3_600,
                },
            ),
            (IntentActionKind::Lock, 32, 0x66),
        ),
        (
            err_action,
            PaymentOperationKind::CreateLock,
            0x33,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::SignedIntent,
            },
            (IntentActionKind::Deliver, 33, 0x69),
        ),
        (
            err_zero_ts,
            PaymentOperationKind::RefundOnExpiry,
            0x34,
            PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroExpiryTimestamp),
            (IntentActionKind::WithdrawLapsedLock, 34, 0x68),
        ),
        (
            err_rel_align,
            PaymentOperationKind::ReleaseOnDelivery,
            0x35,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::DeliveryStatement,
            },
            (IntentActionKind::Deliver, 35, 0x67),
        ),
        (
            err_cross_chain,
            PaymentOperationKind::CreateLock,
            0x36,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::InputForm,
            },
            (IntentActionKind::Lock, 36, 0x66),
        ),
    ];
    for (err, op, lock_seed, detail, intent) in fresh_refusal_cases {
        assert_native_evm_refusal(
            err,
            PaymentDisposition::ValueRefusal,
            op,
            test_lock_id(lock_seed),
            detail,
            intent,
        );
    }
} // invoke_refuses_fresh_form_tier_and_receipt_mismatches_with_recovery
