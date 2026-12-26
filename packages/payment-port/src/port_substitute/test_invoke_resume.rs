//! Unit tests covering `PaymentCallEnvelope::ResumeByKey` execution, re-stamping, `ReplayedFailure`, and unknown-lock refusal on [`super::PaymentPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    build_fencing_token,
};

use crate::declaration::{
    PaymentCallEnvelope, PaymentCallPayload, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockLifecycleState, PaymentOperationKind, PaymentResumeByKeyRequest,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::{IPaymentPort, PaymentPortParams};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use super::test::{
    TEST_BASE_UNIX_SECONDS, assert_payment_member_error, assert_payment_refusal_error, poll_ready,
    test_amount, test_context, test_lock_id, test_lock_payload, test_native_plan,
};
use super::{
    PaymentSubstituteMemberError, SeedResumablePaymentParamsOverrides, SeedResumablePaymentPayload,
    build_payment_port_substitute, build_seed_resumable_payment_params,
};

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED-OR-REPLAYED-FAILURE, BRANCH-INVOKE-RESUME-BY-KEY-SETTLED
/// Contract: ResumeByKey re-stamps already-applied external lock state with authoritative FencingToken, refuses mismatched expected_output_form with PreEffectFailure ReceiptFormRefusal, executes valid seeded resumable operations atomically without single-use inputs, surfaces data-only ReplayedFailure for pre-recorded failures, and fails closed with UnknownLockForResume when absent, always returning unconsumed_inputs == None.
/// Arrange: healthy substitute with one already-settled lock L1, one seeded resumable lock L2, one seeded ReplayedFailure lock L3, and one unknown lock L4.
/// Act: invoke ResumeByKey across all four locks (including a mismatched expected_output_form probe on L1) with advanced FencingToken values.
/// Assert: L1 re-stamps fencing_token == 2, mismatched L1 expected_output_form equals the whole expected PreEffectFailure ReceiptFormRefusal PaymentError, L2 atomically applies lock and settles, L3 equals the whole expected SettledPostEffectFailure ReplayedFailure PaymentError, L4 equals the whole expected ValueRefusal PaymentError with UnknownLockForResume downcast, and every error returns None from into_unconsumed_inputs.
#[test]
fn invoke_resume_by_key_handles_replay_seeded_execution_replayed_failure_and_unknown() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let lock_plan = test_native_plan(PaymentOperationKind::CreateLock);
    let l1 = test_lock_id(0x91);
    let l2 = test_lock_id(0x92);
    let l3 = test_lock_id(0x93);
    let l4 = test_lock_id(0x94);
    let ctx1 = test_context(91, 1, TEST_BASE_UNIX_SECONDS);
    let first = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        test_lock_payload(l1, test_amount(1_000), 1, ctx1),
    ))
    .expect("initial lock L1 succeeds");
    let expected_out_form = first.output_form();

    let ctx2 = test_context(92, 2, TEST_BASE_UNIX_SECONDS);
    let _ = sub
        .seed_resumable_lock_operation(
            build_seed_resumable_payment_params(SeedResumablePaymentParamsOverrides {
                execution_key: Some(ctx2.idempotency_key),
                input_fingerprint: Some(ctx2.input_fingerprint),
                lock_id: Some(l2),
                amount: Some(test_amount(1_500)),
                ..Default::default()
            }),
            SeedResumablePaymentPayload {},
        )
        .expect("seed L2");

    let ctx3 = test_context(93, 2, TEST_BASE_UNIX_SECONDS);
    let obs = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
        observed_at_unix_millis: ctx3.idempotency_key.issued_at_unix_millis(),
        observed_fact_bytes: vec![0xAA],
    })
    .expect("valid obs");
    let obs_env = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: ctx3.fencing_token,
        settled_at_unix_millis: ctx3.idempotency_key.issued_at_unix_millis(),
        payload: SettlementOutcomePayload::ObservedSettlement(obs),
    })
    .expect("valid obs env");
    let observed_outcome = match obs_env.into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(o) => o,
        SettlementOutcomeNarrowing::OutputProducts(_) => panic!("expected ObservedSettlement"),
    };
    let _ = sub
        .seed_resumable_lock_operation(
            build_seed_resumable_payment_params(SeedResumablePaymentParamsOverrides {
                execution_key: Some(ctx3.idempotency_key),
                input_fingerprint: Some(ctx3.input_fingerprint),
                lock_id: Some(l3),
                pre_recorded_observed_failure: Some(Some(observed_outcome.clone())),
                ..Default::default()
            }),
            SeedResumablePaymentPayload {},
        )
        .expect("seed L3 observed failure");

    let mut ctx1_reclaimed = ctx1;
    ctx1_reclaimed.fencing_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });

    // Act
    let resumed_l1 = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        PaymentCallPayload {
            context: ctx1_reclaimed,
            envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                operation_kind: PaymentOperationKind::CreateLock,
                lock_id: l1,
                expected_output_form: expected_out_form,
            }),
        },
    ))
    .expect("resume existing L1 succeeds");
    let resumed_l2 = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        PaymentCallPayload {
            context: ctx2,
            envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                operation_kind: PaymentOperationKind::CreateLock,
                lock_id: l2,
                expected_output_form: expected_out_form,
            }),
        },
    ))
    .expect("resume seeded L2 executes and settles");
    let err_l3 = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan.clone(),
        },
        PaymentCallPayload {
            context: ctx3,
            envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                operation_kind: PaymentOperationKind::CreateLock,
                lock_id: l3,
                expected_output_form: expected_out_form,
            }),
        },
    ))
    .expect_err("resume L3 returns ReplayedFailure");
    let err_l1_bad_form = poll_ready(
        sub.invoke(
            PaymentPortParams {
                plan_params: lock_plan.clone(),
            },
            PaymentCallPayload {
                context: ctx1_reclaimed,
                envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                    operation_kind: PaymentOperationKind::CreateLock,
                    lock_id: l1,
                    expected_output_form: PaymentInputFormDescriptor::LockCreation {
                        payment_identifier: PaymentIdentifier::Native,
                        chain_namespace: Caip2ChainNamespace::Eip155,
                        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                        minimum_settlement_tier: SettlementTierIdentifier::Hard,
                    }
                    .expected_output_form(SettlementOutcomeRecordVersion::V1),
                }),
            },
        ),
    )
    .expect_err("resume L1 with mismatched expected_output_form fails closed");
    let err_l4 = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: lock_plan,
        },
        PaymentCallPayload {
            context: test_context(94, 1, TEST_BASE_UNIX_SECONDS),
            envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                operation_kind: PaymentOperationKind::CreateLock,
                lock_id: l4,
                expected_output_form: expected_out_form,
            }),
        },
    ))
    .expect_err("resume unknown L4 fails closed");

    // Assert
    assert_eq!(resumed_l1.lock_id(), l1);
    assert_eq!(
        resumed_l1.outcome_envelope().fencing_token(),
        ctx1_reclaimed.fencing_token
    );
    assert_payment_refusal_error(
        err_l1_bad_form,
        PaymentDisposition::PreEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(l1),
        PaymentRefusalDetail::ReceiptFormRefusal {
            expected_slot: PaymentReceiptSlot::OutputForm,
        },
        None,
    );
    assert_eq!(resumed_l2.lock_id(), l2);
    assert_eq!(
        resumed_l2.lifecycle_state(),
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert_payment_refusal_error(
        err_l3,
        PaymentDisposition::SettledPostEffectFailure,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(l3),
        PaymentRefusalDetail::ReplayedFailure {
            outcome: observed_outcome,
        },
        None,
    );
    assert_payment_member_error(
        err_l4,
        PaymentDisposition::ValueRefusal,
        Some(PaymentIdentifier::Native),
        Some(PaymentOperationKind::CreateLock),
        Some(l4),
        PaymentSubstituteMemberError::UnknownLockForResume {
            lock_id: l4,
            operation_kind: PaymentOperationKind::CreateLock,
        },
        None,
    );
} // invoke_resume_by_key_handles_replay_seeded_execution_replayed_failure_and_unknown
