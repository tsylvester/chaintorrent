//! Lock-status inspection and key-only resume verification (`LockStatusAndKeyOnlyResume`) for [`super::contract_runner`].

use crate::call::{PaymentCallParams, call_payment};
use crate::declaration::{
    ExpiryRefundTrigger, MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentCallEnvelope, PaymentCallPayload,
    PaymentLockLifecycleState, PaymentLockStatusQuery, PaymentOperationKind,
    PaymentResumeByKeyRequest,
};
use crate::port::PaymentPortParams;

use super::contract_helpers::{
    ContractFixtureGen, GENEROUS_BUYER_BALANCE, build_plan_for_form, call_deps_for_subject,
    entitlement_for_form, prepare_subject, principal_for_form, select_anchor_forms,
};
use super::contract_payloads::{
    LockPayloadSpec, RefundPayloadSpec, ReleasePayloadSpec, make_lock_payload, make_refund_payload,
    make_release_payload,
};
use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload, PaymentPortContractCheck,
    PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams, PaymentPortContractViolation,
};

async fn assert_lock_snapshot_state(
    port: &crate::reconcile::SharedPaymentPort,
    plan: &crate::declaration::PaymentPlanParams,
    lock_id: crate::declaration::PaymentLockId,
    observed_at_unix_seconds: u64,
    expected_state: PaymentLockLifecycleState,
) -> Result<(), PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::LockStatusAndKeyOnlyResume;
    let snap = port
        .inspect_lock_status(
            PaymentPortParams {
                plan_params: plan.clone(),
            },
            PaymentLockStatusQuery {
                lock_id,
                observed_at_unix_seconds,
            },
        )
        .await
        .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
            check,
            operation_kind: plan.operation_kind,
            source: Box::new(e),
        })?;
    if snap.lifecycle_state != expected_state {
        return Err(PaymentPortContractViolation::SnapshotInvariantMismatch {
            check,
            expected_state,
            actual_state: snap.lifecycle_state,
        });
    }
    Ok(())
}

pub(super) async fn check_lock_status_and_key_only_resume(
    deps: &PaymentPortContractRunnerDeps,
    params: &PaymentPortContractRunnerParams,
    fixtures: &mut ContractFixtureGen,
) -> Result<(), PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::LockStatusAndKeyOnlyResume;
    let subject = prepare_subject(
        deps,
        check,
        params.initial_unix_seconds,
        GENEROUS_BUYER_BALANCE,
    )?;
    let anchor = select_anchor_forms(&subject, check)?;
    let call_deps = call_deps_for_subject(&subject);
    let amount = subject.min_payment_amount;
    let buyer = principal_for_form(anchor.lock_form.principal_form(), 0x11);
    let seller = principal_for_form(anchor.lock_form.principal_form(), 0x22);
    let ent = entitlement_for_form(anchor.lock_form.entitlement_form(), 0x33);
    let lock_plan = build_plan_for_form(
        &subject.declaration,
        anchor.lock_form,
        anchor.chain_id.clone(),
        anchor.asset.clone(),
        anchor.version,
    );
    let release_plan = build_plan_for_form(
        &subject.declaration,
        anchor.release_form,
        anchor.chain_id.clone(),
        anchor.asset.clone(),
        anchor.version,
    );
    let refund_plan = build_plan_for_form(
        &subject.declaration,
        anchor.deadline_refund_form,
        anchor.chain_id.clone(),
        anchor.asset.clone(),
        anchor.version,
    );

    let l1 = fixtures.next_lock_id();
    let l2 = fixtures.next_lock_id();
    let l3 = fixtures.next_lock_id();

    assert_lock_snapshot_state(
        &subject.port,
        &lock_plan,
        l1,
        subject.current_unix_seconds,
        PaymentLockLifecycleState::Absent,
    )
    .await?;

    let l1_ctx = fixtures.next_context(1, subject.current_unix_seconds);
    let l1_out = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: lock_plan.clone(),
        },
        make_lock_payload(
            LockPayloadSpec {
                input_form: anchor.lock_form,
                lock_id: l1,
                asset: anchor.asset.clone(),
                amount,
                buyer: buyer.clone(),
                seller: seller.clone(),
                entitlement: ent.clone(),
                created_at: subject.current_unix_seconds,
                duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
                chain_id: anchor.chain_id.chain_id(),
                context: l1_ctx,
                nonce_override: None,
                sig_fill: 0x61,
            },
            fixtures,
        ),
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::CreateLock,
        source: Box::new(e),
    })?;

    assert_lock_snapshot_state(
        &subject.port,
        &lock_plan,
        l1,
        subject.current_unix_seconds,
        PaymentLockLifecycleState::ProvisionalLocked,
    )
    .await?;

    let resumed = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: lock_plan.clone(),
        },
        PaymentCallPayload {
            context: l1_ctx,
            envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                operation_kind: PaymentOperationKind::CreateLock,
                lock_id: l1,
                expected_output_form: l1_out.output_form(),
            }),
        },
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::CreateLock,
        source: Box::new(e),
    })?;
    if resumed.lock_id() != l1 {
        return Err(PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: PaymentOperationKind::CreateLock,
        });
    }

    let _ = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: release_plan,
        },
        make_release_payload(
            ReleasePayloadSpec {
                input_form: anchor.release_form,
                lock_id: l1,
                asset: anchor.asset.clone(),
                amount,
                buyer: buyer.clone(),
                seller: seller.clone(),
                entitlement: ent.clone(),
                chain_id: anchor.chain_id.chain_id(),
                context: fixtures.next_context(1, subject.current_unix_seconds),
                nonce_override: None,
                sig_fill: 0x62,
                corrupt_proof: false,
            },
            fixtures,
        ),
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::ReleaseOnDelivery,
        source: Box::new(e),
    })?;
    assert_lock_snapshot_state(
        &subject.port,
        &lock_plan,
        l1,
        subject.current_unix_seconds,
        PaymentLockLifecycleState::ReleasedToSeller,
    )
    .await?;

    let _ = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: lock_plan.clone(),
        },
        make_lock_payload(
            LockPayloadSpec {
                input_form: anchor.lock_form,
                lock_id: l2,
                asset: anchor.asset.clone(),
                amount,
                buyer: buyer.clone(),
                seller: seller.clone(),
                entitlement: ent.clone(),
                created_at: subject.current_unix_seconds,
                duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
                chain_id: anchor.chain_id.chain_id(),
                context: fixtures.next_context(1, subject.current_unix_seconds),
                nonce_override: None,
                sig_fill: 0x63,
            },
            fixtures,
        ),
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::CreateLock,
        source: Box::new(e),
    })?;
    let lapsed_ts = subject
        .driver
        .advance_settlement_clock(
            AdvancePortContractClockParams {
                delta_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            },
            AdvancePortContractClockPayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;
    let _ = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: refund_plan,
        },
        make_refund_payload(
            RefundPayloadSpec {
                input_form: anchor.deadline_refund_form,
                lock_id: l2,
                asset: anchor.asset,
                amount,
                buyer,
                seller,
                entitlement: ent,
                trigger: ExpiryRefundTrigger::DeadlineLapsed,
                observed_at_unix_seconds: lapsed_ts,
                chain_id: anchor.chain_id.chain_id(),
                context: fixtures.next_context(1, lapsed_ts),
            },
            fixtures,
        ),
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::RefundOnExpiry,
        source: Box::new(e),
    })?;
    assert_lock_snapshot_state(
        &subject.port,
        &lock_plan,
        l2,
        lapsed_ts,
        PaymentLockLifecycleState::RefundedToBuyer,
    )
    .await?;

    match call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: lock_plan,
        },
        PaymentCallPayload {
            context: fixtures.next_context(1, lapsed_ts),
            envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                operation_kind: PaymentOperationKind::CreateLock,
                lock_id: l3,
                expected_output_form: l1_out.output_form(),
            }),
        },
    )
    .await
    {
        Ok(_) => Err(PaymentPortContractViolation::ExpectedRefusalMissing {
            check,
            operation_kind: PaymentOperationKind::CreateLock,
        }),
        Err(err) => {
            if err.has_unconsumed_inputs() {
                return Err(
                    PaymentPortContractViolation::UnexpectedUnconsumedInputsOnResume {
                        check,
                        operation_kind: PaymentOperationKind::CreateLock,
                    },
                );
            }
            Ok(())
        }
    }
}
