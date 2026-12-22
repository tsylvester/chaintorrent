//! Lapsed-lease reconciliation verification (`LapsedLeaseReconciliation`) pairing the prepared [`crate::port::IPaymentPort`] with [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] over [`crate::reconcile::reconcile_payment_lease`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParams,
    IdempotencyStoreSubstituteState,
};

use crate::call::{PaymentCallParams, call_payment};
use crate::declaration::{
    ExpiryRefundTrigger, MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentLockId, PaymentOperationKind,
};
use crate::reconcile::{
    PaymentReconcileDeps, PaymentReconcileEscalationReason, PaymentReconcileOutcome,
    PaymentReconcileRegisteredMember,
};

use super::contract_helpers::{
    ContractFixtureGen, GENEROUS_BUYER_BALANCE, build_plan_for_form, call_deps_for_subject,
    entitlement_for_form, prepare_subject, principal_for_form, select_anchor_forms,
};
use super::contract_payloads::{
    LockPayloadSpec, RefundPayloadSpec, make_lock_payload, make_refund_payload,
};
use super::contract_reconcile_store::{
    ReconcileScenarioCtx, ReconcileScenarioInput, run_reconcile_scenario,
};
use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload, PaymentPortContractCheck,
    PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams, PaymentPortContractViolation,
};

pub(super) async fn check_lapsed_lease_reconciliation(
    deps: &PaymentPortContractRunnerDeps,
    params: &PaymentPortContractRunnerParams,
    fixtures: &mut ContractFixtureGen,
) -> Result<usize, PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::LapsedLeaseReconciliation;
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

    let initial_millis = subject
        .current_unix_seconds
        .saturating_mul(1_000)
        .max(1_700_000_000_000);
    let store_sub = Arc::new(
        IdempotencyStorePortSubstitute::try_new(IdempotencyStorePortSubstituteConstructorParams {
            declaration: build_idempotency_store_declaration(Default::default()),
            initial_state: IdempotencyStoreSubstituteState::Healthy,
            initial_unix_millis: initial_millis,
            wrapping_key: params.idempotency_wrapping_key.clone(),
            confined_namespace: None,
        })
        .map_err(|source| PaymentPortContractViolation::IdempotencyStoreSetup { check, source })?,
    );
    let shared_store: Arc<dyn IIdempotencyStorePort> = store_sub.clone();
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: build_idempotency_store_declaration(Default::default()),
                port: shared_store,
            },
        )]),
    };
    let reconcile_deps = PaymentReconcileDeps {
        payment_members: BTreeMap::from([(
            subject.declaration.member_id,
            PaymentReconcileRegisteredMember {
                declaration: subject.declaration.clone(),
                port: subject.port.clone(),
            },
        )]),
        idempotency_store: store_deps.clone(),
    };

    let mut verified_cases: usize = 0;

    // Prepare external locks ahead of clock advance:
    // l_existing: ProvisionalLocked (for case 2: existing external state)
    // l_premature: ProvisionalLocked (for case 5: premature refund -> NoEffectObserved + recovery)
    // l_lapsed_rel: ProvisionalLocked (for case 3: lapsed release -> DeadlineElapsedUnfulfilled)
    // l_refunded: RefundedToBuyer (for case 4: release against refunded lock -> CounterpartyStateOccupied)
    let l_settled: PaymentLockId = fixtures.next_lock_id();
    let l_existing = fixtures.next_lock_id();
    let l_premature = fixtures.next_lock_id();
    let l_lapsed_rel = fixtures.next_lock_id();
    let l_refunded = fixtures.next_lock_id();
    let l_absent = fixtures.next_lock_id();

    let long_duration = MIN_LOCK_EXPIRY_WINDOW_SECONDS
        .saturating_mul(2)
        .min(subject.declaration.max_lock_expiry_window_seconds);

    for (lid, dur) in [
        (l_existing, long_duration),
        (l_premature, long_duration),
        (l_lapsed_rel, MIN_LOCK_EXPIRY_WINDOW_SECONDS),
        (l_refunded, MIN_LOCK_EXPIRY_WINDOW_SECONDS),
    ] {
        let _ = call_payment(
            &call_deps,
            PaymentCallParams {
                identifier: subject.declaration.member_id,
                plan_params: lock_plan.clone(),
            },
            make_lock_payload(
                LockPayloadSpec {
                    input_form: anchor.lock_form,
                    lock_id: lid,
                    asset: anchor.asset.clone(),
                    amount,
                    buyer: buyer.clone(),
                    seller: seller.clone(),
                    entitlement: ent.clone(),
                    created_at: subject.current_unix_seconds,
                    duration_seconds: dur,
                    chain_id: anchor.chain_id.chain_id(),
                    context: fixtures.next_context(1, subject.current_unix_seconds),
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
    }

    let scenario_ctx = ReconcileScenarioCtx {
        store_sub: &store_sub,
        store_deps: &store_deps,
        reconcile_deps: &reconcile_deps,
        min_amount: subject.min_payment_amount,
        max_amount: subject.max_payment_amount,
        version: anchor.version,
        chain_id: anchor.chain_id.chain_id(),
    };

    // Case 1: Settled replay (AlreadySettledReplay)
    let out1 = run_reconcile_scenario(
        &scenario_ctx,
        fixtures,
        ReconcileScenarioInput {
            ns_suffix: "c1",
            plan: &lock_plan,
            input_form: anchor.lock_form,
            lock_id: l_settled,
            amount,
            observed_at_unix_seconds: subject.current_unix_seconds,
            settle_immediately: true,
        },
    )
    .await?;
    if !matches!(out1, PaymentReconcileOutcome::AlreadySettledReplay(_)) {
        return Err(
            PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                check,
                operation_kind: PaymentOperationKind::CreateLock,
            },
        );
    }
    verified_cases = verified_cases.saturating_add(1);

    // Case 2: Existing-external-state settlement
    let out2 = run_reconcile_scenario(
        &scenario_ctx,
        fixtures,
        ReconcileScenarioInput {
            ns_suffix: "c2",
            plan: &lock_plan,
            input_form: anchor.lock_form,
            lock_id: l_existing,
            amount,
            observed_at_unix_seconds: subject.current_unix_seconds,
            settle_immediately: false,
        },
    )
    .await?;
    if !matches!(
        out2,
        PaymentReconcileOutcome::ReconciledOutput(ref r) if r.resumed_from_existing_external_state
    ) {
        return Err(
            PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                check,
                operation_kind: PaymentOperationKind::CreateLock,
            },
        );
    }
    verified_cases = verified_cases.saturating_add(1);

    // Case 5 (before clock advance): NoEffectObserved single-use recovery on premature refund
    let out5 = run_reconcile_scenario(
        &scenario_ctx,
        fixtures,
        ReconcileScenarioInput {
            ns_suffix: "c5",
            plan: &refund_plan,
            input_form: anchor.deadline_refund_form,
            lock_id: l_premature,
            amount,
            observed_at_unix_seconds: subject.current_unix_seconds,
            settle_immediately: false,
        },
    )
    .await?;
    if !matches!(
        out5,
        PaymentReconcileOutcome::SettledObservedFailure(ref f)
            if f.observed_settlement.observation().fact_kind()
                == ObservedSettlementFactKind::NoEffectObserved
                && f.recovered_inputs.is_some()
    ) {
        return Err(
            PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                check,
                operation_kind: PaymentOperationKind::RefundOnExpiry,
            },
        );
    }
    verified_cases = verified_cases.saturating_add(1);

    // Advance payment clock past MIN_LOCK_EXPIRY_WINDOW_SECONDS (60s)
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

    // Refund l_refunded so it enters RefundedToBuyer
    let _ = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: refund_plan,
        },
        make_refund_payload(
            RefundPayloadSpec {
                input_form: anchor.deadline_refund_form,
                lock_id: l_refunded,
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

    // Case 3: DeadlineElapsedUnfulfilled
    let out3 = run_reconcile_scenario(
        &scenario_ctx,
        fixtures,
        ReconcileScenarioInput {
            ns_suffix: "c3",
            plan: &release_plan,
            input_form: anchor.release_form,
            lock_id: l_lapsed_rel,
            amount,
            observed_at_unix_seconds: lapsed_ts,
            settle_immediately: false,
        },
    )
    .await?;
    if !matches!(
        out3,
        PaymentReconcileOutcome::SettledObservedFailure(ref f)
            if f.observed_settlement.observation().fact_kind()
                == ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
    ) {
        return Err(
            PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                check,
                operation_kind: PaymentOperationKind::ReleaseOnDelivery,
            },
        );
    }
    verified_cases = verified_cases.saturating_add(1);

    // Case 4: CounterpartyStateOccupied
    let out4 = run_reconcile_scenario(
        &scenario_ctx,
        fixtures,
        ReconcileScenarioInput {
            ns_suffix: "c4",
            plan: &release_plan,
            input_form: anchor.release_form,
            lock_id: l_refunded,
            amount,
            observed_at_unix_seconds: lapsed_ts,
            settle_immediately: false,
        },
    )
    .await?;
    if !matches!(
        out4,
        PaymentReconcileOutcome::SettledObservedFailure(ref f)
            if f.observed_settlement.observation().fact_kind()
                == ObservedSettlementFactKind::CounterpartyStateOccupied
    ) {
        return Err(
            PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                check,
                operation_kind: PaymentOperationKind::ReleaseOnDelivery,
            },
        );
    }
    verified_cases = verified_cases.saturating_add(1);

    // Case 6: EscalationRequired(PreconditionLockAbsent)
    let out6 = run_reconcile_scenario(
        &scenario_ctx,
        fixtures,
        ReconcileScenarioInput {
            ns_suffix: "c6",
            plan: &release_plan,
            input_form: anchor.release_form,
            lock_id: l_absent,
            amount,
            observed_at_unix_seconds: lapsed_ts,
            settle_immediately: false,
        },
    )
    .await?;
    if !matches!(
        out6,
        PaymentReconcileOutcome::EscalationRequired(ref esc)
            if esc.reason == PaymentReconcileEscalationReason::PreconditionLockAbsent
    ) {
        return Err(
            PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                check,
                operation_kind: PaymentOperationKind::ReleaseOnDelivery,
            },
        );
    }
    verified_cases = verified_cases.saturating_add(1);

    Ok(verified_cases)
}
