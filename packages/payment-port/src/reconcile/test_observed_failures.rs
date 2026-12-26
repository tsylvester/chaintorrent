//! Unit tests for data-only `ObservedServiceSettlement` branches in [`super::reconcile_payment_lease`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentCrashRepetitionPolicy, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentLockLifecycleState, PaymentLockStatusSnapshotOverrides,
    PaymentMemberDeclarationOverrides, PaymentOperationKind, PaymentPlanParamsOverrides,
    UnconsumedPaymentInputs, UnconsumedPaymentInputsConstructorParams,
    build_payment_lock_status_snapshot, build_payment_member_declaration,
    build_payment_plan_params,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentRefusalDetail,
    PaymentRefusalErrorParams,
};

use super::test_support_ports::{
    ScriptedPaymentPort, TestOpaqueMemberError, build_reconcile_deps, build_signed_intent_for_form,
    into_shared_payment_port, into_shared_store_port, poll_ready_future, setup_stage_in_substitute,
};
use super::{
    PaymentReconcileOutcome, PaymentReconcileParamsOverrides, PaymentReconcilePayloadOverrides,
    build_payment_reconcile_params, build_payment_reconcile_payload, reconcile_payment_lease,
};

const fn eip155_release_form() -> PaymentInputFormDescriptor {
    PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    }
}

const fn eip155_refund_form(trigger: ExpiryRefundTrigger) -> PaymentInputFormDescriptor {
    PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: trigger,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    }
}

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-OBSERVED-DEADLINE-ELAPSED@v2
/// Contract: ReleaseOnDelivery observing a lapsed ProvisionalLocked snapshot settles DeadlineElapsedUnfulfilled without invoking IPaymentPort::invoke and returns recovered_inputs: None.
/// Arrange: lapsed ReleaseOnDelivery lease in real IdempotencyStorePortSubstitute paired with ProvisionalLocked snapshot at observed_at_unix_seconds == expiry_window.expires_at_unix_seconds().
/// Act: invoke reconcile_payment_lease.
/// Assert: returns Ok(SettledObservedFailure) with DeadlineElapsedUnfulfilled, reclaimed fencing token, recovered_inputs == None, and zero invoke calls.
#[test]
fn reconcile_settles_deadline_elapsed_on_lapsed_delivery_release() {
    // Arrange
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
        payment_plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
        input_form: Some(eip155_release_form()),
        observed_at_unix_seconds: Some(1_700_003_600),
        ..Default::default()
    });
    let fixture = setup_stage_in_substitute(&params, &payload, true);
    let snapshot = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lock_id: Some(payload.lock_id),
        lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
        observed_at_unix_seconds: Some(1_700_003_600),
        ..Default::default()
    });
    let payment_port = ScriptedPaymentPort::new(vec![Ok(snapshot.clone())], Vec::new());
    let deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(fixture.substitute),
    );

    // Act
    let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));

    // Assert
    match res {
        Ok(PaymentReconcileOutcome::SettledObservedFailure(obs)) => {
            assert_eq!(obs.lock_id, payload.lock_id);
            assert_eq!(obs.operation_kind, PaymentOperationKind::ReleaseOnDelivery);
            assert_eq!(obs.observed_snapshot, snapshot);
            assert_eq!(
                obs.observed_settlement.observation().fact_kind(),
                ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
            );
            assert_eq!(
                obs.observed_settlement.fencing_token(),
                fixture.reclaimed_token
            );
            assert_eq!(obs.previous_lapsed_token, fixture.initial_token);
            assert!(obs.recovered_inputs.is_none());
        }
        other => {
            panic!("expected DeadlineElapsedUnfulfilled SettledObservedFailure, got {other:?}")
        }
    }
    assert_eq!(payment_port.invoke_calls(), 0);
} // reconcile_settles_deadline_elapsed_on_lapsed_delivery_release

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-OBSERVED-COUNTERPARTY-OCCUPIED
/// Contract: (ReleaseOnDelivery, RefundedToBuyer) and (RefundOnExpiry, ReleasedToSeller) settle CounterpartyStateOccupied in idempotency-store-port with recovered_inputs: None and zero IPaymentPort::invoke calls.
/// Arrange: lapsed ReleaseOnDelivery (observing RefundedToBuyer) and RefundOnExpiry (observing ReleasedToSeller) stages in real IdempotencyStorePortSubstitute.
/// Act: invoke reconcile_payment_lease on both conflicting terminal states.
/// Assert: both return Ok(SettledObservedFailure) with CounterpartyStateOccupied, recovered_inputs == None, and zero invoke calls.
#[test]
fn reconcile_settles_counterparty_occupied_on_conflicting_terminal_states() {
    // Arrange
    let cases = [
        (
            PaymentOperationKind::ReleaseOnDelivery,
            eip155_release_form(),
            PaymentLockLifecycleState::RefundedToBuyer,
        ),
        (
            PaymentOperationKind::RefundOnExpiry,
            eip155_refund_form(ExpiryRefundTrigger::DeadlineLapsed),
            PaymentLockLifecycleState::ReleasedToSeller,
        ),
    ];

    // Act & Assert
    for (op_kind, input_form, state) in cases {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
            payment_plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
                operation_kind: Some(op_kind),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
            input_form: Some(input_form),
            ..Default::default()
        });
        let fixture = setup_stage_in_substitute(&params, &payload, true);
        let snapshot = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
            lock_id: Some(payload.lock_id),
            lifecycle_state: Some(state),
            ..Default::default()
        });
        let payment_port = ScriptedPaymentPort::new(vec![Ok(snapshot)], Vec::new());
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(Arc::clone(&payment_port)),
            into_shared_store_port(fixture.substitute),
        );
        let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));
        match res {
            Ok(PaymentReconcileOutcome::SettledObservedFailure(obs)) => {
                assert_eq!(obs.operation_kind, op_kind);
                assert_eq!(
                    obs.observed_settlement.observation().fact_kind(),
                    ObservedSettlementFactKind::CounterpartyStateOccupied
                );
                assert!(obs.recovered_inputs.is_none());
            }
            other => {
                panic!("expected CounterpartyStateOccupied SettledObservedFailure, got {other:?}")
            }
        }
        assert_eq!(payment_port.invoke_calls(), 0);
    }
} // reconcile_settles_counterparty_occupied_on_conflicting_terminal_states

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-OBSERVED-NO-EFFECT-PREMATURE-OR-REPLAY-ONLY
/// Contract: premature DeadlineLapsed RefundOnExpiry ahead of expiry and IdempotentReplayOnly on unapplied operations settle NoEffectObserved and move the custodied SignedIntentProduct out once inside UnconsumedPaymentInputs.
/// Arrange: (1) premature RefundOnExpiry DeadlineLapsed on unlapsed ProvisionalLocked, and (2) IdempotentReplayOnly CreateLock on Absent, both backed by real IdempotencyStorePortSubstitute holding one custodied EvmEip712 SignedIntentProduct.
/// Act: invoke reconcile_payment_lease on both cases.
/// Assert: both settle NoEffectObserved, recover exact constant-time-equal EvmEip712 UnconsumedPaymentInputs by move, and make zero IPaymentPort::invoke calls.
#[test]
fn reconcile_settles_no_effect_and_recovers_single_use_intent_for_premature_or_replay_only() {
    // Arrange
    let expected_unconsumed =
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent: build_signed_intent_for_form(SignedIntentFormDescriptor::EvmEip712),
        });

    // Case 1: premature RefundOnExpiry DeadlineLapsed before expiry
    let refund_params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
        payment_plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            operation_kind: Some(PaymentOperationKind::RefundOnExpiry),
            ..Default::default()
        })),
        ..Default::default()
    });
    let refund_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
        input_form: Some(eip155_refund_form(ExpiryRefundTrigger::DeadlineLapsed)),
        observed_at_unix_seconds: Some(1_700_003_599),
        ..Default::default()
    });
    let refund_fixture = setup_stage_in_substitute(&refund_params, &refund_payload, true);
    let unlapsed_snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lock_id: Some(refund_payload.lock_id),
        lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
        observed_at_unix_seconds: Some(1_700_003_599),
        ..Default::default()
    });
    let refund_port = ScriptedPaymentPort::new(vec![Ok(unlapsed_snap)], Vec::new());
    let refund_deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
        into_shared_payment_port(Arc::clone(&refund_port)),
        into_shared_store_port(refund_fixture.substitute),
    );

    // Case 2: CreateLock with IdempotentReplayOnly on Absent
    let lock_params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let lock_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let lock_fixture = setup_stage_in_substitute(&lock_params, &lock_payload, true);
    let mut replay_only_decl =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let _ = replay_only_decl.crash_repetition_by_operation.insert(
        PaymentOperationKind::CreateLock,
        PaymentCrashRepetitionPolicy::IdempotentReplayOnly,
    );
    let absent_snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lock_id: Some(lock_payload.lock_id),
        lifecycle_state: Some(PaymentLockLifecycleState::Absent),
        ..Default::default()
    });
    let lock_port = ScriptedPaymentPort::new(vec![Ok(absent_snap)], Vec::new());
    let lock_deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        replay_only_decl,
        into_shared_payment_port(Arc::clone(&lock_port)),
        into_shared_store_port(lock_fixture.substitute),
    );

    // Act
    let refund_res = poll_ready_future(reconcile_payment_lease(
        &refund_deps,
        refund_params,
        refund_payload,
    ));
    let lock_res = poll_ready_future(reconcile_payment_lease(
        &lock_deps,
        lock_params,
        lock_payload,
    ));

    // Assert
    for res in [refund_res, lock_res] {
        match res {
            Ok(PaymentReconcileOutcome::SettledObservedFailure(obs)) => {
                assert_eq!(
                    obs.observed_settlement.observation().fact_kind(),
                    ObservedSettlementFactKind::NoEffectObserved
                );
                assert_eq!(obs.recovered_inputs.as_ref(), Some(&expected_unconsumed));
            }
            other => panic!("expected NoEffectObserved SettledObservedFailure, got {other:?}"),
        }
    }
    assert_eq!(refund_port.invoke_calls(), 0);
    assert_eq!(lock_port.invoke_calls(), 0);
} // reconcile_settles_no_effect_and_recovers_single_use_intent_for_premature_or_replay_only

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-INVOKE-VALUE-REFUSAL-NO-EFFECT
/// Contract: when IPaymentPort::invoke(ResumeByKey) returns ValueRefusal, reconcile_payment_lease settles data-only NoEffectObserved carrying zero error text or codes and recovers the custodied SignedIntentProduct once by move.
/// Arrange: lapsed CreateLock lease on Absent snapshot with ScriptedPaymentPort returning ValueRefusal carrying a secret-tagged opaque error message.
/// Act: invoke reconcile_payment_lease.
/// Assert: returns Ok(SettledObservedFailure) with NoEffectObserved, exact recovered EvmEip712 UnconsumedPaymentInputs, and zero error text inside observed_fact_bytes.
#[test]
fn reconcile_settles_no_effect_on_invoke_value_refusal_without_storing_error_text() {
    // Arrange
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let fixture = setup_stage_in_substitute(&params, &payload, true);
    let absent_snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lock_id: Some(payload.lock_id),
        lifecycle_state: Some(PaymentLockLifecycleState::Absent),
        ..Default::default()
    });
    let refusal_err = PaymentError::try_from_member_source(PaymentMemberErrorParams {
        disposition: PaymentDisposition::ValueRefusal,
        member_id: Some(PaymentIdentifier::Native),
        operation_kind: Some(PaymentOperationKind::CreateLock),
        lock_id: Some(payload.lock_id),
        source: Box::new(TestOpaqueMemberError {
            label: "INSUFFICIENT_BALANCE_MUST_NOT_BE_STORED",
        }),
        unconsumed_inputs: None,
    })
    .expect("valid ValueRefusal PaymentError");
    let payment_port = ScriptedPaymentPort::new(vec![Ok(absent_snap)], vec![Err(refusal_err)]);
    let deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(fixture.substitute),
    );
    let expected_unconsumed =
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent: build_signed_intent_for_form(SignedIntentFormDescriptor::EvmEip712),
        });

    // Act
    let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));

    // Assert
    match res {
        Ok(PaymentReconcileOutcome::SettledObservedFailure(obs)) => {
            assert_eq!(
                obs.observed_settlement.observation().fact_kind(),
                ObservedSettlementFactKind::NoEffectObserved
            );
            assert_eq!(obs.recovered_inputs.as_ref(), Some(&expected_unconsumed));
            let fact_str = String::from_utf8_lossy(
                obs.observed_settlement.observation().observed_fact_bytes(),
            );
            assert!(!fact_str.contains("INSUFFICIENT_BALANCE"));
        }
        other => panic!("expected NoEffectObserved SettledObservedFailure, got {other:?}"),
    }
    assert_eq!(payment_port.invoke_calls(), 1);
    assert_eq!(
        payment_port.last_fencing_token(),
        Some(fixture.reclaimed_token)
    );
    assert_eq!(payment_port.last_fingerprint(), Some(fixture.fingerprint));
} // reconcile_settles_no_effect_on_invoke_value_refusal_without_storing_error_text

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-INVOKE-REPLAYED-FAILURE-SETTLED
/// Contract: when IPaymentPort::invoke(ResumeByKey) returns SettledPostEffectFailure with PaymentRefusalDetail::ReplayedFailure, reconcile_payment_lease settles outcome.observation() at reconciled_at.max(observed_at), recovering the single-use intent only on NoEffectObserved.
/// Arrange: two lapsed CreateLock leases where invoke returns SettledPostEffectFailure ReplayedFailure with (1) NoEffectObserved observed later than reconciled_at and (2) RevertedOnServiceState observed earlier.
/// Act: invoke reconcile_payment_lease on both cases.
/// Assert: both settle the exact observation bytes at max(reconciled_at, observed_at), NoEffectObserved recovers EvmEip712 UnconsumedPaymentInputs, and RevertedOnServiceState yields recovered_inputs == None.
#[test]
fn reconcile_settles_replayed_failure_observation_from_invoke() {
    // Arrange
    let expected_unconsumed =
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent: build_signed_intent_for_form(SignedIntentFormDescriptor::EvmEip712),
        });
    let base_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let later_obs_ts = base_payload.reconciled_at_unix_millis.saturating_add(2_500);
    let earlier_obs_ts = base_payload.reconciled_at_unix_millis.saturating_sub(100);
    let cases = [
        (
            ObservedSettlementFactKind::NoEffectObserved,
            later_obs_ts,
            later_obs_ts,
            b"tx-not-mined".to_vec(),
            true,
        ),
        (
            ObservedSettlementFactKind::RevertedOnServiceState,
            earlier_obs_ts,
            base_payload.reconciled_at_unix_millis,
            b"evm-revert-fact".to_vec(),
            false,
        ),
    ];

    // Act & Assert
    for (fact_kind, obs_ts, expected_settled_ts, fact_bytes, expect_recovery) in cases {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
        let fixture = setup_stage_in_substitute(&params, &base_payload, true);
        let absent_snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
            lock_id: Some(base_payload.lock_id),
            lifecycle_state: Some(PaymentLockLifecycleState::Absent),
            ..Default::default()
        });
        let observation =
            ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind,
                observed_at_unix_millis: obs_ts,
                observed_fact_bytes: fact_bytes.clone(),
            })
            .expect("valid ObservedServiceSettlement");
        let replayed_outcome =
            ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token: fixture.reclaimed_token,
                settled_at_unix_millis: obs_ts,
                observation,
            })
            .expect("valid ObservedSettlementOutcome");
        let invoke_err = PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
            disposition: PaymentDisposition::SettledPostEffectFailure,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: Some(PaymentOperationKind::CreateLock),
            lock_id: Some(base_payload.lock_id),
            detail: PaymentRefusalDetail::ReplayedFailure {
                outcome: replayed_outcome,
            },
            unconsumed_inputs: None,
        })
        .expect("valid ReplayedFailure PaymentError");
        let payment_port = ScriptedPaymentPort::new(vec![Ok(absent_snap)], vec![Err(invoke_err)]);
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(payment_port),
            into_shared_store_port(fixture.substitute),
        );
        let res = poll_ready_future(reconcile_payment_lease(&deps, params, base_payload));
        match res {
            Ok(PaymentReconcileOutcome::SettledObservedFailure(obs)) => {
                assert_eq!(obs.observed_settlement.observation().fact_kind(), fact_kind);
                assert_eq!(
                    obs.observed_settlement.observation().observed_fact_bytes(),
                    fact_bytes.as_slice()
                );
                assert_eq!(
                    obs.observed_settlement.settled_at_unix_millis(),
                    expected_settled_ts
                );
                if expect_recovery {
                    assert_eq!(obs.recovered_inputs.as_ref(), Some(&expected_unconsumed));
                } else {
                    assert!(obs.recovered_inputs.is_none());
                }
            }
            other => panic!("expected SettledObservedFailure, got {other:?}"),
        }
    }
} // reconcile_settles_replayed_failure_observation_from_invoke
