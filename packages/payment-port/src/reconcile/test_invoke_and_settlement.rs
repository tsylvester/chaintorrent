//! Unit tests for `IPaymentPort::invoke(ResumeByKey)` error propagation, settlement output conformance, and existing-external-state settlement in [`super::reconcile_payment_lease`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::error::IdempotencyStoreRefusalKind;
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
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
    ExpiryRefundTrigger, PAYMENT_LOCK_ID_BYTES, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockIdConstructorParamsOverrides, PaymentLockLifecycleState,
    PaymentLockReceiptOverrides, PaymentLockStatusSnapshotOverrides,
    PaymentMemberDeclarationOverrides, PaymentOperationKind, PaymentPlanParamsOverrides,
    PaymentRefundReceiptOverrides, PaymentReleaseReceiptOverrides, PaymentSettlementOutput,
    build_payment_lock_id, build_payment_lock_receipt, build_payment_lock_status_snapshot,
    build_payment_member_declaration, build_payment_plan_params, build_payment_refund_receipt,
    build_payment_release_receipt,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentReceiptSlot,
};

use super::test_support_ports::{
    ScriptedPaymentPort, TestOpaqueMemberError, build_conformant_output_envelope,
    build_reconcile_deps, into_shared_payment_port, into_shared_store_port, poll_ready_future,
    setup_stage_in_substitute,
};
use super::{
    PaymentReconcileError, PaymentReconcileOutcome, PaymentReconcileParamsOverrides,
    PaymentReconcilePayloadOverrides, build_payment_reconcile_params,
    build_payment_reconcile_payload, reconcile_payment_lease,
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

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-INVOKE-PAYMENT-ERROR-PROPAGATED@v2
/// Contract: when IPaymentPort::invoke(ResumeByKey) fails with PreEffectFailure, AmbiguousInFlightFailure, or SettledPostEffectFailure lacking PaymentRefusalDetail::ReplayedFailure, reconcile_payment_lease leaves the store lease unsettled and propagates PaymentError unchanged with its opaque member source intact.
/// Arrange: three lapsed CreateLock leases where invoke fails with PreEffectFailure, AmbiguousInFlightFailure, and member-source SettledPostEffectFailure carrying TestOpaqueMemberError.
/// Act: invoke reconcile_payment_lease across all three dispositions and inspect the substitute snapshot.
/// Assert: every call returns exact Err(PaymentPort) with downcastable TestOpaqueMemberError and leaves the stage in-flight unsettled in idempotency-store-port.
#[test]
fn reconcile_propagates_transient_ambiguous_and_non_replayed_invoke_errors() {
    // Arrange
    let cases = [
        (PaymentDisposition::PreEffectFailure, "invoke-pre-effect"),
        (
            PaymentDisposition::AmbiguousInFlightFailure,
            "invoke-ambiguous",
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            "invoke-post-effect-opaque",
        ),
    ];

    // Act & Assert
    for (disposition, label) in cases {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
        let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
        let fixture = setup_stage_in_substitute(&params, &payload, true);
        let absent_snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
            lock_id: Some(payload.lock_id),
            lifecycle_state: Some(PaymentLockLifecycleState::Absent),
            ..Default::default()
        });
        let invoke_err = PaymentError::try_from_member_source(PaymentMemberErrorParams {
            disposition,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: Some(PaymentOperationKind::CreateLock),
            lock_id: Some(payload.lock_id),
            source: Box::new(TestOpaqueMemberError { label }),
            unconsumed_inputs: None,
        })
        .expect("valid PaymentError");
        let expected_err = PaymentError::try_from_member_source(PaymentMemberErrorParams {
            disposition,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: Some(PaymentOperationKind::CreateLock),
            lock_id: Some(payload.lock_id),
            source: Box::new(TestOpaqueMemberError { label }),
            unconsumed_inputs: None,
        })
        .expect("valid expected PaymentError");
        let payment_port = ScriptedPaymentPort::new(vec![Ok(absent_snap)], vec![Err(invoke_err)]);
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(payment_port),
            into_shared_store_port(Arc::clone(&fixture.substitute)),
        );
        let res = poll_ready_future(reconcile_payment_lease(&deps, params.clone(), payload));
        assert_eq!(
            res,
            Err(PaymentReconcileError::PaymentPort(Box::new(expected_err)))
        );
        if let Err(PaymentReconcileError::PaymentPort(err)) = res {
            assert_eq!(
                err.downcast_member_source::<TestOpaqueMemberError>(),
                Some(&TestOpaqueMemberError { label })
            );
        }
        let store_snap = fixture.substitute.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload {},
        );
        assert_eq!(store_snap.stage_record_count, 1);
        let follow_up = poll_ready_future(reconcile_payment_lease(&deps, params, payload));
        assert!(matches!(
            follow_up,
            Err(PaymentReconcileError::IdempotencyStore(err))
                if err.refusal_kind() == Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
        ));
    }
} // reconcile_propagates_transient_ambiguous_and_non_replayed_invoke_errors

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-NON-CONFORMANT-SETTLEMENT-OUTPUT
/// Contract: reconcile_payment_lease refuses non-conformant PaymentSettlementOutput from IPaymentPort::invoke(ResumeByKey) fail-closed ahead of SettleStageOutcome (wrong output_form, wrong lock_id, wrong fencing_token, pre-issue settled_at_unix_millis, ObservedSettlement envelope arm, or mismatched OutputProducts slot form).
/// Arrange: six lapsed CreateLock leases with corrupted PaymentSettlementOutput values failing each conformance check.
/// Act: invoke reconcile_payment_lease on all six cases and inspect substitute state.
/// Assert: every case returns exact NonConformantSettlementOutput { lock_id, rejected_slot } (OutputForm or OutcomeEnvelope) and leaves the store lease unsettled.
#[test]
fn reconcile_refuses_non_conformant_settlement_outputs_ahead_of_store_settle() {
    // Arrange
    let base_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let wrong_lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
        bytes: Some([0x88_u8; PAYMENT_LOCK_ID_BYTES]),
    });
    let issued = base_payload.execution_key.issued_at_unix_millis();

    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let sample_fixture = setup_stage_in_substitute(&params, &base_payload, true);
    let good_token = sample_fixture.reclaimed_token;
    let stale_token = sample_fixture.initial_token;

    let observed_envelope =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: good_token,
            settled_at_unix_millis: base_payload.reconciled_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(
                ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    observed_at_unix_millis: base_payload.reconciled_at_unix_millis,
                    observed_fact_bytes: Vec::new(),
                })
                .expect("valid observed settlement"),
            ),
        })
        .expect("valid observed envelope");
    let two_slot_envelope =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: good_token,
            settled_at_unix_millis: base_payload.reconciled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![
                    SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                        slot_index: 0,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        encoded_bytes: vec![0x01],
                    })
                    .expect("valid slot 0"),
                    SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                        slot_index: 1,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        encoded_bytes: vec![0x02],
                    })
                    .expect("valid slot 1"),
                ],
            },
        })
        .expect("valid two-slot envelope");

    let cases = [
        (
            PaymentSettlementOutput::Released(Box::new(build_payment_release_receipt(
                PaymentReleaseReceiptOverrides {
                    lock_id: Some(base_payload.lock_id),
                    outcome_envelope: Some(build_conformant_output_envelope(
                        SettlementOutcomeRecordVersion::V1,
                        good_token,
                        base_payload.reconciled_at_unix_millis,
                    )),
                    ..Default::default()
                },
            ))),
            PaymentReceiptSlot::OutputForm,
        ),
        (
            PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(
                PaymentLockReceiptOverrides {
                    lock_id: Some(wrong_lock_id),
                    outcome_envelope: Some(build_conformant_output_envelope(
                        SettlementOutcomeRecordVersion::V1,
                        good_token,
                        base_payload.reconciled_at_unix_millis,
                    )),
                    ..Default::default()
                },
            ))),
            PaymentReceiptSlot::OutputForm,
        ),
        (
            PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(
                PaymentLockReceiptOverrides {
                    lock_id: Some(base_payload.lock_id),
                    outcome_envelope: Some(build_conformant_output_envelope(
                        SettlementOutcomeRecordVersion::V1,
                        stale_token,
                        base_payload.reconciled_at_unix_millis,
                    )),
                    ..Default::default()
                },
            ))),
            PaymentReceiptSlot::OutcomeEnvelope,
        ),
        (
            PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(
                PaymentLockReceiptOverrides {
                    lock_id: Some(base_payload.lock_id),
                    outcome_envelope: Some(build_conformant_output_envelope(
                        SettlementOutcomeRecordVersion::V1,
                        good_token,
                        issued.saturating_sub(1),
                    )),
                    ..Default::default()
                },
            ))),
            PaymentReceiptSlot::OutcomeEnvelope,
        ),
        (
            PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(
                PaymentLockReceiptOverrides {
                    lock_id: Some(base_payload.lock_id),
                    outcome_envelope: Some(observed_envelope),
                    ..Default::default()
                },
            ))),
            PaymentReceiptSlot::OutcomeEnvelope,
        ),
        (
            PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(
                PaymentLockReceiptOverrides {
                    lock_id: Some(base_payload.lock_id),
                    outcome_envelope: Some(two_slot_envelope),
                    ..Default::default()
                },
            ))),
            PaymentReceiptSlot::OutcomeEnvelope,
        ),
    ];

    // Act & Assert
    for (bad_output, rejected_slot) in cases {
        let case_params =
            build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
        let fixture = setup_stage_in_substitute(&case_params, &base_payload, true);
        let snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
            lock_id: Some(base_payload.lock_id),
            lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
            ..Default::default()
        });
        let payment_port = ScriptedPaymentPort::new(vec![Ok(snap)], vec![Ok(bad_output)]);
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(payment_port),
            into_shared_store_port(Arc::clone(&fixture.substitute)),
        );
        let res = poll_ready_future(reconcile_payment_lease(
            &deps,
            case_params.clone(),
            base_payload,
        ));
        assert_eq!(
            res,
            Err(PaymentReconcileError::NonConformantSettlementOutput {
                lock_id: base_payload.lock_id,
                rejected_slot,
            })
        );
        let store_snap = fixture.substitute.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload {},
        );
        assert_eq!(store_snap.stage_record_count, 1);
        let follow_up =
            poll_ready_future(reconcile_payment_lease(&deps, case_params, base_payload));
        assert!(matches!(
            follow_up,
            Err(PaymentReconcileError::IdempotencyStore(err))
                if err.refusal_kind() == Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
        ));
    }
} // reconcile_refuses_non_conformant_settlement_outputs_ahead_of_store_settle

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-EXISTING-EXTERNAL-STATE-SETTLED@v2
/// Contract: when the valid matching external snapshot already reached the operation's target state across CreateLock (ProvisionalLocked), ReleaseOnDelivery (ReleasedToSeller), or RefundOnExpiry (RefundedToBuyer), reconcile_payment_lease invokes ResumeByKey, settles OutputProducts in idempotency-store-port, and sets resumed_from_existing_external_state = true.
/// Arrange: lapsed CreateLock, ReleaseOnDelivery, and RefundOnExpiry leases in real IdempotencyStorePortSubstitute paired with already-applied external snapshots and conformant receipts.
/// Act: invoke reconcile_payment_lease across all three operations and inspect store state.
/// Assert: every case returns Ok(ReconciledOutput) with resumed_from_existing_external_state == true, settled_fencing_token == reclaimed_token, previous_lapsed_token == initial_token, stage_record_count == 1, follow-up AlreadySettledReplay, and payment_port.invoke_calls() == 1.
#[test]
fn reconcile_settles_already_applied_external_state_across_all_three_operations() {
    // Arrange
    let base_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let lock_form = base_payload.input_form;
    let release_form = eip155_release_form();
    let refund_form = eip155_refund_form(ExpiryRefundTrigger::DeadlineLapsed);

    let specs = [
        (
            PaymentOperationKind::CreateLock,
            lock_form,
            PaymentLockLifecycleState::ProvisionalLocked,
        ),
        (
            PaymentOperationKind::ReleaseOnDelivery,
            release_form,
            PaymentLockLifecycleState::ReleasedToSeller,
        ),
        (
            PaymentOperationKind::RefundOnExpiry,
            refund_form,
            PaymentLockLifecycleState::RefundedToBuyer,
        ),
    ];

    // Act & Assert
    for (op_kind, input_form, target_state) in specs {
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
        let snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
            lock_id: Some(payload.lock_id),
            lifecycle_state: Some(target_state),
            ..Default::default()
        });
        let envelope = build_conformant_output_envelope(
            SettlementOutcomeRecordVersion::V1,
            fixture.reclaimed_token,
            payload.reconciled_at_unix_millis,
        );
        let output = match op_kind {
            PaymentOperationKind::CreateLock => PaymentSettlementOutput::Locked(Box::new(
                build_payment_lock_receipt(PaymentLockReceiptOverrides {
                    lock_id: Some(payload.lock_id),
                    outcome_envelope: Some(envelope),
                    ..Default::default()
                }),
            )),
            PaymentOperationKind::ReleaseOnDelivery => PaymentSettlementOutput::Released(Box::new(
                build_payment_release_receipt(PaymentReleaseReceiptOverrides {
                    lock_id: Some(payload.lock_id),
                    outcome_envelope: Some(envelope),
                    ..Default::default()
                }),
            )),
            PaymentOperationKind::RefundOnExpiry => PaymentSettlementOutput::Refunded(Box::new(
                build_payment_refund_receipt(PaymentRefundReceiptOverrides {
                    lock_id: Some(payload.lock_id),
                    outcome_envelope: Some(envelope),
                    ..Default::default()
                }),
            )),
        };
        let payment_port =
            ScriptedPaymentPort::new(vec![Ok(snap.clone())], vec![Ok(output.clone())]);
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(Arc::clone(&payment_port)),
            into_shared_store_port(Arc::clone(&fixture.substitute)),
        );
        let res = poll_ready_future(reconcile_payment_lease(&deps, params.clone(), payload));
        match res {
            Ok(PaymentReconcileOutcome::ReconciledOutput(settled)) => {
                assert!(settled.resumed_from_existing_external_state);
                assert_eq!(settled.settlement_output, output);
                assert_eq!(settled.observed_snapshot, snap);
                assert_eq!(settled.settled_fencing_token, fixture.reclaimed_token);
                assert_eq!(settled.previous_lapsed_token, fixture.initial_token);
            }
            other => panic!("expected ReconciledOutput(resumed=true), got {other:?}"),
        }
        let store_snap = fixture.substitute.inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload {},
        );
        assert_eq!(store_snap.stage_record_count, 1);
        let replay = poll_ready_future(reconcile_payment_lease(&deps, params, payload));
        assert!(matches!(
            replay,
            Ok(PaymentReconcileOutcome::AlreadySettledReplay(_))
        ));
        assert_eq!(payment_port.invoke_calls(), 1);
    }
} // reconcile_settles_already_applied_external_state_across_all_three_operations
