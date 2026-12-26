//! Unit tests for `inspect_lock_status` errors, malformed lock snapshot refusals, and all four operator-escalation branches of [`super::reconcile_payment_lease`].

use std::sync::Arc;

use idempotency_store_port::error::IdempotencyStoreRefusalKind;
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, DigestBytes64PaymentAssetView,
    EntitlementIdFormDescriptor, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdView, PaymentAssetKindIdentifier,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_caip19_payment_asset_view,
    build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, ExpiryRefundTrigger, PAYMENT_LOCK_ID_BYTES,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockIdConstructorParamsOverrides,
    PaymentLockLifecycleState, PaymentLockStatusSnapshotOverrides,
    PaymentMemberDeclarationOverrides, PaymentOperationKind, PaymentPlanParamsOverrides,
    PublishedLockExpiryWindowConstructorParamsOverrides, build_checked_payment_amount,
    build_payment_lock_id, build_payment_lock_status_snapshot, build_payment_member_declaration,
    build_payment_plan_params, build_published_lock_expiry_window,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentReceiptSlot,
};

use super::test_support_ports::{
    ScriptedPaymentPort, TestOpaqueMemberError, build_reconcile_deps, into_shared_payment_port,
    into_shared_store_port, poll_ready_future, setup_stage_in_substitute,
};
use super::{
    PaymentReconcileError, PaymentReconcileEscalationReason, PaymentReconcileOutcome,
    PaymentReconcileParamsOverrides, PaymentReconcilePayloadOverrides,
    build_payment_reconcile_params, build_payment_reconcile_payload, reconcile_payment_lease,
};

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-INSPECT-LOCK-ERROR@v2
/// Contract: when IPaymentPort::inspect_lock_status returns Err(payment_error), reconcile_payment_lease leaves the reclaimed lease unsettled in idempotency-store-port and propagates payment_error with its opaque member source intact.
/// Arrange: lapsed CreateLock lease in real IdempotencyStorePortSubstitute paired with ScriptedPaymentPort failing inspect_lock_status with PreEffectFailure and AmbiguousInFlightFailure carrying TestOpaqueMemberError.
/// Act: invoke reconcile_payment_lease for both failure dispositions and inspect substitute snapshot.
/// Assert: both return exact Err(PaymentPort) with downcastable opaque member sources, zero invoke calls occur, and the store lease remains in-flight unsettled.
#[test]
fn reconcile_propagates_inspect_lock_status_errors_leaving_lease_unsettled() {
    // Arrange
    let cases = [
        (PaymentDisposition::PreEffectFailure, "inspect-rpc-timeout"),
        (
            PaymentDisposition::AmbiguousInFlightFailure,
            "inspect-ambiguous-rpc",
        ),
    ];

    // Act & Assert
    for (disposition, label) in cases {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
        let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
        let fixture = setup_stage_in_substitute(&params, &payload, true);
        let inspect_err = PaymentError::try_from_member_source(PaymentMemberErrorParams {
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
        let payment_port = ScriptedPaymentPort::new(vec![Err(inspect_err)], Vec::new());
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(Arc::clone(&payment_port)),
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
        assert_eq!(payment_port.inspect_calls(), 1);
        assert_eq!(payment_port.invoke_calls(), 0);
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
} // reconcile_propagates_inspect_lock_status_errors_leaving_lease_unsettled

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-MALFORMED-LOCK-SNAPSHOT
/// Contract: reconcile_payment_lease refuses structurally malformed or non-CAIP-19 adapter PaymentLockStatusSnapshots fail-closed with the exact first-matching rejected_slot (OutputForm or PaymentAsset) without invoking IPaymentPort::invoke or settling the store record.
/// Arrange: lapsed CreateLock leases paired with seven malformed snapshots (lock_id mismatch, zero observed_at_unix_seconds, Absent with Some(asset), Absent with Some(amount), ProvisionalLocked with None asset, ProvisionalLocked with Digest asset failing CAIP-19 decode_receipt, and ProvisionalLocked with None settled_tier).
/// Act: invoke reconcile_payment_lease across all seven snapshots.
/// Assert: every case returns exact MalformedLockSnapshot { lock_id, lifecycle_state, rejected_slot } with zero invoke calls.
#[test]
fn reconcile_refuses_malformed_and_non_caip19_lock_snapshots() {
    // Arrange
    let base_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let wrong_lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
        bytes: Some([0x99_u8; PAYMENT_LOCK_ID_BYTES]),
    });
    let digest_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
        view: Some(PaymentAssetIdView::Digest(DigestBytes64PaymentAssetView {
            asset_id: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
        })),
    });
    let cases = [
        (
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(wrong_lock_id),
                lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
                ..Default::default()
            }),
            PaymentLockLifecycleState::ProvisionalLocked,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                lifecycle_state: Some(PaymentLockLifecycleState::Absent),
                observed_at_unix_seconds: Some(0),
                ..Default::default()
            }),
            PaymentLockLifecycleState::Absent,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                lifecycle_state: Some(PaymentLockLifecycleState::Absent),
                payment_asset_id: Some(Some(digest_asset.clone())),
                ..Default::default()
            }),
            PaymentLockLifecycleState::Absent,
            PaymentReceiptSlot::PaymentAsset,
        ),
        (
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                lifecycle_state: Some(PaymentLockLifecycleState::Absent),
                amount: Some(Some(build_checked_payment_amount(Default::default()))),
                ..Default::default()
            }),
            PaymentLockLifecycleState::Absent,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
                payment_asset_id: Some(None),
                ..Default::default()
            }),
            PaymentLockLifecycleState::ProvisionalLocked,
            PaymentReceiptSlot::PaymentAsset,
        ),
        (
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
                payment_asset_id: Some(Some(digest_asset)),
                ..Default::default()
            }),
            PaymentLockLifecycleState::ProvisionalLocked,
            PaymentReceiptSlot::PaymentAsset,
        ),
        (
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
                settled_tier: Some(None),
                ..Default::default()
            }),
            PaymentLockLifecycleState::ProvisionalLocked,
            PaymentReceiptSlot::OutputForm,
        ),
    ];

    // Act & Assert
    for (snapshot, lifecycle_state, rejected_slot) in cases {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
        let fixture = setup_stage_in_substitute(&params, &base_payload, true);
        let payment_port = ScriptedPaymentPort::new(vec![Ok(snapshot)], Vec::new());
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(Arc::clone(&payment_port)),
            into_shared_store_port(fixture.substitute),
        );
        let res = poll_ready_future(reconcile_payment_lease(&deps, params, base_payload));
        assert_eq!(
            res,
            Err(PaymentReconcileError::MalformedLockSnapshot {
                lock_id: base_payload.lock_id,
                lifecycle_state,
                rejected_slot,
            })
        );
        assert_eq!(payment_port.invoke_calls(), 0);
    }
} // reconcile_refuses_malformed_and_non_caip19_lock_snapshots

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-ESCALATE-CONTRADICTORY-ATTRIBUTES@v2
/// Contract: reconcile_payment_lease returns EscalationRequired(LockAttributesContradictPlan) and leaves the store lease unsettled when observed external lock attributes disagree with plan CAIP-19 asset, [min, max] amount bounds, declared_amount, or max_lock_expiry_window_seconds.
/// Arrange: lapsed CreateLock leases paired with five valid snapshots contradicting (1) payment_asset_id, (2) amount < min, (3) amount > max, (4) amount != Some(declared_amount), and (5) expiry duration > max_lock_expiry_window_seconds.
/// Act: invoke reconcile_payment_lease on all five cases.
/// Assert: every case returns Ok(EscalationRequired) with LockAttributesContradictPlan, active reclaimed token, zero invoke calls, and unsettled store state.
#[test]
fn reconcile_escalates_on_contradictory_external_lock_attributes() {
    // Arrange
    let wrong_native_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: Some(PaymentAssetIdView::Caip19Native(
            build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                asset_kind: Some(PaymentAssetKindIdentifier::Native),
                asset_id: Some([0x79_u8; BYTES64_IDENTIFIER_BYTES]),
                caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
            }),
        )),
    });
    let below_min = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(500),
    });
    let above_max = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(50_000_000),
    });
    let declared_other =
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(2_000_000),
        });
    let long_expiry =
        build_published_lock_expiry_window(PublishedLockExpiryWindowConstructorParamsOverrides {
            created_at_unix_seconds: Some(1_700_000_000),
            expires_at_unix_seconds: Some(1_700_007_200),
        });
    let base_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let cases = [
        (
            base_payload,
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                payment_asset_id: Some(Some(wrong_native_asset)),
                ..Default::default()
            }),
        ),
        (
            base_payload,
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                amount: Some(Some(below_min)),
                ..Default::default()
            }),
        ),
        (
            base_payload,
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                amount: Some(Some(above_max)),
                ..Default::default()
            }),
        ),
        (
            build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
                declared_amount: Some(Some(declared_other)),
                ..Default::default()
            }),
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                ..Default::default()
            }),
        ),
        (
            base_payload,
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
                lock_id: Some(base_payload.lock_id),
                expiry_window: Some(Some(long_expiry)),
                ..Default::default()
            }),
        ),
    ];

    // Act & Assert
    for (payload, snapshot) in cases {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
        let fixture = setup_stage_in_substitute(&params, &payload, true);
        let payment_port = ScriptedPaymentPort::new(vec![Ok(snapshot.clone())], Vec::new());
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(Arc::clone(&payment_port)),
            into_shared_store_port(Arc::clone(&fixture.substitute)),
        );
        let res = poll_ready_future(reconcile_payment_lease(&deps, params.clone(), payload));
        match res {
            Ok(PaymentReconcileOutcome::EscalationRequired(esc)) => {
                assert_eq!(esc.lock_id, payload.lock_id);
                assert_eq!(esc.operation_kind, PaymentOperationKind::CreateLock);
                assert_eq!(
                    esc.reason,
                    PaymentReconcileEscalationReason::LockAttributesContradictPlan
                );
                assert_eq!(esc.observed_snapshot, snapshot);
                assert_eq!(esc.active_fencing_token, fixture.reclaimed_token);
                assert_eq!(esc.previous_lapsed_token, fixture.initial_token);
            }
            other => panic!("expected LockAttributesContradictPlan escalation, got {other:?}"),
        }
        assert_eq!(payment_port.invoke_calls(), 0);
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
} // reconcile_escalates_on_contradictory_external_lock_attributes

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-ESCALATE-TIER-BELOW-MINIMUM
/// Contract: reconcile_payment_lease returns EscalationRequired(SettlementTierBelowMinimum) when observed lock attributes match the plan but settled_tier fails satisfies_minimum(minimum_settlement_tier).
/// Arrange: Hard-tier CreateLock plan and declaration paired with a Soft-tier ProvisionalLocked external snapshot.
/// Act: invoke reconcile_payment_lease.
/// Assert: returns Ok(EscalationRequired) with SettlementTierBelowMinimum and zero invoke calls.
#[test]
fn reconcile_escalates_when_observed_settlement_tier_is_below_plan_minimum() {
    // Arrange
    let hard_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Hard,
    };
    let mut decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let _ = decl.accepted_input_forms.insert(hard_input);
    let _ = decl
        .emitted_output_forms
        .insert(hard_input.expected_output_form(
            boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion::V1,
        ));
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
        payment_plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            ..Default::default()
        })),
        ..Default::default()
    });
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
        input_form: Some(hard_input),
        ..Default::default()
    });
    let fixture = setup_stage_in_substitute(&params, &payload, true);
    let snapshot = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lock_id: Some(payload.lock_id),
        settled_tier: Some(Some(SettlementTierIdentifier::Soft)),
        ..Default::default()
    });
    let payment_port = ScriptedPaymentPort::new(vec![Ok(snapshot)], Vec::new());
    let deps = build_reconcile_deps(
        PaymentIdentifier::Native,
        decl,
        into_shared_payment_port(Arc::clone(&payment_port)),
        into_shared_store_port(fixture.substitute),
    );

    // Act
    let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));

    // Assert
    match res {
        Ok(PaymentReconcileOutcome::EscalationRequired(esc)) => {
            assert_eq!(
                esc.reason,
                PaymentReconcileEscalationReason::SettlementTierBelowMinimum
            );
            assert_eq!(esc.active_fencing_token, fixture.reclaimed_token);
        }
        other => panic!("expected SettlementTierBelowMinimum escalation, got {other:?}"),
    }
    assert_eq!(payment_port.invoke_calls(), 0);
} // reconcile_escalates_when_observed_settlement_tier_is_below_plan_minimum

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-ESCALATE-ADVANCED-PAST-LOCK
/// Contract: CreateLock reconciliation returns EscalationRequired(ExternalStateAdvancedPastLock) when external lock state is already terminal (ReleasedToSeller or RefundedToBuyer).
/// Arrange: lapsed CreateLock leases paired with valid ReleasedToSeller and RefundedToBuyer snapshots.
/// Act: invoke reconcile_payment_lease on both terminal states.
/// Assert: both return Ok(EscalationRequired) with ExternalStateAdvancedPastLock and zero invoke calls.
#[test]
fn reconcile_escalates_create_lock_when_external_state_is_already_terminal() {
    // Arrange
    let states = [
        PaymentLockLifecycleState::ReleasedToSeller,
        PaymentLockLifecycleState::RefundedToBuyer,
    ];

    // Act & Assert
    for state in states {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
        let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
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
            Ok(PaymentReconcileOutcome::EscalationRequired(esc)) => {
                assert_eq!(
                    esc.reason,
                    PaymentReconcileEscalationReason::ExternalStateAdvancedPastLock
                );
                assert_eq!(esc.observed_snapshot.lifecycle_state, state);
            }
            other => panic!("expected ExternalStateAdvancedPastLock escalation, got {other:?}"),
        }
        assert_eq!(payment_port.invoke_calls(), 0);
    }
} // reconcile_escalates_create_lock_when_external_state_is_already_terminal

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-ESCALATE-PRECONDITION-LOCK-ABSENT
/// Contract: ReleaseOnDelivery and RefundOnExpiry return EscalationRequired(PreconditionLockAbsent) when the external snapshot reports PaymentLockLifecycleState::Absent.
/// Arrange: lapsed ReleaseOnDelivery and RefundOnExpiry leases paired with valid Absent snapshots.
/// Act: invoke reconcile_payment_lease on both operations.
/// Assert: both return Ok(EscalationRequired) with PreconditionLockAbsent and zero invoke calls.
#[test]
fn reconcile_escalates_release_and_refund_when_precondition_lock_is_absent() {
    // Arrange
    let release_form = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let refund_form = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let cases = [
        (PaymentOperationKind::ReleaseOnDelivery, release_form),
        (PaymentOperationKind::RefundOnExpiry, refund_form),
    ];

    // Act & Assert
    for (op_kind, input_form) in cases {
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
            lifecycle_state: Some(PaymentLockLifecycleState::Absent),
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
            Ok(PaymentReconcileOutcome::EscalationRequired(esc)) => {
                assert_eq!(esc.operation_kind, op_kind);
                assert_eq!(
                    esc.reason,
                    PaymentReconcileEscalationReason::PreconditionLockAbsent
                );
            }
            other => panic!("expected PreconditionLockAbsent escalation, got {other:?}"),
        }
        assert_eq!(payment_port.invoke_calls(), 0);
    }
} // reconcile_escalates_release_and_refund_when_precondition_lock_is_absent
