//! Unit tests for deduplicated re-execution settlement (`resumed_from_existing_external_state = false`) across `Eip155` `Native`, `FreezeCutover`, and `ChainPq` `ContractAsset` in [`super::reconcile_payment_lease`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, EntitlementIdFormDescriptor,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    build_caip19_payment_asset_view, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_chain_pq_caip2_chain_id,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockLifecycleState,
    PaymentLockReceiptOverrides, PaymentLockStatusSnapshotOverrides,
    PaymentMemberDeclarationOverrides, PaymentOperationKind, PaymentPlanParamsOverrides,
    PaymentRefundReceiptOverrides, PaymentReleaseReceiptOverrides, PaymentSettlementOutput,
    build_payment_lock_receipt, build_payment_lock_status_snapshot,
    build_payment_member_declaration, build_payment_plan_params, build_payment_refund_receipt,
    build_payment_release_receipt,
};

use super::test_support_ports::{
    ScriptedPaymentPort, build_conformant_output_envelope, build_reconcile_deps,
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

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-REEXECUTION-SETTLED@v2
/// Contract: when the valid external snapshot shows the target effect has not yet occurred under ReconcileByKey (CreateLock on Absent, ReleaseOnDelivery on unlapsed ProvisionalLocked, RefundOnExpiry DeadlineLapsed on lapsed ProvisionalLocked, RefundOnExpiry FreezeCutover on unlapsed Eip155 ProvisionalLocked, and ContractAsset CreateLock on ChainPq), reconcile_payment_lease re-executes via ResumeByKey, settles OutputProducts, and sets resumed_from_existing_external_state = false.
/// Arrange: lapsed leases across CreateLock (Native Eip155 + ContractAsset ChainPq), ReleaseOnDelivery (unlapsed), RefundOnExpiry (lapsed DeadlineLapsed), and RefundOnExpiry (unlapsed Eip155 FreezeCutover).
/// Act: invoke reconcile_payment_lease across all five cases.
/// Assert: every case returns Ok(ReconciledOutput) with resumed_from_existing_external_state == false, ResumeByKey carrying expected_output_form, stage_record_count == 1, and follow-up AlreadySettledReplay.
#[test]
fn reconcile_reexecutes_and_settles_unapplied_operations_including_freeze_cutover_and_chain_pq() {
    // Arrange
    let freeze_form = eip155_refund_form(ExpiryRefundTrigger::FreezeCutover);
    let mut native_decl =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let _ = native_decl.accepted_input_forms.insert(freeze_form);
    let _ = native_decl
        .emitted_output_forms
        .insert(freeze_form.expected_output_form(SettlementOutcomeRecordVersion::V1));

    let base_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let eip155_cases = [
        (
            PaymentOperationKind::CreateLock,
            base_payload.input_form,
            PaymentLockLifecycleState::Absent,
            1_700_000_500_u64,
            None,
        ),
        (
            PaymentOperationKind::ReleaseOnDelivery,
            eip155_release_form(),
            PaymentLockLifecycleState::ProvisionalLocked,
            1_700_003_599_u64,
            None,
        ),
        (
            PaymentOperationKind::RefundOnExpiry,
            eip155_refund_form(ExpiryRefundTrigger::DeadlineLapsed),
            PaymentLockLifecycleState::ProvisionalLocked,
            1_700_003_600_u64,
            Some(ExpiryRefundTrigger::DeadlineLapsed),
        ),
        (
            PaymentOperationKind::RefundOnExpiry,
            freeze_form,
            PaymentLockLifecycleState::ProvisionalLocked,
            1_700_000_500_u64,
            Some(ExpiryRefundTrigger::FreezeCutover),
        ),
    ];

    // Act & Assert (Native Eip155 cases)
    for (op_kind, input_form, state, obs_secs, trigger_opt) in eip155_cases {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
            payment_plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
                operation_kind: Some(op_kind),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
            input_form: Some(input_form),
            observed_at_unix_seconds: Some(obs_secs),
            ..Default::default()
        });
        let fixture = setup_stage_in_substitute(&params, &payload, true);
        let snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
            lock_id: Some(payload.lock_id),
            lifecycle_state: Some(state),
            observed_at_unix_seconds: Some(obs_secs),
            ..Default::default()
        });
        let envelope = build_conformant_output_envelope(
            SettlementOutcomeRecordVersion::V1,
            fixture.reclaimed_token,
            payload.reconciled_at_unix_millis,
        );
        let expected_output_form =
            input_form.expected_output_form(SettlementOutcomeRecordVersion::V1);
        let output = match op_kind {
            PaymentOperationKind::CreateLock => PaymentSettlementOutput::Locked(Box::new(
                build_payment_lock_receipt(PaymentLockReceiptOverrides {
                    output_form: Some(expected_output_form),
                    lock_id: Some(payload.lock_id),
                    outcome_envelope: Some(envelope),
                    ..Default::default()
                }),
            )),
            PaymentOperationKind::ReleaseOnDelivery => PaymentSettlementOutput::Released(Box::new(
                build_payment_release_receipt(PaymentReleaseReceiptOverrides {
                    output_form: Some(expected_output_form),
                    lock_id: Some(payload.lock_id),
                    outcome_envelope: Some(envelope),
                    ..Default::default()
                }),
            )),
            PaymentOperationKind::RefundOnExpiry => PaymentSettlementOutput::Refunded(Box::new(
                build_payment_refund_receipt(PaymentRefundReceiptOverrides {
                    output_form: Some(expected_output_form),
                    lock_id: Some(payload.lock_id),
                    refund_trigger: trigger_opt,
                    outcome_envelope: Some(envelope),
                    ..Default::default()
                }),
            )),
        };
        let payment_port = ScriptedPaymentPort::new(vec![Ok(snap)], vec![Ok(output.clone())]);
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            native_decl.clone(),
            into_shared_payment_port(Arc::clone(&payment_port)),
            into_shared_store_port(Arc::clone(&fixture.substitute)),
        );
        let res = poll_ready_future(reconcile_payment_lease(&deps, params.clone(), payload));
        match res {
            Ok(PaymentReconcileOutcome::ReconciledOutput(settled)) => {
                assert!(!settled.resumed_from_existing_external_state);
                assert_eq!(settled.settlement_output, output);
                assert_eq!(settled.settled_fencing_token, fixture.reclaimed_token);
            }
            other => panic!("expected ReconciledOutput(resumed=false), got {other:?}"),
        }
        assert_eq!(
            payment_port
                .last_resume_request()
                .map(|r| r.expected_output_form),
            Some(expected_output_form)
        );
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
    }

    // ContractAsset on ChainPq (BS28 + LC-10)
    let pq_asset_key = [0x75_u8; BYTES64_IDENTIFIER_BYTES];
    let pq_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
        view: Some(PaymentAssetIdView::Caip19ContractAsset(
            build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                asset_id: Some(pq_asset_key),
                caip19_asset_type: Some("chainpq:512001/asset:0x01".to_owned()),
            }),
        )),
    });
    let pq_lock_form = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        minimum_settlement_tier: SettlementTierIdentifier::Hard,
    };
    let pq_output_form = pq_lock_form.expected_output_form(SettlementOutcomeRecordVersion::V1);
    let pq_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        supported_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::ChainPq])),
        accepted_input_forms: Some(BTreeSet::from([pq_lock_form])),
        emitted_output_forms: Some(BTreeSet::from([pq_output_form])),
        admitted_payment_assets: Some(BTreeMap::from([(pq_asset_key, pq_asset.clone())])),
        ..Default::default()
    });
    let pq_params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
        payment_plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            member_id: Some(PaymentIdentifier::ContractAsset),
            operation_kind: Some(PaymentOperationKind::CreateLock),
            chain_id: Some(
                build_chain_pq_caip2_chain_id(
                    ChainPqCaip2ChainIdConstructorParamsOverrides::default(),
                )
                .into_caip2_chain_id(),
            ),
            payment_asset_id: Some(pq_asset.clone()),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
            ..Default::default()
        })),
        ..Default::default()
    });
    let pq_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
        input_form: Some(pq_lock_form),
        ..Default::default()
    });
    let pq_fixture = setup_stage_in_substitute(&pq_params, &pq_payload, true);
    let pq_snap = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lock_id: Some(pq_payload.lock_id),
        lifecycle_state: Some(PaymentLockLifecycleState::Absent),
        ..Default::default()
    });
    let pq_receipt = build_payment_lock_receipt(PaymentLockReceiptOverrides {
        output_form: Some(pq_output_form),
        lock_id: Some(pq_payload.lock_id),
        payment_asset_id: Some(pq_asset),
        settled_tier: Some(SettlementTierIdentifier::Hard),
        outcome_envelope: Some(build_conformant_output_envelope(
            SettlementOutcomeRecordVersion::V1,
            pq_fixture.reclaimed_token,
            pq_payload.reconciled_at_unix_millis,
        )),
        ..Default::default()
    });
    let pq_port = ScriptedPaymentPort::new(
        vec![Ok(pq_snap)],
        vec![Ok(PaymentSettlementOutput::Locked(Box::new(pq_receipt)))],
    );
    let pq_deps = build_reconcile_deps(
        PaymentIdentifier::ContractAsset,
        pq_decl,
        into_shared_payment_port(Arc::clone(&pq_port)),
        into_shared_store_port(Arc::clone(&pq_fixture.substitute)),
    );
    let pq_res = poll_ready_future(reconcile_payment_lease(
        &pq_deps,
        pq_params.clone(),
        pq_payload,
    ));
    match pq_res {
        Ok(PaymentReconcileOutcome::ReconciledOutput(settled)) => {
            assert!(!settled.resumed_from_existing_external_state);
            assert_eq!(settled.settlement_output.output_form(), pq_output_form);
        }
        other => panic!("expected ChainPq ContractAsset ReconciledOutput, got {other:?}"),
    }
    assert_eq!(
        pq_port
            .last_resume_request()
            .map(|r| r.expected_output_form),
        Some(pq_output_form)
    );
    let pq_store_snap = pq_fixture.substitute.inspect_snapshot(
        InspectSubstituteSnapshotParams {
            namespace_filter: None,
        },
        InspectSubstituteSnapshotPayload {},
    );
    assert_eq!(pq_store_snap.stage_record_count, 1);
    let pq_replay = poll_ready_future(reconcile_payment_lease(&pq_deps, pq_params, pq_payload));
    assert!(matches!(
        pq_replay,
        Ok(PaymentReconcileOutcome::AlreadySettledReplay(_))
    ));
} // reconcile_reexecutes_and_settles_unapplied_operations_including_freeze_cutover_and_chain_pq
