//! Unit tests for non-conformant released single-use custody preservation in [`super::reconcile_payment_lease`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, SettlementOutcomeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    ObservedSettlementOutcomeFormParams, SingleUseCustodySlotForm, SingleUseCustodySlotOverrides,
    build_single_use_custody_slot,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageOutcomeSettledResponseOverrides,
    build_stage_outcome_settled_response,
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
    ExpiryRefundTrigger, PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockLifecycleState,
    PaymentLockStatusSnapshotOverrides, PaymentMemberDeclarationOverrides, PaymentOperationKind,
    PaymentPlanParamsOverrides, build_payment_lock_status_snapshot,
    build_payment_member_declaration, build_payment_plan_params,
};

use super::test_support_ports::{
    OverrideStorePort, ScriptedPaymentPort, build_reconcile_deps, into_shared_payment_port,
    into_shared_store_port, poll_ready_future, setup_stage_in_substitute,
};
use super::{
    PaymentReconcileError, PaymentReconcileParamsOverrides, PaymentReconcilePayloadOverrides,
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

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-NON-CONFORMANT-RELEASED-CUSTODY
/// Contract: reconcile_payment_lease refuses non-conformant released_unconsumed_inputs on ObservedServiceSettlement (non-empty on non-NoEffectObserved, non-signed_intents partition, >1 signed_intents, or wrong SignedIntentFormDescriptor) while preserving every single-use wrapper intact inside NonConformantReleasedCustody.
/// Arrange: four OverrideStorePort responses returning StageOutcomeSettled with (1) a released signed intent on DeadlineElapsedUnfulfilled, (2) a raw_wrappers partition on NoEffectObserved, (3) two signed_intents on NoEffectObserved, and (4) a PqNativeMlDsa87 signed intent for an EvmEip712 stage.
/// Act: invoke reconcile_payment_lease on all four cases.
/// Assert: every case returns Err(NonConformantReleasedCustody) preserving the exact slot count and intact move-only single-use wrappers.
#[test]
fn reconcile_preserves_non_conformant_released_custody_without_dropping_wrappers() {
    // Arrange
    let raw_slot_form =
        SingleUseCustodySlotForm::RawWrapper(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 8,
            },
        });
    let evm_intent_slot_form =
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712);
    let pq_intent_slot_form =
        SingleUseCustodySlotForm::SignedIntent(SignedIntentFormDescriptor::PqNativeMlDsa87);

    let cases = [
        (
            "non_empty_on_deadline_elapsed_unfulfilled",
            PaymentOperationKind::ReleaseOnDelivery,
            eip155_release_form(),
            1_700_003_600_u64,
            ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(evm_intent_slot_form),
                    ..Default::default()
                },
            )]),
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(evm_intent_slot_form),
                    ..Default::default()
                },
            )]),
            1_usize,
        ),
        (
            "raw_wrapper_partition_on_no_effect_observed",
            PaymentOperationKind::RefundOnExpiry,
            eip155_refund_form(ExpiryRefundTrigger::DeadlineLapsed),
            1_700_003_599_u64,
            ObservedSettlementFactKind::NoEffectObserved,
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(raw_slot_form),
                    ..Default::default()
                },
            )]),
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(raw_slot_form),
                    ..Default::default()
                },
            )]),
            1_usize,
        ),
        (
            "two_signed_intents_on_no_effect_observed",
            PaymentOperationKind::RefundOnExpiry,
            eip155_refund_form(ExpiryRefundTrigger::DeadlineLapsed),
            1_700_003_599_u64,
            ObservedSettlementFactKind::NoEffectObserved,
            RecoveredSingleUseInputs::from_custody_slots(vec![
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(evm_intent_slot_form),
                    ..Default::default()
                }),
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: Some(evm_intent_slot_form),
                    ..Default::default()
                }),
            ]),
            RecoveredSingleUseInputs::from_custody_slots(vec![
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(evm_intent_slot_form),
                    ..Default::default()
                }),
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: Some(evm_intent_slot_form),
                    ..Default::default()
                }),
            ]),
            2_usize,
        ),
        (
            "wrong_signed_intent_form_on_no_effect_observed",
            PaymentOperationKind::RefundOnExpiry,
            eip155_refund_form(ExpiryRefundTrigger::DeadlineLapsed),
            1_700_003_599_u64,
            ObservedSettlementFactKind::NoEffectObserved,
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(pq_intent_slot_form),
                    ..Default::default()
                },
            )]),
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(pq_intent_slot_form),
                    ..Default::default()
                },
            )]),
            1_usize,
        ),
    ];

    let mut prepared_cases = Vec::with_capacity(cases.len());
    for (
        case_name,
        operation_kind,
        input_form,
        observed_at_unix_seconds,
        fact_kind,
        released_unconsumed_inputs,
        expected_released,
        expected_total,
    ) in cases
    {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
            payment_plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
                operation_kind: Some(operation_kind),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
            input_form: Some(input_form),
            observed_at_unix_seconds: Some(observed_at_unix_seconds),
            ..Default::default()
        });
        let fixture = setup_stage_in_substitute(&params, &payload, true);
        let stage_key = payload.execution_key.into_stage_idempotency_key();
        let resp = build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace: params
                    .idempotency_store_params
                    .plan_params
                    .namespace()
                    .clone(),
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                    ObservedSettlementOutcomeFormParams {
                        minimum_record_version: SettlementOutcomeRecordVersion::V1,
                        allowed_fact_kind: Some(fact_kind),
                    },
                ),
            }),
            stage_key: Some(stage_key),
            settled_fencing_token: Some(fixture.reclaimed_token),
            outcome_kind: Some(SettlementOutcomeKind::ObservedServiceSettlement),
            observed_fact_kind: Some(Some(fact_kind)),
            settled_at_unix_millis: Some(payload.reconciled_at_unix_millis),
            retention_expires_at_unix_millis: Some(
                payload.reconciled_at_unix_millis.saturating_add(60_000),
            ),
            released_unconsumed_inputs: Some(released_unconsumed_inputs),
            ..Default::default()
        });
        let snapshot = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
            lock_id: Some(payload.lock_id),
            lifecycle_state: Some(PaymentLockLifecycleState::ProvisionalLocked),
            observed_at_unix_seconds: Some(observed_at_unix_seconds),
            ..Default::default()
        });
        let store = OverrideStorePort::new(
            Arc::clone(&fixture.substitute),
            IdempotencyStoreOperationKind::SettleStageOutcome,
            vec![Ok(IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                resp,
            )))],
        );
        let deps = build_reconcile_deps(
            PaymentIdentifier::Native,
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default()),
            into_shared_payment_port(ScriptedPaymentPort::new(vec![Ok(snapshot)], Vec::new())),
            into_shared_store_port(store),
        );
        prepared_cases.push((
            case_name,
            deps,
            params,
            payload,
            expected_released,
            expected_total,
        ));
    }

    // Act
    let mut outcomes = Vec::with_capacity(prepared_cases.len());
    for (case_name, deps, params, payload, expected_released, expected_total) in prepared_cases {
        let lock_id = payload.lock_id;
        let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));
        outcomes.push((case_name, lock_id, res, expected_released, expected_total));
    }

    // Assert
    for (case_name, lock_id, res, expected_released, expected_total) in outcomes {
        assert_eq!(
            res,
            Err(PaymentReconcileError::NonConformantReleasedCustody {
                lock_id,
                released_inputs: Box::new(expected_released),
            }),
            "case {case_name}"
        );
        if let Err(PaymentReconcileError::NonConformantReleasedCustody {
            released_inputs, ..
        }) = res
        {
            assert_eq!(
                released_inputs.total_slot_count(),
                expected_total,
                "case {case_name}"
            );
        }
    }
} // reconcile_preserves_non_conformant_released_custody_without_dropping_wrappers
