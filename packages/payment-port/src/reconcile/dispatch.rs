//! Async lapsed-lease payment reconciliation state machine over [`idempotency_store_port::call`] and [`crate::port::IPaymentPort`] for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::SingleUseCustodySlotForm;
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::{Instrument, info_span};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentCrashRepetitionPolicy, PaymentInputFormDescriptor,
    PaymentLockLifecycleState, PaymentLockStatusQuery, PaymentLockStatusSnapshot,
    PaymentOperationKind,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot};
use crate::port::PaymentPortParams;

use super::interface::{
    PaymentReconcileDeps, PaymentReconcileError, PaymentReconcileEscalationReason,
    PaymentReconcileFuture, PaymentReconcileOutcome, PaymentReconcileParams,
    PaymentReconcilePayload, PaymentReconcileReplayOutcome, PaymentReconcileReturn,
};
use super::settlement::{
    InvokeAndSettleParams, ReclaimedLeaseContext, build_escalation, invoke_and_settle_payment,
    settle_observed_failure, synthesize_data_only_observation,
};
use super::validation::{
    ValidatedLockSnapshot, ValidatedPreDispatch, emit_call_deadline_event,
    emit_error_outcome_event, emit_lease_duration_event, emit_max_expiry_window_event,
    emit_success_outcome_event, evaluate_plan_attributes_and_tier, expect_stage_resumed_or_replay,
    validate_lock_snapshot, validate_pre_dispatch,
};

async fn settle_synthesized_observed_failure(
    deps: &PaymentReconcileDeps,
    params: &PaymentReconcileParams,
    payload: PaymentReconcilePayload,
    reclaimed: &ReclaimedLeaseContext,
    snapshot: PaymentLockStatusSnapshot,
    fact_kind: ObservedSettlementFactKind,
) -> PaymentReconcileReturn {
    let settled_at_unix_millis = payload.reconciled_at_unix_millis;
    let obs = synthesize_data_only_observation(
        params.payment_plan_params.operation_kind,
        snapshot.lifecycle_state,
        fact_kind,
        settled_at_unix_millis,
    )?;
    settle_observed_failure(
        deps,
        params,
        payload,
        reclaimed,
        snapshot,
        obs,
        settled_at_unix_millis,
    )
    .await
}

async fn execute_reconcile_payment_lease(
    deps: &PaymentReconcileDeps,
    params: PaymentReconcileParams,
    payload: PaymentReconcilePayload,
) -> PaymentReconcileReturn {
    let ValidatedPreDispatch {
        member,
        accepted_forms,
        expected_output_slots,
    } = validate_pre_dispatch(deps, &params, &payload)?;

    let stage_key = payload.execution_key.into_stage_idempotency_key();
    let lease_duration_millis = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: vec![SingleUseCustodySlotForm::SignedIntent(
            payload.input_form.signed_intent_form(),
        )],
        expected_outcome_form: params.expected_outcome_form.clone(),
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: payload.run_key,
            call_started_at_unix_millis: payload.reconciled_at_unix_millis,
        },
        operation_slots: resume_slots,
        store_payload: IdempotencyStorePayload {
            input_form: resume_input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: payload.expected_fingerprint,
                expected_outcome_form: Some(params.expected_outcome_form.clone()),
            })),
        },
    };
    let resume_output = match call_idempotency_store(
        &deps.idempotency_store,
        params.idempotency_store_params.clone(),
        resume_payload,
    )
    .await
    {
        Ok(out) => out,
        Err(store_error) => {
            if let Some(IdempotencyStoreRefusalDetail::LeaseLapsed(ctx)) =
                store_error.refusal_detail()
            {
                emit_lease_duration_event(
                    lease_duration_millis,
                    "resume_stage_lease_lapsed",
                    ctx.lapsed_fencing_token().sequence(),
                    None,
                );
            }
            return Err(PaymentReconcileError::IdempotencyStore(Box::new(
                store_error,
            )));
        }
    };
    let resumed_resp = expect_stage_resumed_or_replay(resume_output)?;
    let resumed_stage = match resumed_resp.decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            emit_success_outcome_event("already_settled_replay", "output_products", 0_u64);
            return Ok(PaymentReconcileOutcome::AlreadySettledReplay(Box::new(
                PaymentReconcileReplayOutcome {
                    lock_id: payload.lock_id,
                    operation_kind: params.payment_plan_params.operation_kind,
                    outcome_record: settled_replay.outcome_record,
                    retention_expires_at_unix_millis: settled_replay
                        .retention_expires_at_unix_millis,
                    output_slot_statuses: settled_replay.output_slot_statuses,
                },
            )));
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => resumed,
    };

    emit_lease_duration_event(
        lease_duration_millis,
        "reclaimed_lapsed_lease",
        resumed_stage.previous_lapsed_token.sequence(),
        Some(resumed_stage.active_fencing_token.sequence()),
    );
    let reclaimed = ReclaimedLeaseContext {
        stage_key,
        active_fencing_token: resumed_stage.active_fencing_token,
        previous_lapsed_token: resumed_stage.previous_lapsed_token,
        granted_at_unix_millis: resumed_stage.granted_at_unix_millis,
        lease_expires_at_unix_millis: resumed_stage.lease_expires_at_unix_millis,
        recorded_fingerprint: resumed_stage.recorded_fingerprint.composite_fingerprint(),
        recorded_deduplication: resumed_stage.recorded_deduplication,
    };
    drop(resumed_stage.in_flight_custody_slots);

    let snapshot = match member
        .port
        .inspect_lock_status(
            PaymentPortParams {
                plan_params: params.payment_plan_params.clone(),
            },
            PaymentLockStatusQuery {
                lock_id: payload.lock_id,
                observed_at_unix_seconds: payload.observed_at_unix_seconds,
            },
        )
        .await
    {
        Ok(snap) => snap,
        Err(payment_error) => {
            if matches!(
                payment_error.disposition(),
                PaymentDisposition::PreEffectFailure | PaymentDisposition::AmbiguousInFlightFailure
            ) {
                emit_call_deadline_event(
                    params.payment_plan_params.call_deadline_millis,
                    payment_error.disposition().name(),
                    "inspect_lock_status_failed",
                );
            }
            return Err(PaymentReconcileError::PaymentPort(Box::new(payment_error)));
        }
    };

    let validated_snapshot = validate_lock_snapshot(&snapshot, &params, payload.lock_id)?;
    let operation_kind = params.payment_plan_params.operation_kind;

    let present_lock = match validated_snapshot {
        ValidatedLockSnapshot::Absent => None,
        ValidatedLockSnapshot::Present(present) => {
            if let Some(reason) =
                evaluate_plan_attributes_and_tier(&present, &params, payload.declared_amount)
            {
                return Ok(build_escalation(
                    payload,
                    operation_kind,
                    reason,
                    snapshot,
                    &reclaimed,
                ));
            }
            Some(present)
        }
    };

    let replay_only = accepted_forms.crash_repetition_policy
        == PaymentCrashRepetitionPolicy::IdempotentReplayOnly;

    match (operation_kind, snapshot.lifecycle_state) {
        (PaymentOperationKind::CreateLock, PaymentLockLifecycleState::Absent) => {
            if replay_only {
                return settle_synthesized_observed_failure(
                    deps,
                    &params,
                    payload,
                    &reclaimed,
                    snapshot,
                    ObservedSettlementFactKind::NoEffectObserved,
                )
                .await;
            }
            invoke_and_settle_payment(InvokeAndSettleParams {
                deps,
                member,
                params,
                payload,
                accepted_forms,
                expected_output_slots,
                reclaimed,
                snapshot,
                resumed_from_existing_external_state: false,
                lapsed_refund_duration_seconds: None,
            })
            .await
        }
        (PaymentOperationKind::CreateLock, PaymentLockLifecycleState::ProvisionalLocked)
        | (PaymentOperationKind::ReleaseOnDelivery, PaymentLockLifecycleState::ReleasedToSeller)
        | (PaymentOperationKind::RefundOnExpiry, PaymentLockLifecycleState::RefundedToBuyer) => {
            invoke_and_settle_payment(InvokeAndSettleParams {
                deps,
                member,
                params,
                payload,
                accepted_forms,
                expected_output_slots,
                reclaimed,
                snapshot,
                resumed_from_existing_external_state: true,
                lapsed_refund_duration_seconds: None,
            })
            .await
        }
        (
            PaymentOperationKind::CreateLock,
            PaymentLockLifecycleState::ReleasedToSeller
            | PaymentLockLifecycleState::RefundedToBuyer,
        ) => Ok(build_escalation(
            payload,
            operation_kind,
            PaymentReconcileEscalationReason::ExternalStateAdvancedPastLock,
            snapshot,
            &reclaimed,
        )),
        (
            PaymentOperationKind::ReleaseOnDelivery | PaymentOperationKind::RefundOnExpiry,
            PaymentLockLifecycleState::Absent,
        ) => Ok(build_escalation(
            payload,
            operation_kind,
            PaymentReconcileEscalationReason::PreconditionLockAbsent,
            snapshot,
            &reclaimed,
        )),
        (PaymentOperationKind::ReleaseOnDelivery, PaymentLockLifecycleState::ProvisionalLocked) => {
            let is_lapsed = present_lock.as_ref().is_some_and(|p| {
                p.expiry_window
                    .is_lapsed_at(snapshot.observed_at_unix_seconds)
            });
            if is_lapsed {
                if let Some(present) = present_lock.as_ref() {
                    emit_max_expiry_window_event(
                        params.payment_plan_params.max_lock_expiry_window_seconds,
                        present.expiry_window.duration_seconds(),
                        "release_on_delivery_deadline_lapsed",
                    );
                }
                return settle_synthesized_observed_failure(
                    deps,
                    &params,
                    payload,
                    &reclaimed,
                    snapshot,
                    ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
                )
                .await;
            }
            if replay_only {
                return settle_synthesized_observed_failure(
                    deps,
                    &params,
                    payload,
                    &reclaimed,
                    snapshot,
                    ObservedSettlementFactKind::NoEffectObserved,
                )
                .await;
            }
            invoke_and_settle_payment(InvokeAndSettleParams {
                deps,
                member,
                params,
                payload,
                accepted_forms,
                expected_output_slots,
                reclaimed,
                snapshot,
                resumed_from_existing_external_state: false,
                lapsed_refund_duration_seconds: None,
            })
            .await
        }
        (PaymentOperationKind::ReleaseOnDelivery, PaymentLockLifecycleState::RefundedToBuyer)
        | (PaymentOperationKind::RefundOnExpiry, PaymentLockLifecycleState::ReleasedToSeller) => {
            settle_synthesized_observed_failure(
                deps,
                &params,
                payload,
                &reclaimed,
                snapshot,
                ObservedSettlementFactKind::CounterpartyStateOccupied,
            )
            .await
        }
        (PaymentOperationKind::RefundOnExpiry, PaymentLockLifecycleState::ProvisionalLocked) => {
            let refund_trigger = match payload.input_form {
                PaymentInputFormDescriptor::ExpiryRefund { refund_trigger, .. } => refund_trigger,
                PaymentInputFormDescriptor::LockCreation { .. }
                | PaymentInputFormDescriptor::DeliveryRelease { .. } => {
                    return Err(PaymentReconcileError::NonConformantSettlementOutput {
                        lock_id: payload.lock_id,
                        rejected_slot: PaymentReceiptSlot::OutputForm,
                    });
                }
            };
            let is_lapsed = present_lock.as_ref().is_some_and(|p| {
                p.expiry_window
                    .is_lapsed_at(snapshot.observed_at_unix_seconds)
            });
            let premature_deadline_refund =
                refund_trigger == ExpiryRefundTrigger::DeadlineLapsed && !is_lapsed;
            if premature_deadline_refund || replay_only {
                return settle_synthesized_observed_failure(
                    deps,
                    &params,
                    payload,
                    &reclaimed,
                    snapshot,
                    ObservedSettlementFactKind::NoEffectObserved,
                )
                .await;
            }
            let lapsed_refund_duration_seconds =
                if refund_trigger == ExpiryRefundTrigger::DeadlineLapsed {
                    present_lock
                        .as_ref()
                        .map(|p| p.expiry_window.duration_seconds())
                } else {
                    None
                };
            invoke_and_settle_payment(InvokeAndSettleParams {
                deps,
                member,
                params,
                payload,
                accepted_forms,
                expected_output_slots,
                reclaimed,
                snapshot,
                resumed_from_existing_external_state: false,
                lapsed_refund_duration_seconds,
            })
            .await
        }
    }
}

/// Crash-safe lapsed-lease reconciliation entrypoint for `payment-port` reclaiming a lapsed `FencingToken` lease via `idempotency-store-port/call`, inspecting external lock status via `IPaymentPort::inspect_lock_status`, settling `OutputProducts` or strictly data-only `ObservedServiceSettlement` records under the reclaimed fence, recovering unconsumed single-use `SignedIntentProduct` custody once by move on `NoEffectObserved`, and surfacing structured operator escalations for unresolvable states (`XA-03`, `LC-05`, `LC-10`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, LC-05, LC-10, BS28, BRANCH-RECONCILE-UNSELECTED-MEMBER
/// // Contract: reconcile_payment_lease coerces to ReconcilePaymentLeaseFn and fails closed with UnselectedMember ahead of store or port calls when the planned PaymentIdentifier is unregistered.
/// // Arrange: empty payment_members map in PaymentReconcileDeps paired with valid Native CreateLock PaymentReconcileParams and PaymentReconcilePayload.
/// // Act: invoke reconcile_payment_lease through ReconcilePaymentLeaseFn and poll the returned Send future once.
/// // Assert: resolves immediately to Err(PaymentReconcileError::UnselectedMember { identifier: PaymentIdentifier::Native }).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind,
///     SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
///     build_execution_stage_idempotency_key, build_stage_idempotency_key,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
///     build_idempotency_store_call_deps, build_idempotency_store_call_params,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordForm,
///     IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
///     ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_idempotency_namespace,
///     build_retention_and_lease_policy,
/// };
/// use payment_port::acceptance::{DownstreamRefusalPosture, PaymentStageFinalityWiring};
/// use payment_port::declaration::{
///     CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, PAYMENT_LOCK_ID_BYTES,
///     PaymentFundingMode, PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId,
///     PaymentLockIdConstructorParams, PaymentOperationKind, PaymentPlanParams,
/// };
/// use payment_port::reconcile::{
///     PaymentReconcileDeps, PaymentReconcileError, PaymentReconcileParams,
///     PaymentReconcilePayload, ReconcilePaymentLeaseFn, reconcile_payment_lease,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, EntitlementIdFormDescriptor,
///     PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
///     PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, SettlementTierIdentifier,
///     build_caip19_payment_asset_view, build_payment_asset_id,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides,
///     SignedIntentFormDescriptor, build_eip155_caip2_chain_id,
/// };
///
/// // Arrange
/// let deps = PaymentReconcileDeps {
///     payment_members: BTreeMap::new(),
///     idempotency_store: build_idempotency_store_call_deps(
///         IdempotencyStoreCallDepsOverrides::default(),
///     ),
/// };
/// let asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
///     form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
///     view: Some(PaymentAssetIdView::Caip19Native(build_caip19_payment_asset_view(
///         Caip19PaymentAssetViewOverrides {
///             asset_kind: Some(PaymentAssetKindIdentifier::Native),
///             asset_id: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
///             caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
///         },
///     ))),
/// });
/// let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
///         namespace: Some("stage.payment.reconcile.doc".to_owned()),
///     }),
///     timing_policy: build_retention_and_lease_policy(Default::default()),
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///     additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::SettleStageOutcome]),
/// });
/// let expected_outcome_form =
///     IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
///         minimum_record_version: SettlementOutcomeRecordVersion::V1,
///         output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
///             ValidOutcomeOutputSlotParams {
///                 slot_index: 0,
///                 slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
///                     MultiUseOutputCustodyMode::PublicCanonical,
///                 ),
///             },
///         ),
///     });
/// let params = PaymentReconcileParams {
///     payment_plan_params: PaymentPlanParams {
///         member_id: PaymentIdentifier::Native,
///         operation_kind: PaymentOperationKind::CreateLock,
///         funding_mode: PaymentFundingMode::BuyerSelfFunded,
///         chain_id: build_eip155_caip2_chain_id(
///             Eip155Caip2ChainIdConstructorParamsOverrides::default(),
///         )
///         .into_caip2_chain_id(),
///         payment_asset_id: asset,
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         max_lock_expiry_window_seconds: 3_600,
///         call_deadline_millis: 5_000,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
///     min_payment_amount: CheckedPaymentAmount::try_new(
///         CheckedPaymentAmountConstructorParams { minor_units: 1_000 },
///     )?,
///     max_payment_amount: CheckedPaymentAmount::try_new(
///         CheckedPaymentAmountConstructorParams { minor_units: 10_000_000 },
///     )?,
///     finality_wiring: PaymentStageFinalityWiring {
///         finalizer_operation: Some(PaymentOperationKind::ReleaseOnDelivery),
///         compensation_operation: Some(PaymentOperationKind::RefundOnExpiry),
///         downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
///     },
///     idempotency_store_params: build_idempotency_store_call_params(
///         IdempotencyStoreCallParamsOverrides {
///             identifier: None,
///             plan_params: Some(store_plan),
///         },
///     ),
///     expected_outcome_form,
/// };
/// let exec_key = build_execution_stage_idempotency_key(
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
/// );
/// let payload = PaymentReconcilePayload {
///     execution_key: exec_key,
///     run_key: build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
///         scope_kind: Some(IdempotencyScopeKind::SagaRun),
///         ..Default::default()
///     }),
///     lock_id: PaymentLockId::try_new(PaymentLockIdConstructorParams {
///         bytes: [0x41_u8; PAYMENT_LOCK_ID_BYTES],
///     })?,
///     input_form: PaymentInputFormDescriptor::LockCreation {
///         payment_identifier: PaymentIdentifier::Native,
///         chain_namespace: Caip2ChainNamespace::Eip155,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///         payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///         signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///     },
///     declared_amount: None,
///     expected_fingerprint: None,
///     observed_at_unix_seconds: 1_700_000_500,
///     reconciled_at_unix_millis: exec_key.issued_at_unix_millis(),
/// };
/// let fn_ptr: ReconcilePaymentLeaseFn = reconcile_payment_lease;
///
/// // Act
/// let mut fut = fn_ptr(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let res = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(out) => out,
///     Poll::Pending => return Err("ready reconcile future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     res,
///     Err(PaymentReconcileError::UnselectedMember {
///         identifier: PaymentIdentifier::Native,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_payment_lease<'a>(
    deps: &'a PaymentReconcileDeps,
    params: PaymentReconcileParams,
    payload: PaymentReconcilePayload,
) -> PaymentReconcileFuture<'a> {
    let span = info_span!(
        "payment_reconcile",
        run_key_scope = payload.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.run_key.issued_at_unix_millis(),
        stage_scope = payload.execution_key.scope_kind().name(),
        stage_namespace = params
            .idempotency_store_params
            .plan_params
            .namespace()
            .as_str(),
        operation_kind = params.payment_plan_params.operation_kind.name(),
        member_identifier = params.payment_plan_params.member_id.name(),
    );
    Box::pin(
        async move {
            let result = execute_reconcile_payment_lease(deps, params, payload).await;
            if let Err(ref err) = result {
                emit_error_outcome_event(err, 0_u64);
            }
            result
        }
        .instrument(span),
    )
}
