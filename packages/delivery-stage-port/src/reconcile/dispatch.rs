//! Sole production lapsed-lease delivery settlement reconciliation entrypoint [`reconcile_delivery_stage`] for [`super`].

use std::time::Instant;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeNarrowing;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::StageResumeDecision;

use crate::port::{
    DeliveryStageObservedRefusal, DeliveryStagePendingStatus, DeliveryStageSettledSnapshot,
    DeliveryStageSettlementQuery, DeliveryStageSettlementSnapshot,
};

use super::dispatch_rerun::{
    ReclaimedLeaseCtx, build_escalation_outcome, handle_absent_snapshot,
    settle_observed_refusal_outcome,
};
use super::interface::{
    DeliveryStageEscalationReason, DeliveryStageReconcileDeps, DeliveryStageReconcileError,
    DeliveryStageReconcileFuture, DeliveryStageReconcileOutcome, DeliveryStageReconcileParams,
    DeliveryStageReconcilePayload, DeliveryStageReconcilePortDefect, DeliveryStageReconcileReturn,
    ReconciledAbsentRecord, ReconciledExternalSettlement, ReconciledLiveLease,
    ReconciledObservedRefusalReplay, ReconciledPendingSettlement, ReconciledSettledReplay,
};
use super::settlement::{
    RenewLeaseCallParams, ResumeStoreCallParams, SettleOutputProductsCallParams,
    call_renew_stage_lease, call_resume_stage_by_key, call_settle_output_products,
};
use super::telemetry::{
    ReconcileInstrumentationMeta, emit_lease_reclaimed_event, instrument_reconcile_future,
    make_reconcile_span,
};
use super::validation::{
    ReframeOutputProductsParams, ValidatedPreDispatch, minimum_settlement_tier_for_form,
    reframe_output_products_record, validate_pre_dispatch, validate_snapshot_header,
};

async fn handle_settled_snapshot(
    deps: &DeliveryStageReconcileDeps,
    params: &DeliveryStageReconcileParams,
    payload: &DeliveryStageReconcilePayload,
    pre: ValidatedPreDispatch<'_>,
    reclaimed: ReclaimedLeaseCtx,
    snapshot: DeliveryStageSettledSnapshot,
) -> DeliveryStageReconcileReturn {
    if let Some(min_tier) =
        minimum_settlement_tier_for_form(params.admitted_output_forms.admitted_form)
        && !snapshot.observed_tier.satisfies_minimum(min_tier)
    {
        let renewed = call_renew_stage_lease(RenewLeaseCallParams {
            store_deps: &deps.idempotency_store,
            store_call_params: &params.store_call_params,
            execution_context: payload.execution_context,
            stage_key: reclaimed.stage_key,
            active_fencing_token: reclaimed.active_fencing_token,
        })
        .await?;
        return Ok(DeliveryStageReconcileOutcome::StillPending(Box::new(
            ReconciledPendingSettlement {
                stage_key: payload.idempotency_key,
                operation_kind: pre.operation_kind,
                active_fencing_token: reclaimed.active_fencing_token,
                previous_lapsed_token: reclaimed.previous_lapsed_token,
                observed_tier: Some(snapshot.observed_tier),
                observed_at_unix_millis: snapshot.observed_at_unix_millis,
                lease_expires_at_unix_millis: renewed.lease_expires_at_unix_millis,
            },
        )));
    }

    let output_envelope = match snapshot.outcome_envelope.into_narrowing() {
        SettlementOutcomeNarrowing::OutputProducts(env) => env,
        SettlementOutcomeNarrowing::ObservedSettlement(_) => {
            return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                defect: DeliveryStageReconcilePortDefect::SettledSnapshotCarriesObservedRefusal,
                active_fencing_token: reclaimed.active_fencing_token,
            });
        }
    };

    if pre.handover_slot.is_some() {
        return Ok(build_escalation_outcome(
            payload,
            &pre,
            &reclaimed,
            DeliveryStageEscalationReason::SingleUseOutputCustodyUnavailable,
            Some(snapshot.observed_tier),
        ));
    }

    let record_version = params
        .admitted_output_forms
        .finality
        .outcome_record_version();
    let outcome_record = reframe_output_products_record(ReframeOutputProductsParams {
        namespace: params.store_call_params.plan_params.namespace().clone(),
        stage_key: reclaimed.stage_key,
        input_fingerprint: reclaimed.recorded_fingerprint,
        deduplication_identity: reclaimed.recorded_deduplication,
        record_version,
        active_fencing_token: reclaimed.active_fencing_token,
        settled_at_unix_millis: snapshot.observed_at_unix_millis.get(),
        output_envelope,
        output_slot_declarations: pre.output_slot_declarations,
        expected_outcome_form: &payload.expected_outcome_form,
    })?;

    let settled_response = call_settle_output_products(SettleOutputProductsCallParams {
        store_deps: &deps.idempotency_store,
        store_call_params: &params.store_call_params,
        execution_context: payload.execution_context,
        record_version,
        expected_outcome_form: payload.expected_outcome_form.clone(),
        active_fencing_token: reclaimed.active_fencing_token,
        outcome_record,
        single_use_output_custody: Vec::new(),
    })
    .await?;

    Ok(
        DeliveryStageReconcileOutcome::SettledFromExternalObservation(Box::new(
            ReconciledExternalSettlement {
                stage_key: payload.idempotency_key,
                operation_kind: pre.operation_kind,
                settled_fencing_token: reclaimed.active_fencing_token,
                previous_lapsed_token: reclaimed.previous_lapsed_token,
                observed_tier: snapshot.observed_tier,
                settled_interval: snapshot.settled_interval,
                outcome_digest: snapshot.outcome_digest,
                settled_response,
            },
        )),
    )
}

async fn handle_pending_snapshot(
    deps: &DeliveryStageReconcileDeps,
    params: &DeliveryStageReconcileParams,
    payload: &DeliveryStageReconcilePayload,
    pre: &ValidatedPreDispatch<'_>,
    reclaimed: &ReclaimedLeaseCtx,
    pending: DeliveryStagePendingStatus,
) -> DeliveryStageReconcileReturn {
    let renewed = call_renew_stage_lease(RenewLeaseCallParams {
        store_deps: &deps.idempotency_store,
        store_call_params: &params.store_call_params,
        execution_context: payload.execution_context,
        stage_key: reclaimed.stage_key,
        active_fencing_token: reclaimed.active_fencing_token,
    })
    .await?;
    Ok(DeliveryStageReconcileOutcome::StillPending(Box::new(
        ReconciledPendingSettlement {
            stage_key: payload.idempotency_key,
            operation_kind: pre.operation_kind,
            active_fencing_token: reclaimed.active_fencing_token,
            previous_lapsed_token: reclaimed.previous_lapsed_token,
            observed_tier: pending.observed_tier,
            observed_at_unix_millis: pending.observed_at_unix_millis,
            lease_expires_at_unix_millis: renewed.lease_expires_at_unix_millis,
        },
    )))
}

async fn handle_observed_refusal_snapshot(
    deps: &DeliveryStageReconcileDeps,
    params: &DeliveryStageReconcileParams,
    payload: &DeliveryStageReconcilePayload,
    pre: &ValidatedPreDispatch<'_>,
    reclaimed: ReclaimedLeaseCtx,
    observed_refusal: DeliveryStageObservedRefusal,
) -> DeliveryStageReconcileReturn {
    settle_observed_refusal_outcome(
        deps,
        params,
        payload,
        pre,
        reclaimed,
        observed_refusal.observation,
    )
    .await
}

async fn execute_reconcile(
    deps: &DeliveryStageReconcileDeps,
    params: DeliveryStageReconcileParams,
    payload: DeliveryStageReconcilePayload,
) -> DeliveryStageReconcileReturn {
    let pre = validate_pre_dispatch(deps, &params, &payload)?;
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();

    let resume_res = call_resume_stage_by_key(ResumeStoreCallParams {
        store_deps: &deps.idempotency_store,
        store_call_params: &params.store_call_params,
        execution_context: payload.execution_context,
        stage_key,
        expected_fingerprint: payload.expected_fingerprint,
        custodied_input_slots: payload.custodied_input_slots.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
    })
    .await?;

    let resumed_resp = match resume_res {
        Ok(resp) => resp,
        Err(store_error) => {
            return match store_error.refusal_detail() {
                Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_outcome)) => Ok(
                    DeliveryStageReconcileOutcome::AlreadySettledObservedRefusal(Box::new(
                        ReconciledObservedRefusalReplay {
                            stage_key: payload.idempotency_key,
                            operation_kind: pre.operation_kind,
                            observed_outcome: observed_outcome.as_ref().clone(),
                        },
                    )),
                ),
                Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx)) => Ok(
                    DeliveryStageReconcileOutcome::LiveLeaseHeld(Box::new(ReconciledLiveLease {
                        stage_key: payload.idempotency_key,
                        operation_kind: pre.operation_kind,
                        active_fencing_token: ctx.active_fencing_token(),
                        lease_expires_at_unix_millis: ctx.lease_expires_at_unix_millis(),
                    })),
                ),
                Some(IdempotencyStoreRefusalDetail::RecordNotFound(_)) => Ok(
                    DeliveryStageReconcileOutcome::RecordAbsentInStore(ReconciledAbsentRecord {
                        stage_key: payload.idempotency_key,
                        operation_kind: pre.operation_kind,
                    }),
                ),
                Some(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                    | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                    | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                    | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                    | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                    | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                    | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                    | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
                )
                | None => Err(DeliveryStageReconcileError::IdempotencyStore {
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                    source: Box::new(store_error),
                }),
            };
        }
    };

    let resumed = match resumed_resp.decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            return Ok(DeliveryStageReconcileOutcome::AlreadySettledOutputs(
                Box::new(ReconciledSettledReplay {
                    stage_key: payload.idempotency_key,
                    operation_kind: pre.operation_kind,
                    settled_replay: *settled_replay,
                }),
            ));
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => *resumed,
    };

    emit_lease_reclaimed_event(
        params
            .store_call_params
            .plan_params
            .timing_policy()
            .lease_duration_millis(),
        resumed.previous_lapsed_token,
        resumed.active_fencing_token,
        resumed.lease_expires_at_unix_millis,
    );

    let reclaimed = ReclaimedLeaseCtx::from_resumed(stage_key, resumed);
    let query = DeliveryStageSettlementQuery {
        idempotency_key: payload.idempotency_key,
        input_fingerprint: Some(reclaimed.recorded_fingerprint),
        operation_kind: pre.operation_kind,
        deployment_id: payload.deployment_id.clone(),
        entitlement_id: payload.entitlement_id.clone(),
        target_interval: payload.target_interval.clone(),
        parameter_set_digest: payload.parameter_set_digest.clone(),
    };

    let snapshot = match pre.member.inspect_settlement(pre.port_params, query).await {
        Ok(snap) => snap,
        Err(delivery_error) => {
            return Err(DeliveryStageReconcileError::DeliveryStageInspection {
                operation_kind: pre.operation_kind,
                active_fencing_token: reclaimed.active_fencing_token,
                source: Box::new(delivery_error),
            });
        }
    };

    validate_snapshot_header(
        &snapshot,
        pre.operation_kind,
        payload.idempotency_key.issued_at_unix_millis(),
        reclaimed.active_fencing_token,
    )?;

    match snapshot {
        DeliveryStageSettlementSnapshot::Settled(settled) => {
            handle_settled_snapshot(deps, &params, &payload, pre, reclaimed, *settled).await
        }
        DeliveryStageSettlementSnapshot::Pending(pending) => {
            handle_pending_snapshot(deps, &params, &payload, &pre, &reclaimed, pending).await
        }
        DeliveryStageSettlementSnapshot::ObservedRefusal(observed_refusal) => {
            handle_observed_refusal_snapshot(
                deps,
                &params,
                &payload,
                &pre,
                reclaimed,
                observed_refusal,
            )
            .await
        }
        DeliveryStageSettlementSnapshot::Absent(absent) => {
            handle_absent_snapshot(deps, &params, &payload, pre, reclaimed, absent).await
        }
    }
}

/// Reconciles one delivery-stage idempotency key over [`idempotency_store_port::call`] and [`crate::port::IDeliveryStagePort`] (`XA-03`, `CD-01` to `CD-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-RECONCILE-UNSELECTED-DELIVERY-MEMBER, BRANCH-RECONCILE-ERROR-PROJECTIONS-DISPLAY-AND-SOURCE
/// // Contract: reconcile_delivery_stage fails closed ahead of any store or port invocation when delivery_members lacks params.admitted_output_forms.member_id.
/// // Arrange: empty DeliveryStageReconcileDeps paired with valid Mint DeliveryStageReconcileParams and DeliveryStageReconcilePayload constructed from production APIs.
/// // Act: invoke reconcile_delivery_stage and poll the boxed Send future to completion.
/// // Assert: resolves to Err(UnselectedDeliveryMember { identifier: SettlementDelivery }) with kind() == UnselectedDeliveryMember and source().is_none().
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::error::Error;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use delivery_stage_port::acceptance::DeliveryStageOutputForms;
/// use delivery_stage_port::declaration::{
///     DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
///     DeliveryStageFinalityDeclarationConstructorParams, DeliveryStageFinalityMode,
///     DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
///     DeliveryStageRefusalCapability, MintDeliveryForm, MintDeliveryFormConstructorParams,
/// };
/// use delivery_stage_port::reconcile::{
///     DeliveryStageReconcileDeps, DeliveryStageReconcileError, DeliveryStageReconcileErrorKind,
///     DeliveryStageReconcileParams, DeliveryStageReconcilePayload, reconcile_delivery_stage,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParams, MultiUseOutputCustodyMode,
///     OutcomeOutputSlotDeclaration, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams, SingleOutputOutcomeFormParams,
///     ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, EntitlementIdFormDescriptor,
///     PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// // Arrange
/// let mint = MintDeliveryForm::try_new(MintDeliveryFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
///     is_priced: true,
/// })?;
/// let finality = DeliveryStageFinalityDeclaration::try_new(
///     DeliveryStageFinalityDeclarationConstructorParams {
///         finality_mode: DeliveryStageFinalityMode::Terminal,
///         crash_repetition: DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
///         refusal_capability: DeliveryStageRefusalCapability::PreEffectOnly,
///         declares_idempotent_finalizer: false,
///         declares_idempotent_compensation: false,
///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// )?;
/// let admitted_output_forms = DeliveryStageOutputForms {
///     member_id: DeliveryStageIdentifier::SettlementDelivery,
///     admitted_form: DeliveryStageFormDescriptor::Mint(mint),
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     operation_kind: DeliveryStageOperationKind::Mint,
///     finality,
///     verified_verifier_form: Some(mint.verifier_form()),
///     principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///     entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///     pq_anchor_form: Some(mint.pq_anchor_form()),
///     single_use_commit_mode: Some(mint.single_use_commit_mode()),
///     consumed_single_use_input_slots: BTreeSet::new(),
///     output_slots: BTreeMap::new(),
///     output_custody_modes: BTreeMap::new(),
///     output_inheritances: BTreeSet::new(),
/// };
/// let store_call_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: String::from("stage.delivery.reconcile"),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///         additional_operations: BTreeSet::from([
///             IdempotencyStoreOperationKind::RenewStageLease,
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     }),
/// };
/// let deps = DeliveryStageReconcileDeps {
///     delivery_members: BTreeMap::new(),
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let params = DeliveryStageReconcileParams {
///     admitted_output_forms,
///     enforces_delivery_only_ownership_guard: true,
///     store_call_params,
///     admit_crash_repetition_rerun: false,
/// };
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let idempotency_key =
///     ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?;
/// let payload = DeliveryStageReconcilePayload {
///     execution_context: IdempotencyCallExecutionContext {
///         run_key,
///         call_started_at_unix_millis: 1_700_000_001_000,
///     },
///     idempotency_key,
///     expected_fingerprint: None,
///     custodied_input_slots: Vec::new(),
///     expected_outcome_form: IdempotencyOutcomeRecordForm::from_single_output_slot(
///         SingleOutputOutcomeFormParams {
///             minimum_record_version: SettlementOutcomeRecordVersion::V1,
///             output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
///                 ValidOutcomeOutputSlotParams {
///                     slot_index: 0,
///                     slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
///                         MultiUseOutputCustodyMode::PublicCanonical,
///                     ),
///                 },
///             ),
///         },
///     ),
///     deployment_id: DeploymentId::try_new(DeploymentIdConstructorParams {
///         form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///         view: DeploymentIdView {
///             bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     })?,
///     entitlement_id: None,
///     target_interval: None,
///     parameter_set_digest: None,
/// };
///
/// // Act
/// let mut fut = reconcile_delivery_stage(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let err = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Err(err)) => err,
///     Poll::Ready(Ok(_)) => return Err("expected unselected member error".into()),
///     Poll::Pending => return Err("unexpected pending future".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     err,
///     DeliveryStageReconcileError::UnselectedDeliveryMember {
///         identifier: DeliveryStageIdentifier::SettlementDelivery,
///     }
/// );
/// assert_eq!(err.kind(), DeliveryStageReconcileErrorKind::UnselectedDeliveryMember);
/// assert!(err.source().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn reconcile_delivery_stage<'a>(
    deps: &'a DeliveryStageReconcileDeps,
    params: DeliveryStageReconcileParams,
    payload: DeliveryStageReconcilePayload,
) -> DeliveryStageReconcileFuture<'a> {
    let started_at = Instant::now();
    let span = make_reconcile_span(&params, &payload);
    let meta = ReconcileInstrumentationMeta {
        span,
        delivery_member_id: params.admitted_output_forms.member_id.name(),
        store_member_id: params.store_call_params.identifier.name(),
        operation_kind: params
            .admitted_output_forms
            .admitted_form
            .operation_kind()
            .name(),
        started_at,
    };
    let inner: DeliveryStageReconcileFuture<'a> =
        Box::pin(execute_reconcile(deps, params, payload));
    instrument_reconcile_future(meta, inner)
}
