//! Core reconciliation host-inspection orchestration and fenced store settlement/port-resumption engine for [`super::reconcile_lifecycle`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyPrimitiveError, IdempotencyScopeKind,
    ObservedSettlementFactKind, StageIdempotencyKeyNarrowing,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::port::{LapsedStageLeaseSummary, StageResumeDecision};

use crate::acceptance::LifecycleAcceptedForms;
use crate::declaration::{
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleFamilyInput, LifecycleFamilyOutput, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleOutcomeProductReceiptParams, LifecycleOutcomeView,
    LifecycleStageEffectSpec, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams,
    LifecycleTargetKind,
};
use crate::port::{LifecyclePayload, LifecyclePortParams};

use super::host_observation::{
    HostObservationDecision, classify_host_observation, encode_observed_lifecycle_fact,
    reencode_applied_outcome,
};
use super::intake_validation::{validate_lapsed_summary, validate_reconcile_intake};
use super::interface::{
    LifecycleReconcileDeps, LifecycleReconcileError, LifecycleReconcileMember,
    LifecycleReconcileParams, LifecycleReconcilePayload, LifecycleReconcileReturn,
    LifecycleReconcileSuccessReturn, LifecycleReconcileValidationError,
    LifecycleUnresolvableReason, RECONCILE_INSPECT_CHILD_LABEL_PREFIX, ReconcileEscalationNotice,
    ReconciledHostObservation, ReconciledPortExecution,
};
use super::store_ops::{
    StoreCallContext, decode_settled_replay, find_lapsed_stage_lease, resume_stage_by_key,
    settle_observed_conflict, settle_output_products,
};
use super::telemetry::emit_lapsed_lease_observed_event;

fn validation_err(err: LifecycleReconcileValidationError) -> LifecycleReconcileError {
    LifecycleReconcileError::Validation(Box::new(err))
}

async fn run_host_inspection(
    registered: &LifecycleReconcileMember,
    params: &LifecycleReconcileParams,
    payload: &LifecycleReconcilePayload,
    lapsed_summary: &LapsedStageLeaseSummary,
    inspection_operation: LifecycleInspectionOperation,
    target_command_view: &LifecycleCommandView,
) -> Result<LifecycleOutcomeView, LifecycleReconcileError> {
    let child_label = format!(
        "{RECONCILE_INSPECT_CHILD_LABEL_PREFIX}:{}:{}",
        inspection_operation.name(),
        lapsed_summary.lapsed_fencing_token.sequence()
    );
    let derived_wide = payload
        .stage_key
        .into_stage_idempotency_key()
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: child_label.as_bytes(),
            issued_at_unix_millis: payload.observed_at_unix_millis,
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::IdempotencyPrimitive(err))
        })?;
    let inspect_exec_key = match derived_wide.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(exec_key) => exec_key,
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            return Err(validation_err(
                LifecycleReconcileValidationError::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::InvalidChildScopeKind {
                        scope_kind: IdempotencyScopeKind::SagaRun,
                    },
                ),
            ));
        }
    };
    let inspect_plan_params = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec: LifecycleStageEffectSpec::Inspection {
            operation: inspection_operation,
        },
        host_platform: params.stage_plan_params.host_platform(),
        privilege_scope: params.stage_plan_params.privilege_scope(),
        lock_scope: params.stage_plan_params.lock_scope(),
        principal_id_form: params.stage_plan_params.principal_id_form(),
        suite_id_form: params.stage_plan_params.suite_id_form(),
        binary_root_codec: params.stage_plan_params.binary_root_codec(),
    });
    let inspect_command_view = match target_command_view.clone() {
        LifecycleCommandView::SingleInstanceLock(mut view) => {
            view.operation = inspection_operation.into_operation_kind();
            LifecycleCommandView::SingleInstanceLock(view)
        }
        LifecycleCommandView::DaemonService(mut view) => {
            view.operation = inspection_operation.into_operation_kind();
            LifecycleCommandView::DaemonService(view)
        }
    };
    let inspect_command =
        LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
            form_descriptor: inspect_plan_params.expected_command_form(),
            view: inspect_command_view,
        })
        .map_err(|err| validation_err(LifecycleReconcileValidationError::TargetCommand(err)))?;
    let inspected_output = registered
        .port
        .invoke(
            LifecyclePortParams {
                plan_params: inspect_plan_params,
            },
            LifecyclePayload {
                idempotency_key: inspect_exec_key,
                envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                    command: inspect_command,
                    authorization: None,
                }),
            },
        )
        .await
        .map_err(|err| LifecycleReconcileError::LifecyclePort(Box::new(err)))?;
    let inspected_view = inspected_output
        .outcome
        .decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: inspect_plan_params.computed_outcome_form(),
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::SettledOutcomeDecode(err))
        })?;
    let expected_target = params.stage_plan_params.operation().target_kind();
    let expected_unit = target_command_view.service_unit_id();
    let (actual_target, actual_unit) = match &inspected_view {
        LifecycleOutcomeView::LockOutcome(view) => (
            LifecycleTargetKind::SingleInstanceLock,
            &view.service_unit_id,
        ),
        LifecycleOutcomeView::ServiceOutcome(view) => {
            (LifecycleTargetKind::DaemonService, &view.service_unit_id)
        }
    };
    if actual_target != expected_target || actual_unit != expected_unit {
        return Err(validation_err(
            LifecycleReconcileValidationError::UnexpectedInspectionTarget {
                expected_target,
                actual_target,
                expected_unit: expected_unit.clone(),
                actual_unit: actual_unit.clone(),
            },
        ));
    }
    Ok(inspected_view)
}

const fn outcome_view_observed_at(view: &LifecycleOutcomeView) -> u64 {
    match view {
        LifecycleOutcomeView::LockOutcome(lock) => lock.observed_at_unix_millis,
        LifecycleOutcomeView::ServiceOutcome(service) => service.observed_at_unix_millis,
    }
}

async fn settle_applied_from_host(
    ctx: &StoreCallContext<'_>,
    payload: &LifecycleReconcilePayload,
    accepted_forms: &LifecycleAcceptedForms,
    inspected_view: LifecycleOutcomeView,
    latest_observed: &mut u64,
) -> LifecycleReconcileReturn {
    let reencoded = reencode_applied_outcome(accepted_forms.computed_outcome_form, inspected_view)?;
    let stage_key_wide = payload.stage_key.into_stage_idempotency_key();
    match resume_stage_by_key(
        ctx,
        stage_key_wide,
        accepted_forms,
        payload.expected_fingerprint,
    )
    .await?
    {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let replay = decode_settled_replay(
                payload.stage_key,
                accepted_forms.computed_outcome_form,
                &settled_replay,
            )?;
            *latest_observed = (*latest_observed).max(replay.settled_at_unix_millis);
            Ok(LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(
                replay,
            )))
        }
        StageResumeDecision::ReclaimedInFlight(resumed_stage) => {
            let previous_lapsed_token = resumed_stage.previous_lapsed_token;
            *latest_observed = (*latest_observed).max(resumed_stage.granted_at_unix_millis);
            let settled =
                settle_output_products(ctx, *resumed_stage, &reencoded, *latest_observed).await?;
            *latest_observed = (*latest_observed).max(settled.settled_at_unix_millis);
            Ok(LifecycleReconcileSuccessReturn::SettledFromHost(Box::new(
                ReconciledHostObservation {
                    stage_key: payload.stage_key,
                    previous_lapsed_token,
                    settled_fencing_token: settled.settled_fencing_token,
                    settled_at_unix_millis: settled.settled_at_unix_millis,
                    retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                    output: LifecycleFamilyOutput { outcome: reencoded },
                },
            )))
        }
    }
}

async fn settle_conflict_from_host(
    ctx: &StoreCallContext<'_>,
    params: &LifecycleReconcileParams,
    payload: &LifecycleReconcilePayload,
    accepted_forms: &LifecycleAcceptedForms,
    fact_kind: ObservedSettlementFactKind,
    inspected_view: &LifecycleOutcomeView,
    latest_observed: &mut u64,
) -> LifecycleReconcileReturn {
    let fact_bytes =
        encode_observed_lifecycle_fact(params.stage_plan_params.operation(), inspected_view);
    let obs_ts = outcome_view_observed_at(inspected_view);
    let stage_key_wide = payload.stage_key.into_stage_idempotency_key();
    match resume_stage_by_key(
        ctx,
        stage_key_wide,
        accepted_forms,
        payload.expected_fingerprint,
    )
    .await?
    {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let replay = decode_settled_replay(
                payload.stage_key,
                accepted_forms.computed_outcome_form,
                &settled_replay,
            )?;
            *latest_observed = (*latest_observed).max(replay.settled_at_unix_millis);
            Ok(LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(
                replay,
            )))
        }
        StageResumeDecision::ReclaimedInFlight(resumed_stage) => {
            *latest_observed = (*latest_observed).max(resumed_stage.granted_at_unix_millis);
            let conflict = settle_observed_conflict(
                ctx,
                payload.stage_key,
                *resumed_stage,
                fact_kind,
                obs_ts,
                fact_bytes,
                *latest_observed,
            )
            .await?;
            *latest_observed =
                (*latest_observed).max(conflict.observed_outcome.settled_at_unix_millis());
            Ok(LifecycleReconcileSuccessReturn::ObservedConflict(Box::new(
                conflict,
            )))
        }
    }
}

async fn resume_through_port_and_settle(
    ctx: &StoreCallContext<'_>,
    registered: &LifecycleReconcileMember,
    params: &LifecycleReconcileParams,
    payload: &LifecycleReconcilePayload,
    accepted_forms: &LifecycleAcceptedForms,
    lapsed_summary: &LapsedStageLeaseSummary,
    latest_observed: &mut u64,
) -> LifecycleReconcileReturn {
    let port_output = registered
        .port
        .invoke(
            LifecyclePortParams {
                plan_params: params.stage_plan_params,
            },
            LifecyclePayload {
                idempotency_key: payload.stage_key,
                envelope: LifecycleInvocationEnvelope::ResumeByKey,
            },
        )
        .await
        .map_err(|err| LifecycleReconcileError::LifecyclePort(Box::new(err)))?;
    let port_outcome_view = port_output
        .outcome
        .decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: accepted_forms.computed_outcome_form,
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::SettledOutcomeDecode(err))
        })?;
    *latest_observed = (*latest_observed).max(outcome_view_observed_at(&port_outcome_view));

    let stage_key_wide = payload.stage_key.into_stage_idempotency_key();
    match resume_stage_by_key(
        ctx,
        stage_key_wide,
        accepted_forms,
        payload.expected_fingerprint,
    )
    .await?
    {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let confirmed = decode_settled_replay(
                payload.stage_key,
                accepted_forms.computed_outcome_form,
                &settled_replay,
            )?;
            *latest_observed = (*latest_observed).max(confirmed.settled_at_unix_millis);
            Ok(LifecycleReconcileSuccessReturn::Resumed(Box::new(
                ReconciledPortExecution {
                    stage_key: payload.stage_key,
                    previous_lapsed_token: lapsed_summary.lapsed_fencing_token,
                    settled_fencing_token: confirmed.settled_fencing_token,
                    settled_at_unix_millis: confirmed.settled_at_unix_millis,
                    retention_expires_at_unix_millis: confirmed.retention_expires_at_unix_millis,
                    output: confirmed.output,
                },
            )))
        }
        StageResumeDecision::ReclaimedInFlight(resumed_stage) => {
            *latest_observed = (*latest_observed).max(resumed_stage.granted_at_unix_millis);
            let settled =
                settle_output_products(ctx, *resumed_stage, &port_output.outcome, *latest_observed)
                    .await?;
            *latest_observed = (*latest_observed).max(settled.settled_at_unix_millis);
            Ok(LifecycleReconcileSuccessReturn::Resumed(Box::new(
                ReconciledPortExecution {
                    stage_key: payload.stage_key,
                    previous_lapsed_token: lapsed_summary.lapsed_fencing_token,
                    settled_fencing_token: settled.settled_fencing_token,
                    settled_at_unix_millis: settled.settled_at_unix_millis,
                    retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                    output: port_output,
                },
            )))
        }
    }
}

pub(super) async fn execute_reconcile(
    deps: &LifecycleReconcileDeps,
    params: LifecycleReconcileParams,
    payload: LifecycleReconcilePayload,
    latest_observed: &mut u64,
) -> LifecycleReconcileReturn {
    let intake = validate_reconcile_intake(deps, &params, &payload)?;
    let stage_key_wide = payload.stage_key.into_stage_idempotency_key();
    let store_ctx = StoreCallContext {
        store_deps: &deps.idempotency_store,
        store_params: &params.store_call_params,
        run_key: payload.run_key,
        call_started_at_unix_millis: payload.observed_at_unix_millis,
    };

    let lookup = find_lapsed_stage_lease(
        &store_ctx,
        stage_key_wide,
        payload.scan_batch_limit,
        payload.lapsed_filter,
    )
    .await?;
    *latest_observed = (*latest_observed).max(lookup.observed_at_unix_millis);

    let Some(lapsed_summary) = lookup.summary else {
        return match resume_stage_by_key(
            &store_ctx,
            stage_key_wide,
            &intake.accepted_forms,
            payload.expected_fingerprint,
        )
        .await?
        {
            StageResumeDecision::SettledReplay(settled_replay) => {
                let replay = decode_settled_replay(
                    payload.stage_key,
                    intake.accepted_forms.computed_outcome_form,
                    &settled_replay,
                )?;
                *latest_observed = (*latest_observed).max(replay.settled_at_unix_millis);
                Ok(LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(
                    replay,
                )))
            }
            StageResumeDecision::ReclaimedInFlight(_) => Err(validation_err(
                LifecycleReconcileValidationError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    actual_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                },
            )),
        };
    };

    emit_lapsed_lease_observed_event(&params, &lapsed_summary);
    let computed_cmd_fp = intake
        .target_command
        .as_ref()
        .and_then(|cmd| cmd.computed_fingerprint);
    validate_lapsed_summary(
        &intake.accepted_forms,
        &payload,
        &lapsed_summary,
        computed_cmd_fp,
    )?;

    let inspection_operation = match params.stage_plan_params.operation().target_kind() {
        LifecycleTargetKind::SingleInstanceLock => LifecycleInspectionOperation::InspectLock,
        LifecycleTargetKind::DaemonService => LifecycleInspectionOperation::InspectService,
    };
    let inspection_supported = intake
        .registered
        .declaration
        .accepted_operations()
        .contains(&inspection_operation.into_operation_kind());
    if !inspection_supported && !params.stage_plan_params.crash_repetition_admitted() {
        return Ok(LifecycleReconcileSuccessReturn::EscalationRequired(
            Box::new(ReconcileEscalationNotice {
                stage_key: payload.stage_key,
                lapsed_fencing_token: lapsed_summary.lapsed_fencing_token,
                lease_expires_at_unix_millis: lapsed_summary.lease_expires_at_unix_millis,
                reason: LifecycleUnresolvableReason::InspectionUnsupportedWithoutCrashRepetition {
                    member: params.lifecycle_member,
                    operation: params.stage_plan_params.operation(),
                },
            }),
        ));
    }

    if let Some(target_command) = intake.target_command
        && inspection_supported
    {
        let inspected_view = run_host_inspection(
            intake.registered,
            &params,
            &payload,
            &lapsed_summary,
            inspection_operation,
            &target_command.view,
        )
        .await?;
        *latest_observed = (*latest_observed).max(outcome_view_observed_at(&inspected_view));
        match classify_host_observation(
            params.stage_plan_params.operation(),
            params.stage_plan_params.finality_mode(),
            lapsed_summary.lapsed_fencing_token,
            &target_command.view,
            &inspected_view,
        ) {
            HostObservationDecision::UnresolvableState(reason) => {
                return Ok(LifecycleReconcileSuccessReturn::EscalationRequired(
                    Box::new(ReconcileEscalationNotice {
                        stage_key: payload.stage_key,
                        lapsed_fencing_token: lapsed_summary.lapsed_fencing_token,
                        lease_expires_at_unix_millis: lapsed_summary.lease_expires_at_unix_millis,
                        reason,
                    }),
                ));
            }
            HostObservationDecision::Applied => {
                return settle_applied_from_host(
                    &store_ctx,
                    &payload,
                    &intake.accepted_forms,
                    inspected_view,
                    latest_observed,
                )
                .await;
            }
            HostObservationDecision::ConflictObserved(fact_kind) => {
                return settle_conflict_from_host(
                    &store_ctx,
                    &params,
                    &payload,
                    &intake.accepted_forms,
                    fact_kind,
                    &inspected_view,
                    latest_observed,
                )
                .await;
            }
            HostObservationDecision::PendingExecution => {}
        }
    }

    resume_through_port_and_settle(
        &store_ctx,
        intake.registered,
        &params,
        &payload,
        &intake.accepted_forms,
        &lapsed_summary,
        latest_observed,
    )
    .await
}
