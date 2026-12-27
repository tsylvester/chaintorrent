//! [`ILifecyclePort`] implementation for [`LaunchdLifecycleAdapter`] with direct secret-free `tracing` spans, outcome events, durable store custody, and zero lock guards across `.await`.

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementFactKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use idempotency_store_port::declaration::IdempotencyNamespace;
use lifecycle_port::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    accept_lifecycle,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandProduct, LifecycleCommandProductReceiptParams,
    LifecycleCommandView, LifecycleFamilyOutput, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleOperationKind, LifecycleOperationNarrowing,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use lifecycle_port::port::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams,
};
use tracing::Instrument;

use crate::error::{
    LaunchdErrorContext, LaunchdErrorContextParams, LaunchdLocalFailureDetail,
    LaunchdLocalFailureKind, LaunchdLocalFailureNewParams, LaunchdSupervisorPhase,
};

use super::instrumentation::{emit_err_outcome, emit_ok_outcome};
use super::interface::{LAUNCHD_ADAPTER_TRACING_TARGET, LaunchdLifecycleAdapter};
use super::invoke_lease::{LeasePhaseResult, acquire_or_resume_lease};
use super::invoke_ops::{
    LockMutationContext, check_lock_contention, execute_inspect_lock, execute_lock_mutation,
    local_post_custody_error, local_pre_custody_error, make_context, observed_conflict_fact_bytes,
};
use super::invoke_service::{ServiceMutationContext, execute_service_mutation};
use super::invoke_service_inspect::{check_service_prerequisite_conflict, execute_inspect_service};
use super::store_dispatch::{
    SettleStageParams, call_store_settle_observed_conflict, call_store_settle_output,
};
use super::store_ops::{
    map_store_error_to_lifecycle_error, reconstruct_authorization_from_recovered_inputs,
};

impl ILifecyclePort for LaunchdLifecycleAdapter {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        let envelope_kind = match &payload.envelope {
            LifecycleInvocationEnvelope::Fresh(_) => "fresh",
            LifecycleInvocationEnvelope::ResumeByKey => "resume_by_key",
        };
        let span = tracing::info_span!(
            target: LAUNCHD_ADAPTER_TRACING_TARGET,
            "launchd_invoke",
            member = "launchd",
            operation = params.plan_params.operation().name(),
            privilege_scope = params.plan_params.privilege_scope().name(),
            lock_scope = params.plan_params.lock_scope().name(),
            idempotency_scope = payload.idempotency_key.execution_scope_kind().name(),
            envelope_kind = envelope_kind,
        );
        Box::pin(
            async move {
                let operation = params.plan_params.operation();
                match self.invoke_inner(params, payload).await {
                    Ok(output) => {
                        emit_ok_outcome(
                            operation,
                            output.outcome.form_descriptor().is_provisional(),
                        );
                        Ok(output)
                    }
                    Err(err) => {
                        emit_err_outcome(&err);
                        Err(*err)
                    }
                }
            }
            .instrument(span),
        )
    }
}

fn take_unconsumed_from_envelope(
    envelope: LifecycleInvocationEnvelope,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
        LifecycleInvocationEnvelope::ResumeByKey => None,
    }
}

fn commit_fresh_authorization(
    auth: Option<SingleUseLifecycleAuthorizationProduct>,
    context: &LaunchdErrorContext,
) -> Result<(), Box<LifecycleError>> {
    if let Some(authorization) = auth
        && let Err(commit_err) = authorization.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
    {
        let unconsumed = commit_err.into_unconsumed();
        return Err(local_pre_custody_error(
            LifecyclePreCustodyDisposition::ValueRefusal,
            context.clone(),
            LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                kind: LaunchdLocalFailureKind::SupervisorInvocation,
                phase: LaunchdSupervisorPhase::CustodyLease,
                exit_code: None,
            }),
            Some(unconsumed),
        ));
    }
    Ok(())
}

impl LaunchdLifecycleAdapter {
    pub(super) fn stage_command(
        &self,
        key: (IdempotencyNamespace, ExecutionStageIdempotencyKey),
        command: LifecycleCommandProduct,
    ) {
        let mut guard = self
            .staged_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(key, command);
    }

    pub(super) fn get_staged_command(
        &self,
        key: &(IdempotencyNamespace, ExecutionStageIdempotencyKey),
    ) -> Option<LifecycleCommandProduct> {
        let guard = self
            .staged_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(key).cloned()
    }

    fn remove_staged_command(&self, key: &(IdempotencyNamespace, ExecutionStageIdempotencyKey)) {
        let mut guard = self
            .staged_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(key);
    }

    async fn invoke_inner(
        &self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
        let operation = params.plan_params.operation();

        // 1. Pre-decode acceptance
        let (input_forms, received_single_use_form) = match &payload.envelope {
            LifecycleInvocationEnvelope::Fresh(input) => (
                input.input_forms(),
                input
                    .authorization
                    .as_ref()
                    .map(SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor),
            ),
            LifecycleInvocationEnvelope::ResumeByKey => {
                let expected = params.plan_params.expected_input_forms();
                let expected_su = match expected.authorization_slot {
                    LifecycleAuthorizationSlotForm::Absent => None,
                    LifecycleAuthorizationSlotForm::Required(auth_form) => {
                        Some(auth_form.single_use_form_descriptor())
                    }
                };
                (expected, expected_su)
            }
        };
        let accepted_forms = match accept_lifecycle(
            &LifecycleAcceptanceDeps,
            LifecycleAcceptanceParams {
                declaration: self.member_declaration().clone(),
                plan_params: params.plan_params,
            },
            LifecycleAcceptancePayload {
                input_forms,
                received_single_use_form,
            },
        ) {
            Ok(accepted) => accepted,
            Err(refusal) => {
                let expected_slot = refusal.refused_input_slot().map_or(
                    LifecycleReceiptSlot::Command,
                    LifecycleReceiptSlot::from_input_slot,
                );
                let unconsumed_authorization = take_unconsumed_from_envelope(payload.envelope);
                return Err(Box::new(LifecycleError::new(
                    LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PreCustodyRefusal {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            unconsumed_authorization,
                        },
                    },
                )));
            }
        };

        let pre_context = LaunchdErrorContext::new(LaunchdErrorContextParams {
            operation,
            privilege_scope: accepted_forms.privilege_scope,
            lock_scope: accepted_forms.lock_scope,
            unit_name: None,
            fencing_token: None,
        });

        // 2. Execution scope & read-only ResumeByKey guard
        if !accepted_forms
            .admitted_execution_scopes
            .contains(&payload.idempotency_key.execution_scope_kind())
            || (!params.plan_params.is_irreversible_effect()
                && matches!(payload.envelope, LifecycleInvocationEnvelope::ResumeByKey))
        {
            let unconsumed_authorization = take_unconsumed_from_envelope(payload.envelope);
            return Err(local_pre_custody_error(
                LifecyclePreCustodyDisposition::ValueRefusal,
                pre_context,
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::PreFlight,
                    exit_code: None,
                }),
                unconsumed_authorization,
            ));
        }

        // 3. Supervisor pre-custody check (unavailable / permission refused)
        if let Err(detail) = self
            .supervisor
            .pre_custody_check(operation, accepted_forms.privilege_scope)
        {
            let disposition = match detail.kind() {
                LaunchdLocalFailureKind::PermissionDenied => {
                    LifecyclePreCustodyDisposition::ValueRefusal
                }
                LaunchdLocalFailureKind::PlistSerialization
                | LaunchdLocalFailureKind::SupervisorInvocation
                | LaunchdLocalFailureKind::UnitNotFound
                | LaunchdLocalFailureKind::LockContention
                | LaunchdLocalFailureKind::SupervisorTimeout => {
                    LifecyclePreCustodyDisposition::PreEffectFailure
                }
            };
            let unconsumed_authorization = take_unconsumed_from_envelope(payload.envelope);
            return Err(local_pre_custody_error(
                disposition,
                pre_context,
                detail,
                unconsumed_authorization,
            ));
        }

        let stage_key_wide = payload.idempotency_key.into_stage_idempotency_key();

        // 4. Read-only inspections
        if let LifecycleOperationNarrowing::Inspection(inspection_op) = operation.into_narrowing() {
            let LifecycleInvocationEnvelope::Fresh(input) = payload.envelope else {
                return Err(local_pre_custody_error(
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    pre_context,
                    LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                        kind: LaunchdLocalFailureKind::SupervisorInvocation,
                        phase: LaunchdSupervisorPhase::PreFlight,
                        exit_code: None,
                    }),
                    None,
                ));
            };
            let cmd_view = input
                .command
                .decode_receipt(LifecycleCommandProductReceiptParams {
                    accepted_form: accepted_forms.accepted_command_form,
                })
                .map_err(|_| {
                    local_pre_custody_error(
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        pre_context.clone(),
                        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                            kind: LaunchdLocalFailureKind::PlistSerialization,
                            phase: LaunchdSupervisorPhase::PreFlight,
                            exit_code: None,
                        }),
                        None,
                    )
                })?;
            let outcome = match (inspection_op, &cmd_view) {
                (
                    LifecycleInspectionOperation::InspectLock,
                    LifecycleCommandView::SingleInstanceLock(lock_cmd),
                ) => execute_inspect_lock(self, &accepted_forms, stage_key_wide, lock_cmd).await?,
                (
                    LifecycleInspectionOperation::InspectService,
                    LifecycleCommandView::DaemonService(svc_cmd),
                ) => {
                    execute_inspect_service(self, &accepted_forms, stage_key_wide, svc_cmd).await?
                }
                _ => {
                    return Err(local_pre_custody_error(
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        pre_context,
                        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                            kind: LaunchdLocalFailureKind::PlistSerialization,
                            phase: LaunchdSupervisorPhase::PreFlight,
                            exit_code: None,
                        }),
                        None,
                    ));
                }
            };
            return Ok(LifecycleFamilyOutput { outcome });
        }

        // 5. Irreversible mutations: acquire or resume durable store lease
        let staged_key = (
            self.idempotency_store
                .call_params
                .plan_params
                .namespace()
                .clone(),
            payload.idempotency_key,
        );
        let lease_ctx = match acquire_or_resume_lease(
            self,
            operation,
            payload.idempotency_key,
            &accepted_forms,
            &pre_context,
            &staged_key,
            payload.envelope,
        )
        .await?
        {
            LeasePhaseResult::Replayed(output) => return Ok(output),
            LeasePhaseResult::Granted(ctx) => *ctx,
        };

        let unit_context = make_context(
            operation,
            &accepted_forms,
            Some(lease_ctx.cmd_view.service_unit_id().clone()),
            Some(lease_ctx.active_fencing_token),
        );

        // 6. Post-custody crash-before-effect check
        if self.supervisor.is_crash_after_custody_before_effect() {
            commit_fresh_authorization(lease_ctx.fresh_authorization, &unit_context)?;
            return Err(local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                unit_context,
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::DomainControl,
                    exit_code: None,
                }),
            ));
        }

        // 7. Pre-effect host conflict check
        let host_conflict = match (&lease_ctx.cmd_view, operation) {
            (
                LifecycleCommandView::SingleInstanceLock(lock_cmd),
                LifecycleOperationKind::AcquireLock,
            ) => check_lock_contention(self, &accepted_forms, stage_key_wide, lock_cmd).await?,
            (LifecycleCommandView::DaemonService(svc_cmd), _) => {
                check_service_prerequisite_conflict(
                    self,
                    &accepted_forms,
                    operation,
                    stage_key_wide,
                    svc_cmd,
                )
                .await?
            }
            _ => None,
        };

        if let Some(conflict_detail) = host_conflict {
            let fact_bytes =
                observed_conflict_fact_bytes(&lease_ctx.cmd_view, conflict_detail.kind());
            let now = self.clock.now_unix_millis();
            let settled_res = call_store_settle_observed_conflict(
                self,
                SettleStageParams {
                    lifecycle_op: operation,
                    stage_key: stage_key_wide,
                    active_fencing_token: lease_ctx.active_fencing_token,
                    input_fingerprint: lease_ctx.input_fingerprint,
                    deduplication_identity: lease_ctx.deduplication_identity,
                    call_started_at_unix_millis: now,
                },
                ObservedSettlementFactKind::CounterpartyStateOccupied,
                fact_bytes,
            )
            .await;
            self.remove_staged_command(&staged_key);
            let unconsumed = match settled_res {
                Ok(settled) => {
                    if lease_ctx.is_fresh {
                        lease_ctx.fresh_authorization
                    } else {
                        reconstruct_authorization_from_recovered_inputs(
                            accepted_forms.accepted_authorization_slot,
                            &settled.released_unconsumed_inputs,
                        )
                    }
                }
                Err(store_err) => {
                    return Err(map_store_error_to_lifecycle_error(
                        store_err,
                        unit_context,
                        lease_ctx.fresh_authorization,
                    ));
                }
            };
            return Err(local_pre_custody_error(
                LifecyclePreCustodyDisposition::ValueRefusal,
                unit_context,
                conflict_detail,
                unconsumed,
            ));
        }

        // 8. Execute host mutation
        let outcome = match &lease_ctx.cmd_view {
            LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
                execute_lock_mutation(
                    self,
                    &accepted_forms,
                    LockMutationContext {
                        operation,
                        stage_key: stage_key_wide,
                        active_fencing_token: lease_ctx.active_fencing_token,
                    },
                    lock_cmd,
                )
                .await?
            }
            LifecycleCommandView::DaemonService(svc_cmd) => {
                execute_service_mutation(
                    self,
                    &accepted_forms,
                    ServiceMutationContext {
                        operation,
                        finality_mode: params.plan_params.finality_mode(),
                        stage_key: stage_key_wide,
                        active_fencing_token: lease_ctx.active_fencing_token,
                    },
                    svc_cmd,
                )
                .await?
            }
        };
        commit_fresh_authorization(lease_ctx.fresh_authorization, &unit_context)?;

        // 9. Post-effect crash-before-settle check
        if self.supervisor.is_crash_after_effect_before_settle() {
            return Err(local_post_custody_error(
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                unit_context,
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::CustodyLease,
                    exit_code: None,
                }),
            ));
        }

        // 10. Commit OutputProducts via SettleStageOutcome
        let settle_now = self.clock.now_unix_millis();
        call_store_settle_output(
            self,
            SettleStageParams {
                lifecycle_op: operation,
                stage_key: stage_key_wide,
                active_fencing_token: lease_ctx.active_fencing_token,
                input_fingerprint: lease_ctx.input_fingerprint,
                deduplication_identity: lease_ctx.deduplication_identity,
                call_started_at_unix_millis: settle_now,
            },
            &outcome,
        )
        .await
        .map_err(|store_err| {
            map_store_error_to_lifecycle_error(store_err, unit_context.clone(), None)
        })?;
        self.remove_staged_command(&staged_key);

        if self.supervisor.is_verification_failed_after_settle() {
            return Err(local_post_custody_error(
                LifecyclePostCustodyDisposition::SettledPostEffect,
                unit_context,
                LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::DomainControl,
                    exit_code: None,
                }),
            ));
        }

        Ok(LifecycleFamilyOutput { outcome })
    }
}
