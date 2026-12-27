//! [`ILifecyclePort`] implementation for [`WindowsServiceLifecycleAdapter`] with secret-free `tracing` spans/outcome events (zero measured durations), `filesystem-port/call` single-instance lock custody, durable `idempotency-store-port/call` leases, and private Windows SCM supervisor dispatch.

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use lifecycle_port::declaration::{
    LifecycleCommandView, LifecycleFamilyOutput, LifecycleInvocationEnvelope,
    LifecycleLockOutcomeView, LifecycleLockStatus, LifecycleOperationKind,
    LifecycleOperationNarrowing, LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
    LifecycleOutcomeView, LifecycleTargetKind,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};
use lifecycle_port::port::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams,
};
use tracing::Instrument;

use crate::error::WindowsServiceSupervisorFailureKind;

use super::execution_helpers::{
    commit_fresh_authorization, emit_deadline_setting_event, emit_outcome_event,
    extract_envelope_auth, map_filesystem_err, map_scm_pre_custody_err, run_with_optional_timeout,
    supervisor_post_custody_err, supervisor_pre_custody_err,
};
use super::execution_inspect::handle_read_only_inspection;
use super::execution_lease::{
    LeaseAcquisitionOutcome, acquire_or_resume_lease, validate_acceptance_and_scope,
};
use super::interface::{WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET, WindowsServiceLifecycleAdapter};
use super::lock_store::{
    LockMarkerRecord, classify_lock_marker, read_lock_marker, remove_lock_marker, write_lock_marker,
};
use super::scm_backend::{ScmServiceMutationParams, encode_observed_lifecycle_fact_bytes};
use super::store_bridge::{map_store_error, reconstruct_authorization_from_recovered_inputs};
use super::store_dispatch::{
    ObservedConflictSettlementInput, SettleStageParams, call_store_settle_observed_conflict,
    call_store_settle_output,
};

impl ILifecyclePort for WindowsServiceLifecycleAdapter {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        let is_resume = matches!(payload.envelope, LifecycleInvocationEnvelope::ResumeByKey);
        let span = tracing::info_span!(
            target: WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET,
            "lifecycle.windows_service.invoke",
            member = "windows_service",
            operation = params.plan_params.operation().name(),
            host_platform = "windows",
            privilege_scope = "system_elevated",
            lock_scope = params.plan_params.lock_scope().name(),
            execution_scope = payload.idempotency_key.execution_scope_kind().name(),
            is_resume = is_resume,
        );
        Box::pin(
            async move {
                let result = self.invoke_inner(params, payload).await.map_err(|err| *err);
                emit_outcome_event(&result);
                result
            }
            .instrument(span),
        )
    }
}

impl WindowsServiceLifecycleAdapter {
    async fn invoke_inner(
        &self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
        let operation = params.plan_params.operation();

        if let Err(scm_err) = self.supervisor.check_pre_custody_gate(operation) {
            return Err(map_scm_pre_custody_err(
                operation,
                scm_err,
                extract_envelope_auth(payload.envelope),
            ));
        }

        let (accepted_forms, payload) = validate_acceptance_and_scope(self, &params, payload)?;

        if let LifecycleOperationNarrowing::Inspection(inspection_op) = operation.into_narrowing() {
            return match payload.envelope {
                LifecycleInvocationEnvelope::ResumeByKey => Err(supervisor_pre_custody_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                    None,
                    None,
                )),
                LifecycleInvocationEnvelope::Fresh(input) => {
                    handle_read_only_inspection(
                        self,
                        inspection_op,
                        payload.idempotency_key.into_stage_idempotency_key(),
                        &accepted_forms,
                        input,
                    )
                    .await
                }
            };
        }

        let staged_key = (
            self.store_call_params.plan_params.namespace().clone(),
            payload.idempotency_key,
        );
        let stage_key_wide = payload.idempotency_key.into_stage_idempotency_key();
        let initial_now = self.supervisor.current_unix_millis();

        let lease_ctx = match acquire_or_resume_lease(
            self,
            operation,
            payload.idempotency_key,
            initial_now,
            &accepted_forms,
            &staged_key,
            payload.envelope,
        )
        .await?
        {
            LeaseAcquisitionOutcome::Replayed(output) => return Ok(output),
            LeaseAcquisitionOutcome::Granted(ctx) => *ctx,
        };

        if let Err(scm_err) = self
            .supervisor
            .check_post_custody_before_effect_gate(operation)
        {
            commit_fresh_authorization(operation, lease_ctx.fresh_authorization)?;
            let post_disp = if scm_err.is_ambiguous_in_flight {
                LifecyclePostCustodyDisposition::AmbiguousInFlight
            } else {
                LifecyclePostCustodyDisposition::SettledPostEffect
            };
            return Err(supervisor_post_custody_err(
                operation,
                post_disp,
                scm_err.failure_kind,
                scm_err.win32_status_code,
            ));
        }

        let outcome = match &lease_ctx.cmd_view {
            LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
                let effective_deadline = self.settings.supervisor_deadline_millis();
                let current_marker = match run_with_optional_timeout(
                    effective_deadline,
                    read_lock_marker(self, stage_key_wide, lock_cmd, effective_deadline),
                )
                .await
                {
                    Ok(Ok(marker)) => marker,
                    Ok(Err(fs_err)) => {
                        return Err(map_filesystem_err(
                            operation,
                            fs_err,
                            false,
                            lease_ctx.fresh_authorization,
                        ));
                    }
                    Err(()) => {
                        emit_deadline_setting_event(operation, false);
                        return Err(supervisor_post_custody_err(
                            operation,
                            LifecyclePostCustodyDisposition::AmbiguousInFlight,
                            WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut,
                            None,
                        ));
                    }
                };
                let now = self.supervisor.current_unix_millis();
                let (status, _holder_principal, holder_token, observed_at) =
                    classify_lock_marker(current_marker.as_ref(), self.instance_id, lock_cmd, now);
                if status == LifecycleLockStatus::HeldByOtherInstance {
                    let fact_bytes = encode_observed_lifecycle_fact_bytes(
                        operation,
                        LifecycleTargetKind::SingleInstanceLock,
                        LifecycleLockStatus::HeldByOtherInstance.wire_code(),
                        0_u8,
                        holder_token,
                    );
                    let settled_res = call_store_settle_observed_conflict(
                        self,
                        SettleStageParams {
                            operation,
                            stage_key: stage_key_wide,
                            active_fencing_token: lease_ctx.active_fencing_token,
                            input_fingerprint: lease_ctx.input_fingerprint,
                            deduplication_identity: lease_ctx.deduplication_identity,
                            call_started_at_unix_millis: now,
                        },
                        ObservedConflictSettlementInput {
                            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                            observed_at_unix_millis: observed_at,
                            observed_fact_bytes: fact_bytes,
                        },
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
                                    lease_ctx.staged_authorization_view.as_ref(),
                                )
                            }
                        }
                        Err(store_err) => {
                            return Err(Box::new(map_store_error(
                                operation,
                                store_err,
                                lease_ctx.fresh_authorization,
                            )));
                        }
                    };
                    return Err(supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        WindowsServiceSupervisorFailureKind::SingleInstanceLockContention,
                        None,
                        unconsumed,
                    ));
                }

                let lock_status = match operation {
                    LifecycleOperationKind::AcquireLock => {
                        let Some(lease_expires_at_unix_millis) =
                            now.checked_add(lock_cmd.lease_ttl_millis)
                        else {
                            return Err(supervisor_pre_custody_err(
                                operation,
                                LifecyclePreCustodyDisposition::PreEffectFailure,
                                WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                                None,
                                lease_ctx.fresh_authorization,
                            ));
                        };
                        let marker = LockMarkerRecord {
                            holder_instance_id: self.instance_id,
                            fencing_token: lease_ctx.active_fencing_token,
                            acquired_at_unix_millis: now,
                            lease_expires_at_unix_millis,
                            lock_scope: lock_cmd.lock_scope,
                            owner_principal: lock_cmd.owner_principal.clone(),
                        };
                        match run_with_optional_timeout(
                            effective_deadline,
                            write_lock_marker(
                                self,
                                stage_key_wide,
                                lease_ctx.active_fencing_token,
                                lock_cmd,
                                &marker,
                                effective_deadline,
                            ),
                        )
                        .await
                        {
                            Ok(Ok(())) => LifecycleLockStatus::HeldByCaller,
                            Ok(Err(fs_err)) => {
                                return Err(map_filesystem_err(operation, fs_err, true, None));
                            }
                            Err(()) => {
                                emit_deadline_setting_event(operation, false);
                                return Err(supervisor_post_custody_err(
                                    operation,
                                    LifecyclePostCustodyDisposition::AmbiguousInFlight,
                                    WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut,
                                    None,
                                ));
                            }
                        }
                    }
                    LifecycleOperationKind::ReleaseLock => {
                        match run_with_optional_timeout(
                            effective_deadline,
                            remove_lock_marker(
                                self,
                                stage_key_wide,
                                lease_ctx.active_fencing_token,
                                lock_cmd,
                                effective_deadline,
                            ),
                        )
                        .await
                        {
                            Ok(Ok(())) => LifecycleLockStatus::Unlocked,
                            Ok(Err(fs_err)) => {
                                return Err(map_filesystem_err(operation, fs_err, true, None));
                            }
                            Err(()) => {
                                emit_deadline_setting_event(operation, false);
                                return Err(supervisor_post_custody_err(
                                    operation,
                                    LifecyclePostCustodyDisposition::AmbiguousInFlight,
                                    WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut,
                                    None,
                                ));
                            }
                        }
                    }
                    LifecycleOperationKind::InspectLock
                    | LifecycleOperationKind::InstallService
                    | LifecycleOperationKind::StartService
                    | LifecycleOperationKind::StopService
                    | LifecycleOperationKind::RestartService
                    | LifecycleOperationKind::EnableService
                    | LifecycleOperationKind::InspectService
                    | LifecycleOperationKind::RemoveService
                    | LifecycleOperationKind::FinalizeService
                    | LifecycleOperationKind::CompensateService => LifecycleLockStatus::Unlocked,
                };
                commit_fresh_authorization(operation, lease_ctx.fresh_authorization)?;
                let view = LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                    host_platform: lock_cmd.host_platform,
                    privilege_scope: lock_cmd.privilege_scope,
                    lock_scope: lock_cmd.lock_scope,
                    provisional: accepted_forms.computed_outcome_form.is_provisional(),
                    owner_principal: lock_cmd.owner_principal.clone(),
                    service_unit_id: lock_cmd.service_unit_id.clone(),
                    lock_status,
                    fencing_token: lease_ctx.active_fencing_token,
                    observed_at_unix_millis: now,
                });
                LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
                    form_descriptor: accepted_forms.computed_outcome_form,
                    view,
                })
                .map_err(|_| {
                    supervisor_post_custody_err(
                        operation,
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                    )
                })?
            }
            LifecycleCommandView::DaemonService(svc_cmd) => {
                if let Some(conflict) = self.supervisor.check_service_conflict(
                    operation,
                    params.plan_params.finality_mode(),
                    svc_cmd,
                ) {
                    let now = self.supervisor.current_unix_millis();
                    let settled_res = call_store_settle_observed_conflict(
                        self,
                        SettleStageParams {
                            operation,
                            stage_key: stage_key_wide,
                            active_fencing_token: lease_ctx.active_fencing_token,
                            input_fingerprint: lease_ctx.input_fingerprint,
                            deduplication_identity: lease_ctx.deduplication_identity,
                            call_started_at_unix_millis: now,
                        },
                        ObservedConflictSettlementInput {
                            fact_kind: conflict.fact_kind,
                            observed_at_unix_millis: conflict.observed_at_unix_millis,
                            observed_fact_bytes: conflict.observed_fact_bytes,
                        },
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
                                    lease_ctx.staged_authorization_view.as_ref(),
                                )
                            }
                        }
                        Err(store_err) => {
                            return Err(Box::new(map_store_error(
                                operation,
                                store_err,
                                lease_ctx.fresh_authorization,
                            )));
                        }
                    };
                    return Err(supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        conflict.failure_kind,
                        conflict.win32_status_code,
                        unconsumed,
                    ));
                }

                let codec = accepted_forms
                    .binary_root_codec
                    .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
                let svc_view =
                    match self
                        .supervisor
                        .apply_service_mutation(ScmServiceMutationParams {
                            operation,
                            finality_mode: params.plan_params.finality_mode(),
                            active_fencing_token: lease_ctx.active_fencing_token,
                            provisional: accepted_forms.computed_outcome_form.is_provisional(),
                            binary_root_codec: codec,
                            cmd: svc_cmd,
                        }) {
                        Ok(view) => view,
                        Err(scm_err) => {
                            if scm_err.failure_kind
                                == WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut
                            {
                                emit_deadline_setting_event(
                                    operation,
                                    scm_err.is_shutdown_grace_timeout,
                                );
                            }
                            if scm_err.is_ambiguous_in_flight {
                                commit_fresh_authorization(
                                    operation,
                                    lease_ctx.fresh_authorization,
                                )?;
                                return Err(supervisor_post_custody_err(
                                    operation,
                                    LifecyclePostCustodyDisposition::AmbiguousInFlight,
                                    scm_err.failure_kind,
                                    scm_err.win32_status_code,
                                ));
                            }
                            return Err(map_scm_pre_custody_err(
                                operation,
                                scm_err,
                                lease_ctx.fresh_authorization,
                            ));
                        }
                    };
                commit_fresh_authorization(operation, lease_ctx.fresh_authorization)?;
                LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
                    form_descriptor: accepted_forms.computed_outcome_form,
                    view: LifecycleOutcomeView::ServiceOutcome(svc_view),
                })
                .map_err(|_| {
                    supervisor_post_custody_err(
                        operation,
                        LifecyclePostCustodyDisposition::AmbiguousInFlight,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                    )
                })?
            }
        };

        if let Err(scm_err) = self
            .supervisor
            .check_post_effect_before_settle_gate(operation)
        {
            return Err(supervisor_post_custody_err(
                operation,
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                scm_err.failure_kind,
                scm_err.win32_status_code,
            ));
        }

        let after_now = self.supervisor.current_unix_millis();
        let _settled = call_store_settle_output(
            self,
            SettleStageParams {
                operation,
                stage_key: stage_key_wide,
                active_fencing_token: lease_ctx.active_fencing_token,
                input_fingerprint: lease_ctx.input_fingerprint,
                deduplication_identity: lease_ctx.deduplication_identity,
                call_started_at_unix_millis: after_now,
            },
            &outcome,
        )
        .await?;

        self.remove_staged_command(&staged_key);

        if let Err(scm_err) = self.supervisor.check_post_settle_gate(operation) {
            return Err(supervisor_post_custody_err(
                operation,
                LifecyclePostCustodyDisposition::SettledPostEffect,
                scm_err.failure_kind,
                scm_err.win32_status_code,
            ));
        }

        Ok(LifecycleFamilyOutput { outcome })
    }

    fn remove_staged_command(&self, key: &super::interface::StagedCommandKey) {
        let mut guard = self
            .staged_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(key);
    }
}
