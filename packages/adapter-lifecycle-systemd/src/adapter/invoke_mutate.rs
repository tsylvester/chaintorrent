//! Irreversible mutation settlement orchestration for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementFactKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use idempotency_store_port::declaration::ServiceDeduplicationIdentity;
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleCommandView, LifecycleFamilyOutput, LifecycleFinalityMode,
    LifecycleInvocationEnvelope, LifecycleOperationKind, LifecycleOperationNarrowing,
    LifecycleOutcomeProduct, LifecycleUnitName, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use crate::error::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorContext,
    SystemdLifecycleErrorContextParams, SystemdLifecycleErrorSpec,
    SystemdLifecycleErrorVerifiedParams, SystemdLifecycleOperationContext,
    SystemdSupervisorFailure, SystemdSupervisorFailureKind, SystemdSupervisorFailureParams,
    SystemdUnitDiagnosticState,
};

use super::fs_ops::{fs_remove_entry, staged_command_rel_path};
use super::interface::SystemdLifecycleAdapter;
use super::invoke_lease::{acquire_fresh_lease, resume_lease_by_key};
use super::invoke_mutate_ops::{
    ServiceMutationContext, execute_lock_mutation, execute_service_mutation,
};
use super::store_helpers::{map_store_error, reconstruct_authorization_from_recovered_inputs};
use super::store_ops::{
    ObservedConflictSettlementInput, SettleStageParams, call_store_settle_observed_conflict,
    call_store_settle_output,
};

pub(super) struct ActiveLease {
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) cmd_view: LifecycleCommandView,
    pub(super) fresh_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    pub(super) is_fresh: bool,
}

pub(super) struct ConflictObservation {
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) observed_fact_bytes: Vec<u8>,
    pub(super) supervisor_failure: SystemdSupervisorFailure,
}

pub(super) enum MutationStep {
    Applied(LifecycleOutcomeProduct),
    SettledConflict(ConflictObservation),
}

pub(super) fn build_mutation_context(
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    optional_fencing_token: Option<FencingToken>,
    accepted_forms: &LifecycleAcceptedForms,
    optional_unit_name: Option<LifecycleUnitName>,
) -> SystemdLifecycleErrorContext {
    let operation_context = match operation.into_narrowing() {
        LifecycleOperationNarrowing::Inspection(op) => {
            SystemdLifecycleOperationContext::Inspection {
                operation: op,
                optional_idempotency_key: Some(idempotency_key),
            }
        }
        LifecycleOperationNarrowing::PrimaryMutation(op) => {
            SystemdLifecycleOperationContext::KeyedMutation {
                operation: op,
                idempotency_key,
                optional_fencing_token,
            }
        }
        LifecycleOperationNarrowing::SagaCompletion(op) => {
            SystemdLifecycleOperationContext::SagaCompletion {
                operation: op,
                idempotency_key,
                optional_fencing_token,
            }
        }
    };
    SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
        operation_context,
        optional_privilege_scope: Some(accepted_forms.privilege_scope),
        optional_lock_scope: Some(accepted_forms.lock_scope),
        optional_unit_name,
    })
}

pub(super) fn commit_fresh_authorization(
    auth: Option<SingleUseLifecycleAuthorizationProduct>,
    context: SystemdLifecycleErrorContext,
) -> Result<(), Box<LifecycleError>> {
    if let Some(authorization) = auth
        && let Err(commit_err) = authorization.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
    {
        let decl_err = commit_err.reason().clone();
        let unconsumed = commit_err.into_unconsumed();
        return Err(Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PreCustody {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    context,
                    cause: SystemdLifecycleErrorCause::Declaration(Box::new(decl_err)),
                    unconsumed_authorization: Some(unconsumed),
                },
            })
            .into_lifecycle_error(),
        ));
    }
    Ok(())
}

pub(super) async fn handle_irreversible_mutation(
    adapter: &SystemdLifecycleAdapter,
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    idempotency_key: ExecutionStageIdempotencyKey,
    accepted_forms: &LifecycleAcceptedForms,
    envelope: LifecycleInvocationEnvelope,
) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
    let now_start = adapter
        .supervisor
        .now_unix_millis(idempotency_key.issued_at_unix_millis());

    let lease = match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => {
            match acquire_fresh_lease(
                adapter,
                operation,
                idempotency_key,
                now_start,
                accepted_forms,
                input,
            )
            .await?
            {
                Ok(replayed) => return Ok(replayed),
                Err(active) => *active,
            }
        }
        LifecycleInvocationEnvelope::ResumeByKey => {
            match resume_lease_by_key(
                adapter,
                operation,
                idempotency_key,
                now_start,
                accepted_forms,
            )
            .await?
            {
                Ok(replayed) => return Ok(replayed),
                Err(active) => *active,
            }
        }
    };

    let unit_name = lease.cmd_view.service_unit_id().clone();
    let fenced_ctx = || {
        build_mutation_context(
            operation,
            idempotency_key,
            Some(lease.active_fencing_token),
            accepted_forms,
            Some(unit_name.clone()),
        )
    };

    if adapter
        .supervisor
        .post_custody_crash_before_effect(operation)
    {
        commit_fresh_authorization(lease.fresh_authorization, fenced_ctx())?;
        return Err(Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context: fenced_ctx(),
                    cause: SystemdLifecycleErrorCause::Supervisor(SystemdSupervisorFailure::new(
                        SystemdSupervisorFailureParams {
                            kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
                            optional_unit_state: None,
                            optional_exit_code: None,
                        },
                    )),
                },
            })
            .into_lifecycle_error(),
        ));
    }

    let now_exec = adapter
        .supervisor
        .now_unix_millis(idempotency_key.issued_at_unix_millis());

    let step = match &lease.cmd_view {
        LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
            execute_lock_mutation(
                adapter,
                operation,
                idempotency_key,
                now_exec,
                accepted_forms,
                &lease,
                lock_cmd,
            )
            .await?
        }
        LifecycleCommandView::DaemonService(svc_cmd) => {
            execute_service_mutation(
                adapter,
                ServiceMutationContext {
                    operation,
                    finality_mode,
                    idempotency_key,
                    now_unix_millis: now_exec,
                    accepted_forms,
                    lease: &lease,
                    svc_cmd,
                },
            )
            .await?
        }
    };

    let outcome = match step {
        MutationStep::SettledConflict(conflict) => {
            let settle_res = call_store_settle_observed_conflict(
                adapter,
                SettleStageParams {
                    stage_key: idempotency_key.into_stage_idempotency_key(),
                    active_fencing_token: lease.active_fencing_token,
                    input_fingerprint: lease.input_fingerprint,
                    deduplication_identity: lease.deduplication_identity,
                    call_started_at_unix_millis: now_exec,
                },
                ObservedConflictSettlementInput {
                    fact_kind: conflict.fact_kind,
                    observed_at_unix_millis: conflict.observed_at_unix_millis,
                    observed_fact_bytes: conflict.observed_fact_bytes,
                },
            )
            .await;
            let _ = fs_remove_entry(
                adapter,
                idempotency_key,
                lease.active_fencing_token,
                &staged_command_rel_path(idempotency_key),
            )
            .await;
            let unconsumed = match settle_res {
                Ok(settled) => {
                    if lease.is_fresh {
                        lease.fresh_authorization
                    } else {
                        reconstruct_authorization_from_recovered_inputs(
                            accepted_forms.accepted_authorization_slot,
                            &settled.released_unconsumed_inputs,
                        )
                    }
                }
                Err(store_err) => {
                    return Err(map_store_error(
                        store_err,
                        fenced_ctx(),
                        accepted_forms.accepted_authorization_slot,
                        lease.fresh_authorization,
                    ));
                }
            };
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PreCustody {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        context: fenced_ctx(),
                        cause: SystemdLifecycleErrorCause::Supervisor(conflict.supervisor_failure),
                        unconsumed_authorization: unconsumed,
                    },
                })
                .into_lifecycle_error(),
            ));
        }
        MutationStep::Applied(outcome) => {
            commit_fresh_authorization(lease.fresh_authorization, fenced_ctx())?;
            outcome
        }
    };

    if adapter
        .supervisor
        .post_effect_crash_before_settle(operation)
    {
        return Err(Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    context: fenced_ctx(),
                    cause: SystemdLifecycleErrorCause::Supervisor(SystemdSupervisorFailure::new(
                        SystemdSupervisorFailureParams {
                            kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
                            optional_unit_state: None,
                            optional_exit_code: None,
                        },
                    )),
                },
            })
            .into_lifecycle_error(),
        ));
    }

    let now_settle = adapter
        .supervisor
        .now_unix_millis(idempotency_key.issued_at_unix_millis());
    call_store_settle_output(
        adapter,
        SettleStageParams {
            stage_key: idempotency_key.into_stage_idempotency_key(),
            active_fencing_token: lease.active_fencing_token,
            input_fingerprint: lease.input_fingerprint,
            deduplication_identity: lease.deduplication_identity,
            call_started_at_unix_millis: now_settle,
        },
        &outcome,
    )
    .await
    .map_err(|store_err| {
        map_store_error(
            store_err,
            fenced_ctx(),
            accepted_forms.accepted_authorization_slot,
            None,
        )
    })?;

    let _ = fs_remove_entry(
        adapter,
        idempotency_key,
        lease.active_fencing_token,
        &staged_command_rel_path(idempotency_key),
    )
    .await;

    if adapter
        .supervisor
        .post_settle_verification_failed(operation)
    {
        return Err(Box::new(
            SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                spec: SystemdLifecycleErrorSpec::PostCustody {
                    disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                    context: fenced_ctx(),
                    cause: SystemdLifecycleErrorCause::Supervisor(SystemdSupervisorFailure::new(
                        SystemdSupervisorFailureParams {
                            kind: SystemdSupervisorFailureKind::UnitStateTransitionRejected,
                            optional_unit_state: Some(SystemdUnitDiagnosticState::Failed),
                            optional_exit_code: None,
                        },
                    )),
                },
            })
            .into_lifecycle_error(),
        ));
    }

    Ok(LifecycleFamilyOutput { outcome })
}
