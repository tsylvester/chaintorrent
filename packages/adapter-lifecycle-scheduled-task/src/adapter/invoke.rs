//! Cohesive `Send`-future [`ILifecyclePort`] implementation and pre-custody intake for [`ScheduledTaskLifecycleAdapter`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementFactKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use idempotency_store_port::declaration::IdempotencyNamespace;
use lifecycle_port::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleAcceptedForms, LifecycleCompositionRefusal, accept_lifecycle,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleFamilyOutput, LifecycleInvocationEnvelope,
    LifecycleOperationKind, LifecycleOperationNarrowing, SingleUseLifecycleAuthorizationProduct,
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
    ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskLifecycleError,
    ScheduledTaskSupervisorFailureKind,
};

use super::interface::ScheduledTaskLifecycleAdapter;
use super::invoke_lease::{LeaseAcquisitionOutcome, acquire_or_resume_lease};
use super::lock_file::LockFilesystemCallError;
use super::store::{
    ObservedConflictSettlementInput, SettleStageParams, call_store_settle_observed_conflict,
    call_store_settle_output, map_store_error,
};
use super::store_codec::reconstruct_authorization_from_recovered_inputs;
#[cfg(any(test, feature = "test-support"))]
use super::supervisor::SupervisorPostCustodyPosture;
use super::supervisor::SupervisorPreCustodyPosture;
use super::telemetry::{emit_outcome_err, emit_outcome_ok, open_invoke_span};

pub(super) type StagedCommandKey = (IdempotencyNamespace, ExecutionStageIdempotencyKey);

pub(super) fn extract_envelope_auth(
    envelope: LifecycleInvocationEnvelope,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
        LifecycleInvocationEnvelope::ResumeByKey => None,
    }
}

const fn map_composition_refusal_slot(
    refusal: LifecycleCompositionRefusal,
) -> LifecycleReceiptSlot {
    match refusal.refused_input_slot() {
        Some(slot) => LifecycleReceiptSlot::from_input_slot(slot),
        None => match refusal {
            LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation { .. }
            | LifecycleCompositionRefusal::MissingRequiredSlotRelation { .. } => {
                LifecycleReceiptSlot::Authorization
            }
            LifecycleCompositionRefusal::HostPlatformMismatch { .. }
            | LifecycleCompositionRefusal::UnacceptedPrivilegeScope { .. }
            | LifecycleCompositionRefusal::UnacceptedLockScope { .. }
            | LifecycleCompositionRefusal::UnacceptedPrincipalIdForm { .. }
            | LifecycleCompositionRefusal::UnacceptedBinaryRootCodec { .. }
            | LifecycleCompositionRefusal::UnacceptedOperation { .. }
            | LifecycleCompositionRefusal::UnacceptedFinalityMode { .. }
            | LifecycleCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                ..
            }
            | LifecycleCompositionRefusal::UnadmittedCrashRepetition { .. }
            | LifecycleCompositionRefusal::UnacceptedCommandForm { .. }
            | LifecycleCompositionRefusal::CommandSlotFormMismatch { .. }
            | LifecycleCompositionRefusal::UnacceptedAuthorizationSlotForm { .. }
            | LifecycleCompositionRefusal::AuthorizationSlotFormMismatch { .. }
            | LifecycleCompositionRefusal::UnexpectedSingleUseWrapperForm { .. }
            | LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused { .. }
            | LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch { .. } => {
                LifecycleReceiptSlot::Command
            }
        },
    }
}

pub(super) fn supervisor_pre_err(
    operation: LifecycleOperationKind,
    disposition: LifecyclePreCustodyDisposition,
    failure_kind: ScheduledTaskSupervisorFailureKind,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    Box::new(
        ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
            operation,
            spec: ScheduledTaskErrorSpec::PreCustodySupervisor {
                disposition,
                failure_kind,
                unconsumed_authorization,
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) fn supervisor_post_err(
    operation: LifecycleOperationKind,
    disposition: LifecyclePostCustodyDisposition,
    failure_kind: ScheduledTaskSupervisorFailureKind,
) -> Box<LifecycleError> {
    Box::new(
        ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
            operation,
            spec: ScheduledTaskErrorSpec::PostCustodySupervisor {
                disposition,
                failure_kind,
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) fn map_fs_post_err(
    operation: LifecycleOperationKind,
    err: LockFilesystemCallError,
) -> Box<LifecycleError> {
    match err {
        LockFilesystemCallError::Filesystem(fs_err) => Box::new(
            ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
                operation,
                spec: ScheduledTaskErrorSpec::PostCustodyFilesystem {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    error: fs_err,
                },
            })
            .into_lifecycle_error(),
        ),
        LockFilesystemCallError::ProtocolFault => supervisor_post_err(
            operation,
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
        ),
    }
}

pub(super) fn commit_fresh_authorization(
    operation: LifecycleOperationKind,
    auth: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Result<(), Box<LifecycleError>> {
    if let Some(authorization) = auth
        && let Err(commit_err) = authorization.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
    {
        return Err(supervisor_pre_err(
            operation,
            LifecyclePreCustodyDisposition::ValueRefusal,
            ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
            Some(commit_err.into_unconsumed()),
        ));
    }
    Ok(())
}

impl ILifecyclePort for ScheduledTaskLifecycleAdapter {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        let operation = params.plan_params.operation();
        let execution_scope = payload.idempotency_key.execution_scope_kind().name();
        let envelope_kind = match payload.envelope {
            LifecycleInvocationEnvelope::Fresh(_) => "fresh",
            LifecycleInvocationEnvelope::ResumeByKey => "resume_by_key",
        };
        let span = open_invoke_span(operation, execution_scope, envelope_kind);
        Box::pin(
            async move {
                match self.invoke_inner(params, payload).await {
                    Ok(output) => {
                        emit_outcome_ok(output.outcome.form_descriptor());
                        Ok(output)
                    }
                    Err(err) => {
                        emit_outcome_err(&err);
                        Err(*err)
                    }
                }
            }
            .instrument(span),
        )
    }
}

impl ScheduledTaskLifecycleAdapter {
    async fn invoke_inner(
        &self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
        let operation = params.plan_params.operation();

        match self.supervisor.pre_custody_posture() {
            SupervisorPreCustodyPosture::Healthy => {}
            #[cfg(any(test, feature = "test-support"))]
            SupervisorPreCustodyPosture::Unavailable => {
                return Err(supervisor_pre_err(
                    operation,
                    LifecyclePreCustodyDisposition::PreEffectFailure,
                    ScheduledTaskSupervisorFailureKind::SupervisorUnavailable,
                    extract_envelope_auth(payload.envelope),
                ));
            }
            #[cfg(any(test, feature = "test-support"))]
            SupervisorPreCustodyPosture::PrivilegeRefused => {
                return Err(supervisor_pre_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    ScheduledTaskSupervisorFailureKind::PrivilegeScopeDenied,
                    extract_envelope_auth(payload.envelope),
                ));
            }
        }

        let (accepted_forms, payload) = self.validate_acceptance_and_scope(&params, payload)?;

        if let LifecycleOperationNarrowing::Inspection(inspection_op) = operation.into_narrowing() {
            return match payload.envelope {
                LifecycleInvocationEnvelope::ResumeByKey => Err(supervisor_pre_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                    None,
                )),
                LifecycleInvocationEnvelope::Fresh(input) => {
                    self.handle_read_only_inspection(
                        inspection_op,
                        payload.idempotency_key,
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

        #[cfg(any(test, feature = "test-support"))]
        if self.supervisor.post_custody_posture()
            == SupervisorPostCustodyPosture::CrashAfterCustodyBeforeEffect
        {
            commit_fresh_authorization(operation, lease_ctx.fresh_authorization)?;
            return Err(supervisor_post_err(
                operation,
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                ScheduledTaskSupervisorFailureKind::SupervisorUnavailable,
            ));
        }

        if let Some(conflict) = super::invoke_lease::check_host_conflict(
            self,
            operation,
            params.plan_params.finality_mode(),
            stage_key_wide,
            &lease_ctx.cmd_view,
        )
        .await?
        {
            let latest_now = self.supervisor.current_unix_millis();
            let settle = SettleStageParams {
                operation,
                stage_key: stage_key_wide,
                active_fencing_token: lease_ctx.active_fencing_token,
                input_fingerprint: lease_ctx.input_fingerprint,
                deduplication_identity: lease_ctx.deduplication_identity,
                call_started_at_unix_millis: latest_now,
            };
            let settled_response = call_store_settle_observed_conflict(
                self,
                &settle,
                ObservedConflictSettlementInput {
                    fact_kind: conflict.fact_kind,
                    observed_at_unix_millis: conflict.observed_at_unix_millis,
                    observed_fact_bytes: conflict.observed_fact_bytes,
                },
            )
            .await;
            self.supervisor.remove_staged_command(&staged_key);
            let recovered_auth = match settled_response {
                Ok(settled) => {
                    if conflict.fact_kind == ObservedSettlementFactKind::NoEffectObserved {
                        if lease_ctx.is_fresh {
                            lease_ctx.fresh_authorization
                        } else {
                            reconstruct_authorization_from_recovered_inputs(
                                accepted_forms.accepted_authorization_slot,
                                &settled.released_unconsumed_inputs,
                            )
                        }
                    } else {
                        None
                    }
                }
                Err(store_err) => {
                    return Err(Box::new(map_store_error(
                        operation,
                        store_err,
                        lease_ctx.fresh_authorization,
                        accepted_forms.accepted_authorization_slot,
                    )));
                }
            };
            return Err(supervisor_pre_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                conflict.failure_kind,
                recovered_auth,
            ));
        }

        let outcome = super::invoke_lease::execute_host_mutation(
            self,
            operation,
            params.plan_params.finality_mode(),
            stage_key_wide,
            lease_ctx.active_fencing_token,
            &accepted_forms,
            &lease_ctx.cmd_view,
        )
        .await?;
        commit_fresh_authorization(operation, lease_ctx.fresh_authorization)?;

        #[cfg(any(test, feature = "test-support"))]
        if self.supervisor.post_custody_posture()
            == SupervisorPostCustodyPosture::CrashAfterEffectBeforeSettle
        {
            return Err(supervisor_post_err(
                operation,
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                ScheduledTaskSupervisorFailureKind::SupervisorUnavailable,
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
        self.supervisor.remove_staged_command(&staged_key);

        #[cfg(any(test, feature = "test-support"))]
        if self.supervisor.post_custody_posture()
            == SupervisorPostCustodyPosture::VerificationFailedAfterSettle
        {
            return Err(supervisor_post_err(
                operation,
                LifecyclePostCustodyDisposition::SettledPostEffect,
                ScheduledTaskSupervisorFailureKind::PostEffectStateDivergence,
            ));
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = self.supervisor.post_custody_posture();

        Ok(LifecycleFamilyOutput { outcome })
    }

    fn validate_acceptance_and_scope(
        &self,
        params: &LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> Result<(LifecycleAcceptedForms, LifecyclePayload), Box<LifecycleError>> {
        let operation = params.plan_params.operation();
        let (input_forms, received_single_use_form) = match &payload.envelope {
            LifecycleInvocationEnvelope::Fresh(input) => (
                input.input_forms(),
                input
                    .authorization
                    .as_ref()
                    .map(SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor),
            ),
            LifecycleInvocationEnvelope::ResumeByKey => (
                params.plan_params.expected_input_forms(),
                match params.plan_params.authorization_slot() {
                    LifecycleAuthorizationSlotForm::Absent => None,
                    LifecycleAuthorizationSlotForm::Required(auth_form) => {
                        Some(auth_form.single_use_form_descriptor())
                    }
                },
            ),
        };
        let accepted_forms = match accept_lifecycle(
            &LifecycleAcceptanceDeps,
            LifecycleAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params,
            },
            LifecycleAcceptancePayload {
                input_forms,
                received_single_use_form,
            },
        ) {
            Ok(accepted) => accepted,
            Err(composition_refusal) => {
                return Err(Box::new(LifecycleError::new(
                    LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PreCustodyRefusal {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: map_composition_refusal_slot(composition_refusal),
                            },
                            unconsumed_authorization: extract_envelope_auth(payload.envelope),
                        },
                    },
                )));
            }
        };
        let actual_scope = payload.idempotency_key.execution_scope_kind();
        if !accepted_forms
            .admitted_execution_scopes
            .contains(&actual_scope)
        {
            return Err(supervisor_pre_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                extract_envelope_auth(payload.envelope),
            ));
        }
        Ok((accepted_forms, payload))
    }
}
