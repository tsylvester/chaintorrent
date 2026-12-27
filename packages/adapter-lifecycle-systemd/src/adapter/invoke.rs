//! [`ILifecyclePort`] implementation, outer secret-free `tracing` span/event instrumentation, and pre-custody gating for [`super::SystemdLifecycleAdapter`].

use lifecycle_port::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleCompositionRefusal, accept_lifecycle,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleDeclarationError, LifecycleFamilyOutput,
    LifecycleInvocationEnvelope, LifecycleOperationKind, LifecycleOperationNarrowing,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use lifecycle_port::port::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams,
};
use tracing::Instrument;

use crate::error::{
    SystemdLifecycleError, SystemdLifecycleErrorCause, SystemdLifecycleErrorSpec,
    SystemdLifecycleErrorVerifiedParams, SystemdSupervisorFailureKind,
};

use super::interface::{SYSTEMD_ADAPTER_TRACING_TARGET, SystemdLifecycleAdapter};
use super::invoke_inspect::handle_read_only_inspection;
use super::invoke_mutate::{build_mutation_context, handle_irreversible_mutation};

fn extract_envelope_auth(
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

fn emit_ok_event(operation: LifecycleOperationKind, output: &LifecycleFamilyOutput) {
    let outcome_form = output.outcome.form_descriptor();
    tracing::info!(
        target: SYSTEMD_ADAPTER_TRACING_TARGET,
        outcome = "ok",
        member = "systemd",
        operation = operation.name(),
        target_kind = outcome_form.target_kind().name(),
        provisional = outcome_form.is_provisional(),
        "systemd lifecycle port call succeeded",
    );
}

fn emit_err_event(operation: LifecycleOperationKind, error: &LifecycleError) {
    let refusal_kind = error
        .refusal_detail()
        .map_or("none", |detail| detail.kind().name());
    let unconsumed_authorization_form = error
        .unconsumed_authorization_form()
        .map_or("none", |form| form.authorization_kind.name());
    tracing::warn!(
        target: SYSTEMD_ADAPTER_TRACING_TARGET,
        outcome = "err",
        member = "systemd",
        operation = operation.name(),
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind,
        recovery_action = error.recovery_action().name(),
        unconsumed_authorization_form,
        "systemd lifecycle port call failed",
    );
}

impl ILifecyclePort for SystemdLifecycleAdapter {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        let operation = params.plan_params.operation();
        let envelope_kind = match &payload.envelope {
            LifecycleInvocationEnvelope::Fresh(_) => "fresh",
            LifecycleInvocationEnvelope::ResumeByKey => "resume_by_key",
        };
        let span = tracing::info_span!(
            target: SYSTEMD_ADAPTER_TRACING_TARGET,
            "systemd_lifecycle_invoke",
            member = "systemd",
            platform = "linux",
            operation = operation.name(),
            privilege_scope = params.plan_params.privilege_scope().name(),
            lock_scope = params.plan_params.lock_scope().name(),
            execution_scope = payload.idempotency_key.execution_scope_kind().name(),
            envelope = envelope_kind,
        );
        Box::pin(
            async move {
                let result = self.invoke_inner(params, payload).await.map_err(|e| *e);
                match &result {
                    Ok(output) => emit_ok_event(operation, output),
                    Err(error) => emit_err_event(operation, error),
                }
                result
            }
            .instrument(span),
        )
    }
}

impl SystemdLifecycleAdapter {
    async fn invoke_inner(
        &self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
        let operation = params.plan_params.operation();
        let privilege_scope = params.plan_params.privilege_scope();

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
                declaration: self.declaration.member_declaration().clone(),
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
        let is_read_only_resume = !params.plan_params.is_irreversible_effect()
            && matches!(payload.envelope, LifecycleInvocationEnvelope::ResumeByKey);
        if !accepted_forms
            .admitted_execution_scopes
            .contains(&actual_scope)
            || is_read_only_resume
        {
            let context = build_mutation_context(
                operation,
                payload.idempotency_key,
                None,
                &accepted_forms,
                None,
            );
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PreCustody {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        context,
                        cause: SystemdLifecycleErrorCause::Declaration(Box::new(
                            LifecycleDeclarationError::EmptyProductEncoding,
                        )),
                        unconsumed_authorization: extract_envelope_auth(payload.envelope),
                    },
                })
                .into_lifecycle_error(),
            ));
        }

        if let Err(sup_failure) = self
            .supervisor
            .pre_custody_check(operation, privilege_scope)
        {
            let disposition = match sup_failure.kind() {
                SystemdSupervisorFailureKind::PrivilegeDenied => {
                    LifecyclePreCustodyDisposition::ValueRefusal
                }
                SystemdSupervisorFailureKind::UnitNotFound
                | SystemdSupervisorFailureKind::UnitAlreadyExists
                | SystemdSupervisorFailureKind::SupervisorUnavailable
                | SystemdSupervisorFailureKind::OperationTimedOut
                | SystemdSupervisorFailureKind::SingleInstanceLockHeld
                | SystemdSupervisorFailureKind::UnitStateTransitionRejected
                | SystemdSupervisorFailureKind::JournalDiagnosticUnavailable => {
                    LifecyclePreCustodyDisposition::PreEffectFailure
                }
            };
            let context = build_mutation_context(
                operation,
                payload.idempotency_key,
                None,
                &accepted_forms,
                None,
            );
            return Err(Box::new(
                SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                    spec: SystemdLifecycleErrorSpec::PreCustody {
                        disposition,
                        context,
                        cause: SystemdLifecycleErrorCause::Supervisor(sup_failure),
                        unconsumed_authorization: extract_envelope_auth(payload.envelope),
                    },
                })
                .into_lifecycle_error(),
            ));
        }

        match operation.into_narrowing() {
            LifecycleOperationNarrowing::Inspection(inspection_op) => match payload.envelope {
                LifecycleInvocationEnvelope::Fresh(input) => {
                    handle_read_only_inspection(
                        self,
                        inspection_op,
                        payload.idempotency_key,
                        &accepted_forms,
                        input,
                    )
                    .await
                }
                LifecycleInvocationEnvelope::ResumeByKey => {
                    let context = build_mutation_context(
                        operation,
                        payload.idempotency_key,
                        None,
                        &accepted_forms,
                        None,
                    );
                    Err(Box::new(
                        SystemdLifecycleError::new(SystemdLifecycleErrorVerifiedParams {
                            spec: SystemdLifecycleErrorSpec::PreCustody {
                                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                                context,
                                cause: SystemdLifecycleErrorCause::Declaration(Box::new(
                                    LifecycleDeclarationError::EmptyProductEncoding,
                                )),
                                unconsumed_authorization: None,
                            },
                        })
                        .into_lifecycle_error(),
                    ))
                }
            },
            LifecycleOperationNarrowing::PrimaryMutation(_)
            | LifecycleOperationNarrowing::SagaCompletion(_) => {
                handle_irreversible_mutation(
                    self,
                    operation,
                    params.plan_params.finality_mode(),
                    payload.idempotency_key,
                    &accepted_forms,
                    payload.envelope,
                )
                .await
            }
        }
    }
}
