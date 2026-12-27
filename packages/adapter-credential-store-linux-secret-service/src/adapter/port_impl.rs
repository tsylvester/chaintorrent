//! [`ICredentialStorePort`] implementation for [`LinuxSecretServiceAdapter`] delegating telemetry/retries to [`super::telemetry_and_retry`] and pre-dispatch refusal mapping to [`super::acceptance_mapping`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams,
};
use credential_store_port::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use credential_store_port::declaration::{
    CredentialStoreInputSlotForms, CredentialStoreOperationKind, CredentialStoreStagePlanParams,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreReceiptFormMismatch, CredentialStoreUnconsumedInputs,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectRefusalErrorParams,
};
use credential_store_port::port::{
    CredentialStoreCallFuture, CredentialStoreInput, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStoreOutput, CredentialStorePortParams,
    CredentialStorePortPayload, CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, ICredentialStorePort, LoadWrappingKeyReceiptParams,
    LoadedWrappingKeyOutputParams,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use tracing::Span;

use crate::declaration::MEMBER_IDENTIFIER;
use crate::error::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceBackendFailureKind,
    LinuxSecretServiceError, LinuxSecretServicePreEffectCause, PreEffectBackendFailureParams,
    PreEffectCauseErrorParams,
};

use super::acceptance_mapping::map_acceptance_refusal;
use super::adapter_managed::execute_adapter_managed;
use super::backend::BackendSlotOpError;
use super::idempotency_settlement::build_irreversible_output;
use super::interface::{
    ADAPTER_TRACING_TARGET, InternalInspectResult, InternalInvokeResult, LinuxSecretServiceAdapter,
};
use super::telemetry_and_retry::{
    emit_inspect_outcome, emit_invoke_outcome, run_backend_with_retry_and_deadline,
};

async fn execute_load(
    adapter: &LinuxSecretServiceAdapter,
    span: &Span,
    plan_params: &CredentialStoreStagePlanParams,
) -> InternalInvokeResult {
    let slot_id = plan_params.primary_target_slot_id();
    let expected_width = plan_params.expected_width();
    let principal = plan_params.holder_principal();

    let loaded_secret = run_backend_with_retry_and_deadline(adapter, span, || {
        adapter
            .backend
            .load_active_slot(principal, slot_id, expected_width)
    })
    .await
    .map_err(|err| match err {
        BackendSlotOpError::PreEffectCause(cause) => Box::new(
            LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                cause,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        ),
        BackendSlotOpError::BackendFailure(failure_kind) => Box::new(
            LinuxSecretServiceError::new_pre_effect_backend_failure(
                PreEffectBackendFailureParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    detail: LinuxSecretServiceBackendFailureDetail {
                        failure_kind,
                        slot_id: Some(slot_id),
                        fencing_token: None,
                    },
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            )
            .into_credential_store_error(),
        ),
    })?;

    CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
        receipt_params: LoadWrappingKeyReceiptParams {
            member_identifier: MEMBER_IDENTIFIER,
            holder_principal: principal.clone(),
            target_slot_id: slot_id,
            wrapping_key_width: expected_width,
        },
        loaded_wrapping_key: loaded_secret,
    })
    .map_err(|_| {
        Box::new(
            LinuxSecretServiceError::new_pre_effect_backend_failure(
                PreEffectBackendFailureParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    detail: LinuxSecretServiceBackendFailureDetail {
                        failure_kind: LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
                        slot_id: Some(slot_id),
                        fencing_token: None,
                    },
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            )
            .into_credential_store_error(),
        )
    })
}

async fn execute_caller_fenced(
    adapter: &LinuxSecretServiceAdapter,
    span: &Span,
    plan_params: &CredentialStoreStagePlanParams,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input: CredentialStoreInput,
) -> InternalInvokeResult {
    let operation_kind = plan_params.operation_kind();
    let slot_id = plan_params.primary_target_slot_id();
    let prepared_sealed = match input.single_use_wrapping_key() {
        Some(wrapper) => match wrapper.expose_for_custody() {
            Ok(bytes) => match adapter.backend.seal_material(
                input.holder_principal(),
                slot_id,
                plan_params.expected_width(),
                bytes,
            ) {
                Ok(sealed) => Some(sealed),
                Err(failure_kind) => {
                    return Err(Box::new(
                        LinuxSecretServiceError::new_pre_effect_backend_failure(
                            PreEffectBackendFailureParams {
                                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                                operation_kind,
                                detail: LinuxSecretServiceBackendFailureDetail {
                                    failure_kind,
                                    slot_id: Some(slot_id),
                                    fencing_token: Some(fencing_token),
                                },
                                unconsumed_inputs: input.into_unconsumed_inputs(),
                            },
                        )
                        .into_credential_store_error(),
                    ));
                }
            },
            Err(_) => {
                return Err(Box::new(
                    LinuxSecretServiceError::new_pre_effect_backend_failure(
                        PreEffectBackendFailureParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            detail: LinuxSecretServiceBackendFailureDetail {
                                failure_kind:
                                    LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
                                slot_id: Some(slot_id),
                                fencing_token: Some(fencing_token),
                            },
                            unconsumed_inputs: input.into_unconsumed_inputs(),
                        },
                    )
                    .into_credential_store_error(),
                ));
            }
        },
        None => None,
    };

    let mut sealed_slot = prepared_sealed;
    let mutation_res = run_backend_with_retry_and_deadline(adapter, span, || {
        adapter.backend.apply_irreversible_mutation(
            plan_params,
            stage_key,
            fencing_token,
            sealed_slot.take(),
        )
    })
    .await;

    if let Err(err) = mutation_res {
        return Err(match err {
            BackendSlotOpError::PreEffectCause(cause) => Box::new(
                LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    cause,
                    unconsumed_inputs: input.into_unconsumed_inputs(),
                })
                .into_credential_store_error(),
            ),
            BackendSlotOpError::BackendFailure(failure_kind) => Box::new(
                LinuxSecretServiceError::new_pre_effect_backend_failure(
                    PreEffectBackendFailureParams {
                        disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                        operation_kind,
                        detail: LinuxSecretServiceBackendFailureDetail {
                            failure_kind,
                            slot_id: Some(slot_id),
                            fencing_token: Some(fencing_token),
                        },
                        unconsumed_inputs: input.into_unconsumed_inputs(),
                    },
                )
                .into_credential_store_error(),
            ),
        });
    }

    let parts = input.into_parts();
    if let Some(wrapper) = parts.single_use_wrapping_key {
        let _ = wrapper.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
    }
    Ok(build_irreversible_output(plan_params, fencing_token))
}

async fn execute_invoke(
    adapter: &LinuxSecretServiceAdapter,
    span: &Span,
    params: CredentialStorePortParams,
    payload: CredentialStorePortPayload,
) -> InternalInvokeResult {
    let operation_kind = params.stage_plan_params.operation_kind();
    let key_scope = payload.idempotency_key.execution_scope_kind();

    let scope_or_envelope_invalid = key_scope != params.stage_plan_params.execution_scope()
        || !operation_kind.admits_execution_scope(key_scope)
        || (!operation_kind.performs_irreversible_effect()
            && (matches!(
                payload.envelope,
                CredentialStoreInvocationEnvelope::ResumeByKey
            ) || matches!(
                payload.lease_authority,
                CredentialStoreLeaseAuthority::CallerFencedLease { .. }
            )))
        || (matches!(
            payload.lease_authority,
            CredentialStoreLeaseAuthority::CallerFencedLease { .. }
        ) && matches!(
            payload.envelope,
            CredentialStoreInvocationEnvelope::ResumeByKey
        ));
    if scope_or_envelope_invalid {
        return Err(Box::new(CredentialStoreError::new_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            },
        )));
    }

    let expected_single_use_form = if operation_kind.consumes_single_use_wrapping_key() {
        Some(
            params
                .stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        )
    } else {
        None
    };
    let input_forms = match &payload.envelope {
        CredentialStoreInvocationEnvelope::Fresh(input) => input.input_slot_forms(),
        CredentialStoreInvocationEnvelope::ResumeByKey => CredentialStoreInputSlotForms {
            holder_principal_form: params
                .stage_plan_params
                .holder_principal()
                .form_descriptor(),
            single_use_wrapping_key_form: expected_single_use_form,
        },
    };
    if let Err(refusal) = accept_credential_store(
        &CredentialStoreAcceptanceDeps {},
        CredentialStoreAcceptanceParams {
            declaration: adapter.declaration.clone(),
            plan_params: params.stage_plan_params.clone(),
        },
        CredentialStoreAcceptancePayload { input_forms },
    ) {
        return Err(map_acceptance_refusal(
            operation_kind,
            expected_single_use_form,
            input_forms.single_use_wrapping_key_form,
            refusal,
            payload.into_unconsumed_inputs(),
        ));
    }

    let plan_principal = params.stage_plan_params.holder_principal();
    if plan_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: plan_principal.form_descriptor(),
        })
        .is_err()
    {
        return Err(Box::new(CredentialStoreError::new_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                        received_form: plan_principal.form_descriptor(),
                    },
                },
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            },
        )));
    }

    if let CredentialStoreInvocationEnvelope::Fresh(ref input) = payload.envelope {
        let input_principal = input.holder_principal();
        if input_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: input_principal.form_descriptor(),
            })
            .is_err()
            || input_principal != plan_principal
        {
            return Err(Box::new(CredentialStoreError::new_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                },
            )));
        }
        if let (Some(expected_form), Some(wrapper)) =
            (expected_single_use_form, input.single_use_wrapping_key())
            && wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: expected_form,
                })
                .is_err()
        {
            return Err(Box::new(CredentialStoreError::new_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                        mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                            expected_form: expected_single_use_form,
                            received_form: Some(wrapper.form_descriptor()),
                        },
                    },
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                },
            )));
        }
    }

    if !operation_kind.performs_irreversible_effect() {
        return execute_load(adapter, span, &params.stage_plan_params).await;
    }

    match payload.lease_authority {
        CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token } => {
            match payload.envelope {
                CredentialStoreInvocationEnvelope::Fresh(input) => {
                    execute_caller_fenced(
                        adapter,
                        span,
                        &params.stage_plan_params,
                        payload.idempotency_key,
                        fencing_token,
                        input,
                    )
                    .await
                }
                CredentialStoreInvocationEnvelope::ResumeByKey => Err(Box::new(
                    CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                    }),
                )),
            }
        }
        CredentialStoreLeaseAuthority::AdapterManagedLease => {
            execute_adapter_managed(
                adapter,
                span,
                &params.stage_plan_params,
                payload.idempotency_key,
                payload.envelope,
            )
            .await
        }
    }
}

const fn inspect_op_for_scope(
    scope: ExecutionIdempotencyScopeKind,
) -> CredentialStoreOperationKind {
    match scope {
        ExecutionIdempotencyScopeKind::SagaFinalizer => {
            CredentialStoreOperationKind::FinalizeWrappingKey
        }
        ExecutionIdempotencyScopeKind::SagaCompensation => {
            CredentialStoreOperationKind::CompensateWrappingKey
        }
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => {
            CredentialStoreOperationKind::LoadWrappingKey
        }
    }
}

async fn execute_inspect(
    adapter: &LinuxSecretServiceAdapter,
    span: &Span,
    params: CredentialStoreSlotInspectParams,
    payload: CredentialStoreSlotInspectPayload,
) -> InternalInspectResult {
    let op_kind = inspect_op_for_scope(payload.idempotency_key.execution_scope_kind());
    if !adapter
        .declaration
        .holder_scope()
        .contains_principal(&params.holder_principal)
    {
        return Err(Box::new(
            LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind: op_kind,
                cause: LinuxSecretServicePreEffectCause::HolderPrincipalUnauthorized,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        ));
    }

    let observation = run_backend_with_retry_and_deadline(adapter, span, || {
        Ok(adapter
            .backend
            .observe_slot(&params.holder_principal, params.target_slot_id))
    })
    .await
    .map_err(|err| match err {
        BackendSlotOpError::PreEffectCause(cause) => Box::new(
            LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind: op_kind,
                cause,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        ),
        BackendSlotOpError::BackendFailure(failure_kind) => Box::new(
            LinuxSecretServiceError::new_pre_effect_backend_failure(
                PreEffectBackendFailureParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: op_kind,
                    detail: LinuxSecretServiceBackendFailureDetail {
                        failure_kind,
                        slot_id: Some(params.target_slot_id),
                        fencing_token: Some(payload.fencing_token),
                    },
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            )
            .into_credential_store_error(),
        ),
    })?;

    Ok(CredentialStoreSlotInspection::new(
        CredentialStoreSlotInspectionParams {
            member_identifier: MEMBER_IDENTIFIER,
            holder_principal: params.holder_principal,
            target_slot_id: params.target_slot_id,
            fencing_token: payload.fencing_token,
            observation,
        },
    ))
}

impl ICredentialStorePort for LinuxSecretServiceAdapter {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let input_single_use_form = match &payload.envelope {
            CredentialStoreInvocationEnvelope::Fresh(input) => input
                .single_use_wrapping_key_form()
                .map_or_else(|| "none".to_owned(), |f| format!("{f:?}")),
            CredentialStoreInvocationEnvelope::ResumeByKey => "resume_by_key".to_owned(),
        };
        let span = tracing::info_span!(
            target: ADAPTER_TRACING_TARGET,
            "credential_store.invoke",
            member_identifier = MEMBER_IDENTIFIER.name(),
            backend_mode = self.settings.backend_mode().name(),
            operation_kind = params.stage_plan_params.operation_kind().name(),
            execution_scope = params
                .stage_plan_params
                .execution_scope()
                .into_scope_kind()
                .name(),
            lease_authority = payload.lease_authority.kind().name(),
            envelope_kind = payload.envelope.kind().name(),
            wrapping_key_width = params.stage_plan_params.expected_width().name(),
            input_single_use_form = %input_single_use_form,
        );
        Box::pin(async move {
            let result = execute_invoke(self, &span, params, payload).await;
            emit_invoke_outcome(&span, &result);
            result.map_err(|boxed| *boxed)
        })
    }

    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        let span = tracing::info_span!(
            target: ADAPTER_TRACING_TARGET,
            "credential_store.inspect_slot",
            member_identifier = MEMBER_IDENTIFIER.name(),
            backend_mode = self.settings.backend_mode().name(),
            wrapping_key_width = params.expected_width.name(),
            fencing_token = payload.fencing_token.sequence(),
        );
        Box::pin(async move {
            let result = execute_inspect(self, &span, params, payload).await;
            emit_inspect_outcome(&span, &result);
            result.map_err(|boxed| *boxed)
        })
    }
}
