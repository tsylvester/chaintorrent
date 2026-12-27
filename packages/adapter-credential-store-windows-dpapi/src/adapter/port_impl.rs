//! [`ICredentialStorePort`] implementation for [`WindowsDpapiCredentialStoreAdapter`] with secret-free `tracing` spans, outcome events, pre-decode admission, and `inspect_slot`.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use credential_store_port::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreInputSlotForms, CredentialStoreOperationKind,
    WrappingKeySlotId,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
};
use credential_store_port::port::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope, CredentialStoreLeaseAuthority,
    CredentialStoreOutput, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation, ICredentialStorePort,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use tracing::Instrument;

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;
use crate::error::{
    PreEffectBackendErrorParams, WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind,
    WindowsDpapiError,
};

use super::dpapi_backend::execute_bounded_dpapi_op;
use super::interface::{
    WINDOWS_DPAPI_ADAPTER_TRACING_TARGET, WINDOWS_DPAPI_SPAN_INSPECT_SLOT,
    WINDOWS_DPAPI_SPAN_INVOKE, WindowsDpapiCredentialStoreAdapter,
};
use super::port_intake::{
    execute_caller_fenced, execute_load_wrapping_key, map_acceptance_refusal,
};
use super::slot_ops::observe_slot;
use super::store_bridge::execute_adapter_managed;

fn format_slot_id_prefix(slot_id: WrappingKeySlotId) -> String {
    let bytes = slot_id.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]
    )
}

const fn inspect_operation_kind_for_scope(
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

fn emit_invoke_error_event(
    operation_kind: CredentialStoreOperationKind,
    err: &CredentialStoreError,
) {
    let refusal_kind = err
        .refusal_detail()
        .map_or("member_source", |detail| detail.kind_name());
    tracing::warn!(
        target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
        member_identifier = WINDOWS_DPAPI_IDENTIFIER.name(),
        operation_kind = operation_kind.name(),
        outcome = "error",
        disposition = err.disposition().name(),
        refusal_detail = refusal_kind,
        "Windows DPAPI credential-store invoke returned error"
    );
}

async fn execute_invoke_inner(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    effective_declaration: CredentialStoreDeclaration,
    params: CredentialStorePortParams,
    payload: CredentialStorePortPayload,
) -> Result<CredentialStoreOutput, Box<CredentialStoreError>> {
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
            declaration: effective_declaration.clone(),
            plan_params: params.stage_plan_params.clone(),
        },
        CredentialStoreAcceptancePayload { input_forms },
    ) {
        return Err(Box::new(map_acceptance_refusal(
            operation_kind,
            expected_single_use_form,
            input_forms.single_use_wrapping_key_form,
            refusal,
            payload.into_unconsumed_inputs(),
        )));
    }

    let plan_principal = params.stage_plan_params.holder_principal();
    if plan_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: plan_principal.form_descriptor(),
        })
        .is_err()
    {
        return Err(Box::new(
            WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized,
                    slot_id: Some(params.stage_plan_params.primary_target_slot_id()),
                    expected_width: Some(params.stage_plan_params.expected_width()),
                    fencing_token: None,
                    win32_error_code: None,
                },
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            })
            .into_credential_store_error(),
        ));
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
            return Err(Box::new(
                WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: WindowsDpapiBackendDetail {
                        failure_kind: WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized,
                        slot_id: Some(params.stage_plan_params.primary_target_slot_id()),
                        expected_width: Some(params.stage_plan_params.expected_width()),
                        fencing_token: None,
                        win32_error_code: None,
                    },
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                })
                .into_credential_store_error(),
            ));
        }
        if let Some(wrapping_key) = input.single_use_wrapping_key() {
            let inspect_err = expected_single_use_form.is_some_and(|expected_form| {
                wrapping_key
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: expected_form,
                    })
                    .is_err()
            });
            if inspect_err || wrapping_key.expose_for_custody().is_err() {
                return Err(Box::new(
                    WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        detail: WindowsDpapiBackendDetail {
                            failure_kind: WindowsDpapiBackendFailureKind::ProtectDataFailed,
                            slot_id: Some(params.stage_plan_params.primary_target_slot_id()),
                            expected_width: Some(params.stage_plan_params.expected_width()),
                            fencing_token: None,
                            win32_error_code: None,
                        },
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    })
                    .into_credential_store_error(),
                ));
            }
        }
    }

    if operation_kind == CredentialStoreOperationKind::LoadWrappingKey {
        return execute_load_wrapping_key(adapter, &params).await;
    }

    match payload.lease_authority {
        CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token } => {
            match payload.envelope {
                CredentialStoreInvocationEnvelope::Fresh(input) => {
                    execute_caller_fenced(
                        adapter,
                        &params,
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
            execute_adapter_managed(adapter, effective_declaration, params, payload).await
        }
    }
}

async fn execute_inspect_slot_inner(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    params: CredentialStoreSlotInspectParams,
    payload: CredentialStoreSlotInspectPayload,
) -> Result<CredentialStoreSlotInspection, Box<CredentialStoreError>> {
    let effective_declaration = adapter.effective_declaration();
    let operation_kind =
        inspect_operation_kind_for_scope(payload.idempotency_key.execution_scope_kind());
    let holder_scope = effective_declaration.holder_scope();
    let principal_form = params.holder_principal.form_descriptor();

    if params
        .holder_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_form,
        })
        .is_err()
        || !holder_scope.contains_principal(&params.holder_principal)
    {
        return Err(Box::new(
            WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized,
                    slot_id: Some(params.target_slot_id),
                    expected_width: Some(params.expected_width),
                    fencing_token: Some(payload.fencing_token),
                    win32_error_code: None,
                },
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        ));
    }

    let observation = execute_bounded_dpapi_op(
        &adapter.settings,
        &adapter.backend,
        operation_kind,
        params.target_slot_id,
        params.expected_width,
        |guard| {
            Ok(observe_slot(
                guard,
                &params.holder_principal,
                params.target_slot_id,
            ))
        },
    )
    .await
    .map_err(|detail| {
        Box::new(
            WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                detail,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        )
    })?;

    Ok(CredentialStoreSlotInspection::new(
        CredentialStoreSlotInspectionParams {
            member_identifier: WINDOWS_DPAPI_IDENTIFIER,
            holder_principal: params.holder_principal,
            target_slot_id: params.target_slot_id,
            fencing_token: payload.fencing_token,
            observation,
        },
    ))
}

impl ICredentialStorePort for WindowsDpapiCredentialStoreAdapter {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let operation_kind = params.stage_plan_params.operation_kind();
        let execution_scope = payload
            .idempotency_key
            .execution_scope_kind()
            .into_scope_kind();
        let envelope_kind = payload.envelope.kind();
        let lease_authority = payload.lease_authority.kind();
        let holder_principal_form = params
            .stage_plan_params
            .holder_principal()
            .form_descriptor();
        let target_slot_prefix =
            format_slot_id_prefix(params.stage_plan_params.primary_target_slot_id());
        let expected_width = params.stage_plan_params.expected_width();
        let caller_fencing_token = match payload.lease_authority {
            CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token } => {
                Some(fencing_token.sequence())
            }
            CredentialStoreLeaseAuthority::AdapterManagedLease => None,
        };
        let span = tracing::info_span!(
            target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
            WINDOWS_DPAPI_SPAN_INVOKE,
            member_identifier = WINDOWS_DPAPI_IDENTIFIER.name(),
            operation_kind = operation_kind.name(),
            execution_scope = execution_scope.name(),
            envelope_kind = envelope_kind.name(),
            lease_authority = lease_authority.name(),
            holder_principal_form = holder_principal_form.name(),
            target_slot_id = %target_slot_prefix,
            expected_width = expected_width.name(),
            fencing_token = caller_fencing_token,
        );
        let effective_declaration = self.effective_declaration();
        Box::pin(
            async move {
                let result =
                    execute_invoke_inner(self, effective_declaration, params, payload).await;
                match result {
                    Ok(output) => {
                        tracing::info!(
                            target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
                            member_identifier = WINDOWS_DPAPI_IDENTIFIER.name(),
                            operation_kind = operation_kind.name(),
                            outcome = "ok",
                            resulting_slot_state =
                                output.slot_receipt().resulting_slot_state().name(),
                            wrapping_key_width =
                                output.slot_receipt().wrapping_key_width().name(),
                            "Windows DPAPI credential-store invoke succeeded"
                        );
                        Ok(output)
                    }
                    Err(err) => {
                        emit_invoke_error_event(operation_kind, &err);
                        Err(*err)
                    }
                }
            }
            .instrument(span),
        )
    }

    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        let operation_kind =
            inspect_operation_kind_for_scope(payload.idempotency_key.execution_scope_kind());
        let execution_scope = payload
            .idempotency_key
            .execution_scope_kind()
            .into_scope_kind();
        let holder_principal_form = params.holder_principal.form_descriptor();
        let target_slot_prefix = format_slot_id_prefix(params.target_slot_id);
        let expected_width = params.expected_width;
        let fencing_seq = payload.fencing_token.sequence();
        let span = tracing::info_span!(
            target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
            WINDOWS_DPAPI_SPAN_INSPECT_SLOT,
            member_identifier = WINDOWS_DPAPI_IDENTIFIER.name(),
            operation_kind = operation_kind.name(),
            execution_scope = execution_scope.name(),
            envelope_kind = "inspect_slot",
            lease_authority = "caller_fenced_lease",
            holder_principal_form = holder_principal_form.name(),
            target_slot_id = %target_slot_prefix,
            expected_width = expected_width.name(),
            fencing_token = fencing_seq,
        );
        Box::pin(
            async move {
                let result = execute_inspect_slot_inner(self, params, payload).await;
                match result {
                    Ok(inspection) => {
                        let lifecycle = match inspection.observation() {
                            CredentialStoreSlotObservation::Absent => "absent",
                            CredentialStoreSlotObservation::Occupied(slot) => {
                                slot.lifecycle_state.name()
                            }
                        };
                        tracing::info!(
                            target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
                            member_identifier = WINDOWS_DPAPI_IDENTIFIER.name(),
                            operation_kind = operation_kind.name(),
                            outcome = "ok",
                            slot_presence = inspection.presence().name(),
                            slot_lifecycle_state = lifecycle,
                            "Windows DPAPI credential-store inspect_slot succeeded"
                        );
                        Ok(inspection)
                    }
                    Err(err) => {
                        emit_invoke_error_event(operation_kind, &err);
                        Err(*err)
                    }
                }
            }
            .instrument(span),
        )
    }
}
