//! [`ICredentialStorePort`] implementation on [`CredentialStorePortSubstitute`] delegating intake, `LoadWrappingKey`, `CallerFencedLease`, and `AdapterManagedLease` with direct `tracing` spans.

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use tracing::{Instrument, info_span};

use crate::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use crate::declaration::{CredentialStoreInputSlotForms, CredentialStoreOperationKind};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
};
use crate::port::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope, CredentialStoreLeaseAuthority,
    CredentialStorePortParams, CredentialStorePortPayload, CredentialStoreSlotInspectFuture,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload, ICredentialStorePort,
};

use super::adapter_managed::execute_adapter_managed;
use super::identifiers_and_errors::lock_state;
use super::interface::{CredentialStorePortSubstitute, CredentialStoreSubstituteMemberError};
use super::interface_contract::InternalPortInvokeReturn;
use super::port_intake::{
    check_outer_pre_custody_state, execute_caller_fenced, execute_inspect_slot_sync,
    execute_load_wrapping_key, inspect_operation_kind_for_scope,
    map_acceptance_refusal_to_port_error,
};

async fn execute_invoke(
    substitute: &CredentialStorePortSubstitute,
    params: CredentialStorePortParams,
    payload: CredentialStorePortPayload,
) -> InternalPortInvokeReturn {
    let effective_declaration = substitute.effective_declaration();
    let member_identifier = effective_declaration.identifier();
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
        return Err(Box::new(map_acceptance_refusal_to_port_error(
            &effective_declaration,
            operation_kind,
            expected_single_use_form,
            input_forms.single_use_wrapping_key_form,
            refusal,
            payload.into_unconsumed_inputs(),
        )));
    }

    let plan_principal = params.stage_plan_params.holder_principal();
    if let Err(decode_err) = plan_principal.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: plan_principal.form_descriptor(),
    }) {
        return Err(Box::new(
            CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                member_identifier,
                source: Box::new(
                    CredentialStoreSubstituteMemberError::PrincipalReceiptDecode(Box::new(
                        decode_err,
                    )),
                ),
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            }),
        ));
    }
    if let CredentialStoreInvocationEnvelope::Fresh(ref input) = payload.envelope {
        let input_principal = input.holder_principal();
        if let Err(decode_err) = input_principal.decode_receipt(PrincipalIdReceiptParams {
            accepted_form: input_principal.form_descriptor(),
        }) {
            return Err(Box::new(
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    member_identifier,
                    source: Box::new(
                        CredentialStoreSubstituteMemberError::PrincipalReceiptDecode(Box::new(
                            decode_err,
                        )),
                    ),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            ));
        }
        if input_principal != plan_principal {
            let expected_form = plan_principal.form_descriptor();
            let received_form = input_principal.form_descriptor();
            return Err(Box::new(
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    member_identifier,
                    source: Box::new(
                        CredentialStoreSubstituteMemberError::HolderPrincipalValueDisagreement {
                            expected_form,
                            received_form,
                        },
                    ),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            ));
        }
        if let Some(wrapping_key) = input.single_use_wrapping_key() {
            if let Some(expected_form) = expected_single_use_form
                && let Err(wrapper_err) =
                    wrapping_key.inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: expected_form,
                    })
            {
                return Err(Box::new(
                    CredentialStoreError::new_pre_effect_member_source(
                        PreEffectMemberErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            member_identifier,
                            source: Box::new(
                                CredentialStoreSubstituteMemberError::WrappingKeyCustodyInspection(
                                    wrapper_err,
                                ),
                            ),
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ),
                ));
            }
            if let Err(wrapper_err) = wrapping_key.expose_for_custody() {
                return Err(Box::new(
                    CredentialStoreError::new_pre_effect_member_source(
                        PreEffectMemberErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            member_identifier,
                            source: Box::new(
                                CredentialStoreSubstituteMemberError::WrappingKeyCustodyInspection(
                                    wrapper_err,
                                ),
                            ),
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ),
                ));
            }
        }
    }

    let outer_fault = {
        let guard = lock_state(&substitute.shared_state);
        check_outer_pre_custody_state(guard.active_state, operation_kind)
    };
    if let Some((disposition, source)) = outer_fault {
        return Err(Box::new(
            CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                disposition,
                operation_kind,
                member_identifier,
                source: Box::new(source),
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            }),
        ));
    }

    if operation_kind == CredentialStoreOperationKind::LoadWrappingKey {
        return execute_load_wrapping_key(substitute, &effective_declaration, &params);
    }

    match payload.lease_authority {
        CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token } => {
            match payload.envelope {
                CredentialStoreInvocationEnvelope::Fresh(input) => execute_caller_fenced(
                    substitute,
                    &effective_declaration,
                    &params,
                    payload.idempotency_key,
                    fencing_token,
                    input,
                ),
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
            execute_adapter_managed(substitute, effective_declaration, params, payload).await
        }
    }
}

fn refusal_detail_label(err: &CredentialStoreError) -> &'static str {
    match err.refusal_detail() {
        Some(detail) => match detail {
            crate::error::CredentialStoreRefusalDetail::ReceiptFormRefusal { .. } => {
                "receipt_form_refusal"
            }
            crate::error::CredentialStoreRefusalDetail::UnselectedIdentifier { .. } => {
                "unselected_identifier"
            }
            crate::error::CredentialStoreRefusalDetail::LiveLeaseConflict => "live_lease_conflict",
            crate::error::CredentialStoreRefusalDetail::KeyPayloadMismatch => {
                "key_payload_mismatch"
            }
            crate::error::CredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput => {
                "already_claimed_single_use_output"
            }
            crate::error::CredentialStoreRefusalDetail::ReplayedFailure { .. } => {
                "replayed_failure"
            }
        },
        None => "member_source",
    }
}

impl ICredentialStorePort for CredentialStorePortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let member_identifier = self.declaration.identifier();
        let operation_kind = params.stage_plan_params.operation_kind();
        let expected_width = params.stage_plan_params.expected_width();
        let run_key_scope = payload.idempotency_key.execution_scope_kind().name();
        let run_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis();
        let started_unix_millis = lock_state(&self.shared_state).current_unix_millis;
        let span = info_span!(
            "credential_store_substitute_invoke",
            run_key_scope,
            run_key_issued_at_unix_millis,
            stage_id = operation_kind.name(),
            member_identifier = member_identifier.name(),
            operation_kind = operation_kind.name(),
            wrapping_key_width = expected_width.name(),
        );
        Box::pin(
            async move {
                let res = execute_invoke(self, params, payload)
                    .await
                    .map_err(|err| *err);
                let finished_unix_millis = lock_state(&self.shared_state).current_unix_millis;
                let duration_millis = finished_unix_millis.saturating_sub(started_unix_millis);
                match &res {
                    Ok(output) => {
                        tracing::info!(
                            outcome = "ok",
                            duration_millis,
                            member_identifier = member_identifier.name(),
                            operation_kind = operation_kind.name(),
                            wrapping_key_width = expected_width.name(),
                            resulting_slot_state =
                                output.slot_receipt().resulting_slot_state().name(),
                            settled_fencing_token = output
                                .slot_receipt()
                                .settled_fencing_token()
                                .map_or(0_u64, |token| token.sequence()),
                            "credential-store substitute invoke completed"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            outcome = "error",
                            duration_millis,
                            member_identifier = member_identifier.name(),
                            operation_kind = operation_kind.name(),
                            disposition = err.disposition().name(),
                            refusal_detail = refusal_detail_label(err),
                            "credential-store substitute invoke failed"
                        );
                    }
                }
                res
            }
            .instrument(span),
        )
    }

    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        let member_identifier = self.declaration.identifier();
        let operation_kind =
            inspect_operation_kind_for_scope(payload.idempotency_key.execution_scope_kind());
        let run_key_scope = payload.idempotency_key.execution_scope_kind().name();
        let run_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis();
        let span = info_span!(
            "credential_store_substitute_inspect_slot",
            run_key_scope,
            run_key_issued_at_unix_millis,
            stage_id = operation_kind.name(),
            member_identifier = member_identifier.name(),
            operation_kind = operation_kind.name(),
            expected_width = params.expected_width.name(),
        );
        let result = {
            let _entered = span.enter();
            let res = execute_inspect_slot_sync(self, params, payload).map_err(|err| *err);
            if let Err(ref err) = res {
                tracing::warn!(
                    outcome = "error",
                    duration_millis = 0_u64,
                    member_identifier = member_identifier.name(),
                    operation_kind = operation_kind.name(),
                    disposition = err.disposition().name(),
                    refusal_detail = refusal_detail_label(err),
                    "credential-store substitute inspect_slot failed"
                );
            }
            res
        };
        Box::pin(std::future::ready(result))
    }
}
