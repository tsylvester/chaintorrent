//! `ICredentialStorePort` implementation (`invoke` and `inspect_slot`) with `tokio::time::timeout` deadline enforcement and secret-free `tracing` spans and events for [`super`].

use std::time::Duration;

use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseFormDescriptor};
use credential_store_port::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, CredentialStoreCompositionRefusal, accept_credential_store,
};
use credential_store_port::declaration::{
    CredentialStoreInputSlotForms, CredentialStoreOperationKind, WrappingKeySlotId,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreReceiptFormMismatch, CredentialStoreRefusalDetail,
    CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
};
use credential_store_port::port::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope,
    CredentialStoreInvocationEnvelopeKind, CredentialStoreLeaseAuthority,
    CredentialStoreLeaseAuthorityKind, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, CredentialStoreSlotObservation, ICredentialStorePort,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::error::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainSlotPreconditionKind,
    PreEffectMacosKeychainErrorParams,
};
use crate::settings::MACOS_KEYCHAIN_MEMBER_IDENTIFIER;

use super::inspect::execute_inspect_slot;
use super::interface::{
    BackendError, InternalInvokeReturn, MACOS_KEYCHAIN_TELEMETRY_TARGET, MacosKeychainAdapter,
};
use super::invoke_adapter_managed::execute_adapter_managed;
use super::invoke_direct::{execute_caller_fenced, execute_load_wrapping_key};

pub(super) enum BackendOutcome<T> {
    Ok(T),
    Backend(BackendError),
    TimedOut,
}

pub(super) async fn run_backend_with_deadline<T, F>(
    deadline_millis: u64,
    op: F,
) -> BackendOutcome<T>
where
    F: FnOnce() -> Result<T, BackendError>,
{
    let fut = async move {
        match op() {
            Ok(val) => Ok(val),
            #[cfg(any(test, feature = "test-support"))]
            Err(BackendError::SimulatedDeadlineStall) => {
                std::future::pending::<Result<T, BackendError>>().await
            }
            Err(err) => Err(err),
        }
    };
    match tokio::time::timeout(Duration::from_millis(deadline_millis), fut).await {
        Ok(Ok(val)) => BackendOutcome::Ok(val),
        Ok(Err(err)) => BackendOutcome::Backend(err),
        Err(_) => BackendOutcome::TimedOut,
    }
}

fn emit_invoke_error_event(span: &tracing::Span, err: &CredentialStoreError) {
    let disposition = err.disposition().name();
    let refusal_detail = err.refusal_detail().map_or("member_source", |d| match d {
        CredentialStoreRefusalDetail::ReceiptFormRefusal { .. } => "receipt_form_refusal",
        CredentialStoreRefusalDetail::UnselectedIdentifier { .. } => "unselected_identifier",
        CredentialStoreRefusalDetail::LiveLeaseConflict => "live_lease_conflict",
        CredentialStoreRefusalDetail::KeyPayloadMismatch => "key_payload_mismatch",
        CredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput => {
            "already_claimed_single_use_output"
        }
        CredentialStoreRefusalDetail::ReplayedFailure { .. } => "replayed_failure",
    });
    span.in_scope(|| {
        tracing::warn!(
            target: MACOS_KEYCHAIN_TELEMETRY_TARGET,
            outcome = "error",
            member_identifier = MACOS_KEYCHAIN_MEMBER_IDENTIFIER.name(),
            disposition = disposition,
            refusal_detail = refusal_detail,
            "macOS Keychain credential store operation failed"
        );
    });
}

pub(super) fn emit_deadline_exceeded_event(
    span: &tracing::Span,
    operation_kind: CredentialStoreOperationKind,
    deadline_millis: u64,
) {
    span.in_scope(|| {
        tracing::warn!(
            target: MACOS_KEYCHAIN_TELEMETRY_TARGET,
            setting = "call_deadline_millis",
            configured_deadline_millis = deadline_millis,
            member_identifier = MACOS_KEYCHAIN_MEMBER_IDENTIFIER.name(),
            operation_kind = operation_kind.name(),
            "macOS Keychain call deadline exceeded"
        );
    });
}

struct AcceptanceRefusalContext {
    operation_kind: CredentialStoreOperationKind,
    target_slot_id: WrappingKeySlotId,
    expected_single_use_form: Option<SingleUseFormDescriptor>,
    received_single_use_form: Option<SingleUseFormDescriptor>,
}

fn map_acceptance_refusal(
    ctx: AcceptanceRefusalContext,
    refusal: CredentialStoreCompositionRefusal,
    unconsumed_inputs: CredentialStoreUnconsumedInputs,
) -> CredentialStoreError {
    match refusal {
        CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
            holder_principal_form,
            ..
        } => CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind: ctx.operation_kind,
            detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form: holder_principal_form,
                },
            },
            unconsumed_inputs,
        }),
        CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
            received_form, ..
        } => CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind: ctx.operation_kind,
            detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form,
                },
            },
            unconsumed_inputs,
        }),
        CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot { .. }
        | CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot { .. }
        | CredentialStoreCompositionRefusal::Declaration { .. }
        | CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch { .. } => {
            CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind: ctx.operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                        expected_form: ctx.expected_single_use_form,
                        received_form: ctx.received_single_use_form,
                    },
                },
                unconsumed_inputs,
            })
        }
        CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal { .. } => {
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind: ctx.operation_kind,
                cause: MacosKeychainCause::HolderScopeRefused,
                unconsumed_inputs,
            })
            .into_credential_store_error()
        }
        CredentialStoreCompositionRefusal::UnsupportedOperation { .. }
        | CredentialStoreCompositionRefusal::MissingRequiredSlotRelation { .. }
        | CredentialStoreCompositionRefusal::IncompatibleExecutionScope { .. }
        | CredentialStoreCompositionRefusal::MissingCompensableSagaWiring { .. }
        | CredentialStoreCompositionRefusal::UnadmittedCrashRepetition { .. }
        | CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth { .. } => {
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind: ctx.operation_kind,
                cause: MacosKeychainCause::SlotPrecondition {
                    kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                    target_slot_id: ctx.target_slot_id,
                },
                unconsumed_inputs,
            })
            .into_credential_store_error()
        }
    }
}

async fn execute_invoke(
    adapter: &MacosKeychainAdapter,
    params: CredentialStorePortParams,
    payload: CredentialStorePortPayload,
    span: &tracing::Span,
) -> InternalInvokeReturn {
    let operation_kind = params.stage_plan_params.operation_kind();
    let target_slot_id = params.stage_plan_params.primary_target_slot_id();
    let key_scope = payload.idempotency_key.execution_scope_kind();
    let envelope_kind = payload.envelope.kind();
    let authority_kind = payload.lease_authority.kind();

    let scope_or_envelope_invalid = key_scope != params.stage_plan_params.execution_scope()
        || !operation_kind.admits_execution_scope(key_scope)
        || (!operation_kind.performs_irreversible_effect()
            && (envelope_kind == CredentialStoreInvocationEnvelopeKind::ResumeByKey
                || authority_kind == CredentialStoreLeaseAuthorityKind::CallerFencedLease))
        || (authority_kind == CredentialStoreLeaseAuthorityKind::CallerFencedLease
            && envelope_kind == CredentialStoreInvocationEnvelopeKind::ResumeByKey);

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
    let received_single_use_form = input_forms.single_use_wrapping_key_form;

    if let Err(refusal) = accept_credential_store(
        &CredentialStoreAcceptanceDeps {},
        CredentialStoreAcceptanceParams {
            declaration: adapter.declaration.clone(),
            plan_params: params.stage_plan_params.clone(),
        },
        CredentialStoreAcceptancePayload { input_forms },
    ) {
        return Err(Box::new(map_acceptance_refusal(
            AcceptanceRefusalContext {
                operation_kind,
                target_slot_id,
                expected_single_use_form,
                received_single_use_form,
            },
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
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                cause: MacosKeychainCause::HolderScopeRefused,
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
                MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    cause: MacosKeychainCause::HolderScopeRefused,
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                })
                .into_credential_store_error(),
            ));
        }

        if let Some(wrapper) = input.single_use_wrapping_key() {
            let expected_form = params
                .stage_plan_params
                .expected_width()
                .single_use_form_descriptor();
            if let Err(err) = wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: expected_form,
                })
                .and_then(|_| wrapper.expose_for_custody())
            {
                return Err(Box::new(
                    MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        cause: MacosKeychainCause::SingleUseBoundary(err),
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    })
                    .into_credential_store_error(),
                ));
            }
        }
    }

    if !operation_kind.performs_irreversible_effect() {
        return execute_load_wrapping_key(adapter, &params, span).await;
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
                        span,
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
                &params,
                payload.idempotency_key,
                payload.envelope,
                span,
            )
            .await
        }
    }
}

impl ICredentialStorePort for MacosKeychainAdapter {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let operation_kind = params.stage_plan_params.operation_kind();
        let execution_scope = params.stage_plan_params.execution_scope();
        let envelope_kind = payload.envelope.kind();
        let authority_kind = payload.lease_authority.kind();
        let span = tracing::info_span!(
            target: MACOS_KEYCHAIN_TELEMETRY_TARGET,
            "invoke",
            member_identifier = MACOS_KEYCHAIN_MEMBER_IDENTIFIER.name(),
            operation_kind = operation_kind.name(),
            execution_scope = execution_scope.name(),
            envelope_kind = envelope_kind.name(),
            lease_authority = authority_kind.name(),
        );
        Box::pin(async move {
            match execute_invoke(self, params, payload, &span).await {
                Ok(output) => {
                    span.in_scope(|| {
                        tracing::info!(
                            target: MACOS_KEYCHAIN_TELEMETRY_TARGET,
                            outcome = "ok",
                            member_identifier = MACOS_KEYCHAIN_MEMBER_IDENTIFIER.name(),
                            operation_kind = output.slot_receipt().operation_kind().name(),
                            resulting_slot_state =
                                output.slot_receipt().resulting_slot_state().name(),
                            "macOS Keychain credential store operation succeeded"
                        );
                    });
                    Ok(output)
                }
                Err(boxed_err) => {
                    emit_invoke_error_event(&span, &boxed_err);
                    Err(*boxed_err)
                }
            }
        })
    }

    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        let execution_scope = payload.idempotency_key.execution_scope_kind();
        let span = tracing::info_span!(
            target: MACOS_KEYCHAIN_TELEMETRY_TARGET,
            "inspect_slot",
            member_identifier = MACOS_KEYCHAIN_MEMBER_IDENTIFIER.name(),
            execution_scope = execution_scope.name(),
            fencing_token = payload.fencing_token.sequence(),
        );
        Box::pin(async move {
            match execute_inspect_slot(self, params, payload, &span).await {
                Ok(inspection) => {
                    let lifecycle_state = match inspection.observation() {
                        CredentialStoreSlotObservation::Absent => "none",
                        CredentialStoreSlotObservation::Occupied(slot) => {
                            slot.lifecycle_state.name()
                        }
                    };
                    span.in_scope(|| {
                        tracing::info!(
                            target: MACOS_KEYCHAIN_TELEMETRY_TARGET,
                            outcome = "ok",
                            member_identifier = MACOS_KEYCHAIN_MEMBER_IDENTIFIER.name(),
                            presence = inspection.presence().name(),
                            lifecycle_state = lifecycle_state,
                            "macOS Keychain slot inspection succeeded"
                        );
                    });
                    Ok(inspection)
                }
                Err(boxed_err) => {
                    emit_invoke_error_event(&span, &boxed_err);
                    Err(*boxed_err)
                }
            }
        })
    }
}
