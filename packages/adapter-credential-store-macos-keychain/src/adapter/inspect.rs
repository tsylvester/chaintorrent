//! `ICredentialStorePort::inspect_slot` execution helper with `tokio::time::timeout` deadline enforcement for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use credential_store_port::declaration::CredentialStoreOperationKind;
use credential_store_port::error::{
    CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
};
use credential_store_port::port::{
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload,
    CredentialStoreSlotInspection, CredentialStoreSlotInspectionParams,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::error::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainOsFailureKind,
    PreEffectMacosKeychainErrorParams,
};
use crate::settings::MACOS_KEYCHAIN_MEMBER_IDENTIFIER;

use super::interface::{BackendError, InternalInspectReturn, MacosKeychainAdapter};
use super::invoke::{BackendOutcome, emit_deadline_exceeded_event, run_backend_with_deadline};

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

pub(super) async fn execute_inspect_slot(
    adapter: &MacosKeychainAdapter,
    params: CredentialStoreSlotInspectParams,
    payload: CredentialStoreSlotInspectPayload,
    span: &tracing::Span,
) -> InternalInspectReturn {
    let operation_kind =
        inspect_operation_kind_for_scope(payload.idempotency_key.execution_scope_kind());
    let holder_scope = adapter.declaration.holder_scope();
    let principal_form = params.holder_principal.form_descriptor();

    if !holder_scope.admits_principal_form(principal_form)
        || params
            .holder_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: principal_form,
            })
            .is_err()
        || !holder_scope.contains_principal(&params.holder_principal)
        || !adapter
            .declaration
            .accepted_wrapping_key_widths()
            .contains(&params.expected_width)
    {
        return Err(Box::new(
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                cause: MacosKeychainCause::HolderScopeRefused,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        ));
    }

    let deadline_millis = adapter.settings.call_deadline_millis();
    let backend = adapter.backend.clone();
    let principal_clone = params.holder_principal.clone();
    let target_slot_id = params.target_slot_id;

    let observation = match run_backend_with_deadline(deadline_millis, move || {
        backend.inspect_slot(&principal_clone, target_slot_id)
    })
    .await
    {
        BackendOutcome::Ok(obs) => obs,
        BackendOutcome::TimedOut => {
            emit_deadline_exceeded_event(span, operation_kind, deadline_millis);
            return Err(Box::new(
                MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind,
                    cause: MacosKeychainCause::OsKeychain {
                        kind: MacosKeychainOsFailureKind::DeadlineExceeded,
                        os_status_code: None,
                        target_slot_id: Some(target_slot_id),
                    },
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
                .into_credential_store_error(),
            ));
        }
        BackendOutcome::Backend(err) => {
            let (kind, os_status_code, slot) = match err {
                BackendError::PreEffectOs {
                    kind,
                    os_status_code,
                    target_slot_id: s,
                } => (kind, os_status_code, s),
                #[cfg(any(test, feature = "test-support"))]
                BackendError::AmbiguousPostMutation {
                    kind,
                    os_status_code,
                    target_slot_id: s,
                } => (kind, os_status_code, s),
                BackendError::SlotPrecondition {
                    target_slot_id: s, ..
                } => (MacosKeychainOsFailureKind::SystemCallFailed, None, Some(s)),
                #[cfg(any(test, feature = "test-support"))]
                BackendError::SimulatedDeadlineStall => (
                    MacosKeychainOsFailureKind::DeadlineExceeded,
                    None,
                    Some(target_slot_id),
                ),
            };
            return Err(Box::new(
                MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind,
                    cause: MacosKeychainCause::OsKeychain {
                        kind,
                        os_status_code,
                        target_slot_id: slot,
                    },
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
                .into_credential_store_error(),
            ));
        }
    };

    Ok(CredentialStoreSlotInspection::new(
        CredentialStoreSlotInspectionParams {
            member_identifier: MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
            holder_principal: params.holder_principal,
            target_slot_id: params.target_slot_id,
            fencing_token: payload.fencing_token,
            observation,
        },
    ))
}
