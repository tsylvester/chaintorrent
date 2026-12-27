//! Pre-decode acceptance mapping, `LoadWrappingKey`, and `CallerFencedLease` execution helpers for [`super::port_impl`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use credential_store_port::acceptance::CredentialStoreCompositionRefusal;
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotLifecycleState,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreReceiptFormMismatch, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreOutput, CredentialStorePortParams,
    LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
};

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;
use crate::error::{
    PostCustodyBackendErrorParams, PreEffectBackendErrorParams, WindowsDpapiBackendDetail,
    WindowsDpapiBackendFailureKind, WindowsDpapiError,
};

use super::dpapi_backend::{
    execute_bounded_dpapi_op, protect_wrapping_key, unprotect_wrapping_key,
};
use super::interface::WindowsDpapiCredentialStoreAdapter;
use super::slot_ops::{apply_irreversible_slot_mutation, build_irreversible_output};
use super::store_settle::pre_effect_disposition_for_backend;

pub(super) fn map_acceptance_refusal(
    operation_kind: CredentialStoreOperationKind,
    expected_single_use_form: Option<
        boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor,
    >,
    received_single_use_form: Option<
        boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor,
    >,
    refusal: CredentialStoreCompositionRefusal,
    unconsumed_inputs: CredentialStoreUnconsumedInputs,
) -> CredentialStoreError {
    match refusal {
        CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
            holder_principal_form,
            ..
        } => CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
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
            operation_kind,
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
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                        expected_form: expected_single_use_form,
                        received_form: received_single_use_form,
                    },
                },
                unconsumed_inputs,
            })
        }
        CredentialStoreCompositionRefusal::UnsupportedOperation { .. }
        | CredentialStoreCompositionRefusal::MissingRequiredSlotRelation { .. }
        | CredentialStoreCompositionRefusal::IncompatibleExecutionScope { .. }
        | CredentialStoreCompositionRefusal::MissingCompensableSagaWiring { .. }
        | CredentialStoreCompositionRefusal::UnadmittedCrashRepetition { .. }
        | CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal { .. }
        | CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth { .. } => {
            WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized,
                    slot_id: None,
                    expected_width: None,
                    fencing_token: None,
                    win32_error_code: None,
                },
                unconsumed_inputs,
            })
            .into_credential_store_error()
        }
    }
}

pub(super) async fn execute_load_wrapping_key(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    params: &CredentialStorePortParams,
) -> Result<CredentialStoreOutput, Box<CredentialStoreError>> {
    let operation_kind = CredentialStoreOperationKind::LoadWrappingKey;
    let holder_principal = params.stage_plan_params.holder_principal();
    let target_slot_id = params.stage_plan_params.primary_target_slot_id();
    let expected_width = params.stage_plan_params.expected_width();

    let loaded_secret = execute_bounded_dpapi_op(
        &adapter.settings,
        &adapter.backend,
        operation_kind,
        target_slot_id,
        expected_width,
        |guard| {
            let Some(record) = guard
                .slots
                .get(holder_principal)
                .and_then(|map| map.get(&target_slot_id))
            else {
                return Err(WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::SlotNotFound,
                    slot_id: Some(target_slot_id),
                    expected_width: Some(expected_width),
                    fencing_token: None,
                    win32_error_code: None,
                });
            };
            if record.lifecycle_state != WrappingKeySlotLifecycleState::Active
                || record.wrapping_key_width != expected_width
            {
                return Err(WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
                    slot_id: Some(target_slot_id),
                    expected_width: Some(expected_width),
                    fencing_token: record.recorded_fencing_token,
                    win32_error_code: None,
                });
            }
            let Some(ref blob) = record.protected_blob else {
                return Err(WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::SlotRecordCorrupted,
                    slot_id: Some(target_slot_id),
                    expected_width: Some(expected_width),
                    fencing_token: record.recorded_fencing_token,
                    win32_error_code: None,
                });
            };
            unprotect_wrapping_key(
                guard.seal_key(),
                &adapter.settings,
                holder_principal,
                target_slot_id,
                expected_width,
                blob,
            )
        },
    )
    .await
    .map_err(|detail| {
        let disposition = pre_effect_disposition_for_backend(detail.failure_kind);
        Box::new(
            WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                disposition,
                operation_kind,
                detail,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        )
    })?;

    CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
        receipt_params: LoadWrappingKeyReceiptParams {
            member_identifier: WINDOWS_DPAPI_IDENTIFIER,
            holder_principal: holder_principal.clone(),
            target_slot_id,
            wrapping_key_width: expected_width,
        },
        loaded_wrapping_key: loaded_secret,
    })
    .map_err(|_| {
        Box::new(
            WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                detail: WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::UnprotectDataFailed,
                    slot_id: Some(target_slot_id),
                    expected_width: Some(expected_width),
                    fencing_token: None,
                    win32_error_code: None,
                },
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        )
    })
}

pub(super) async fn execute_caller_fenced(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    params: &CredentialStorePortParams,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input: CredentialStoreInput,
) -> Result<CredentialStoreOutput, Box<CredentialStoreError>> {
    let operation_kind = params.stage_plan_params.operation_kind();
    let target_slot_id = params.stage_plan_params.primary_target_slot_id();
    let expected_width = params.stage_plan_params.expected_width();

    let mutation_res = execute_bounded_dpapi_op(
        &adapter.settings,
        &adapter.backend,
        operation_kind,
        target_slot_id,
        expected_width,
        |guard| {
            let prepared_blob = match input.single_use_wrapping_key() {
                Some(wrapper) => {
                    let bytes =
                        wrapper
                            .expose_for_custody()
                            .map_err(|_| WindowsDpapiBackendDetail {
                                failure_kind: WindowsDpapiBackendFailureKind::ProtectDataFailed,
                                slot_id: Some(target_slot_id),
                                expected_width: Some(expected_width),
                                fencing_token: Some(fencing_token),
                                win32_error_code: None,
                            })?;
                    Some(protect_wrapping_key(
                        guard.seal_key(),
                        &adapter.settings,
                        input.holder_principal(),
                        target_slot_id,
                        expected_width,
                        bytes,
                    )?)
                }
                None => None,
            };
            apply_irreversible_slot_mutation(
                guard,
                &params.stage_plan_params,
                stage_key,
                fencing_token,
                prepared_blob,
            )
        },
    )
    .await;

    if let Err(detail) = mutation_res {
        let disposition = pre_effect_disposition_for_backend(detail.failure_kind);
        return Err(Box::new(
            WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                disposition,
                operation_kind,
                detail,
                unconsumed_inputs: input.into_unconsumed_inputs(),
            })
            .into_credential_store_error(),
        ));
    }

    let parts = input.into_parts();
    if let Some(wrapper) = parts.single_use_wrapping_key
        && wrapper
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .is_err()
    {
        return Err(Box::new(
            WindowsDpapiError::new_post_custody_backend(PostCustodyBackendErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                detail: WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
                    slot_id: Some(target_slot_id),
                    expected_width: Some(expected_width),
                    fencing_token: Some(fencing_token),
                    win32_error_code: None,
                },
            })
            .into_credential_store_error(),
        ));
    }

    Ok(build_irreversible_output(
        &params.stage_plan_params,
        fencing_token,
    ))
}
