//! Direct `LoadWrappingKey` and `CallerFencedLease` execution helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use credential_store_port::declaration::CredentialStoreOperationKind;
use credential_store_port::error::{
    CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition,
};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreOutput, CredentialStorePortParams,
    LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
};
use zeroize::Zeroize;

use crate::error::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainOsFailureKind,
    PostCustodyMacosKeychainCause, PostCustodyMacosKeychainErrorParams,
    PreEffectMacosKeychainErrorParams,
};
use crate::settings::MACOS_KEYCHAIN_MEMBER_IDENTIFIER;

use super::interface::{
    BackendError, BackendMutationParams, InternalInvokeReturn, MacosKeychainAdapter,
};
use super::invoke::{BackendOutcome, emit_deadline_exceeded_event, run_backend_with_deadline};
use super::invoke_store::build_irreversible_output;

pub(super) async fn execute_load_wrapping_key(
    adapter: &MacosKeychainAdapter,
    params: &CredentialStorePortParams,
    span: &tracing::Span,
) -> InternalInvokeReturn {
    let operation_kind = CredentialStoreOperationKind::LoadWrappingKey;
    let holder_principal = params.stage_plan_params.holder_principal().clone();
    let target_slot_id = params.stage_plan_params.primary_target_slot_id();
    let expected_width = params.stage_plan_params.expected_width();
    let deadline_millis = adapter.settings.call_deadline_millis();
    let backend = adapter.backend.clone();

    let mut raw_bytes = match run_backend_with_deadline(deadline_millis, move || {
        backend.load_wrapping_key(&holder_principal, target_slot_id, expected_width)
    })
    .await
    {
        BackendOutcome::Ok(bytes) => bytes,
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
            let (disposition, cause) = match err {
                BackendError::SlotPrecondition {
                    kind,
                    target_slot_id: slot,
                } => (
                    PreEffectCredentialStoreDisposition::ValueRefusal,
                    MacosKeychainCause::SlotPrecondition {
                        kind,
                        target_slot_id: slot,
                    },
                ),
                BackendError::PreEffectOs {
                    kind: MacosKeychainOsFailureKind::SlotNotFound,
                    os_status_code,
                    target_slot_id: slot,
                } => (
                    PreEffectCredentialStoreDisposition::ValueRefusal,
                    MacosKeychainCause::OsKeychain {
                        kind: MacosKeychainOsFailureKind::SlotNotFound,
                        os_status_code,
                        target_slot_id: slot,
                    },
                ),
                BackendError::PreEffectOs {
                    kind,
                    os_status_code,
                    target_slot_id: slot,
                } => (
                    PreEffectCredentialStoreDisposition::PreEffectFailure,
                    MacosKeychainCause::OsKeychain {
                        kind,
                        os_status_code,
                        target_slot_id: slot,
                    },
                ),
                #[cfg(any(test, feature = "test-support"))]
                BackendError::AmbiguousPostMutation {
                    kind,
                    os_status_code,
                    target_slot_id: slot,
                } => (
                    PreEffectCredentialStoreDisposition::PreEffectFailure,
                    MacosKeychainCause::OsKeychain {
                        kind,
                        os_status_code,
                        target_slot_id: slot,
                    },
                ),
                #[cfg(any(test, feature = "test-support"))]
                BackendError::SimulatedDeadlineStall => (
                    PreEffectCredentialStoreDisposition::PreEffectFailure,
                    MacosKeychainCause::OsKeychain {
                        kind: MacosKeychainOsFailureKind::DeadlineExceeded,
                        os_status_code: None,
                        target_slot_id: Some(target_slot_id),
                    },
                ),
            };
            return Err(Box::new(
                MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition,
                    operation_kind,
                    cause,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
                .into_credential_store_error(),
            ));
        }
    };

    let secret_res = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: expected_width.secret_form_descriptor(),
        secret_bytes: raw_bytes.clone(),
    });
    raw_bytes.zeroize();

    let loaded_wrapping_key = secret_res.map_err(|err| {
        Box::new(
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                cause: MacosKeychainCause::SecretBoundary(err),
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        )
    })?;

    CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
        receipt_params: LoadWrappingKeyReceiptParams {
            member_identifier: MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
            holder_principal: params.stage_plan_params.holder_principal().clone(),
            target_slot_id,
            wrapping_key_width: expected_width,
        },
        loaded_wrapping_key,
    })
    .map_err(|_| {
        Box::new(
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                cause: MacosKeychainCause::OsKeychain {
                    kind: MacosKeychainOsFailureKind::CorruptItem,
                    os_status_code: None,
                    target_slot_id: Some(target_slot_id),
                },
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
            .into_credential_store_error(),
        )
    })
}

pub(super) async fn execute_caller_fenced(
    adapter: &MacosKeychainAdapter,
    params: &CredentialStorePortParams,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input: CredentialStoreInput,
    span: &tracing::Span,
) -> InternalInvokeReturn {
    let operation_kind = params.stage_plan_params.operation_kind();
    let target_slot_id = params.stage_plan_params.primary_target_slot_id();
    let deadline_millis = adapter.settings.call_deadline_millis();
    let backend = adapter.backend.clone();
    let stage_plan_clone = params.stage_plan_params.clone();

    let mut owned_key_bytes = match input.single_use_wrapping_key() {
        Some(wrapper) => match wrapper.expose_for_custody() {
            Ok(bytes) => Some(bytes.to_vec()),
            Err(err) => {
                return Err(Box::new(
                    MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        cause: MacosKeychainCause::SingleUseBoundary(err),
                        unconsumed_inputs: input.into_unconsumed_inputs(),
                    })
                    .into_credential_store_error(),
                ));
            }
        },
        None => None,
    };

    let outcome = run_backend_with_deadline(deadline_millis, || {
        backend.apply_irreversible_mutation(BackendMutationParams {
            stage_plan_params: &stage_plan_clone,
            stage_key,
            fencing_token,
            wrapping_key_bytes: owned_key_bytes.as_deref(),
        })
    })
    .await;
    if let Some(ref mut bytes) = owned_key_bytes {
        bytes.zeroize();
    }

    match outcome {
        BackendOutcome::Ok(()) => {
            let parts = input.into_parts();
            if let Some(wrapper) = parts.single_use_wrapping_key
                && let Err(commit_err) = wrapper.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                })
            {
                return Err(Box::new(
                    MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        cause: MacosKeychainCause::SingleUseBoundary(commit_err.reason),
                        unconsumed_inputs: CredentialStoreUnconsumedInputs {
                            single_use_wrapping_key: Some(commit_err.into_unconsumed()),
                            secret_material: None,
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
        BackendOutcome::TimedOut => {
            drop(input);
            emit_deadline_exceeded_event(span, operation_kind, deadline_millis);
            Err(Box::new(
                MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                    disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                    operation_kind,
                    cause: PostCustodyMacosKeychainCause::OsKeychain {
                        kind: MacosKeychainOsFailureKind::DeadlineExceeded,
                        os_status_code: None,
                        target_slot_id: Some(target_slot_id),
                    },
                })
                .into_credential_store_error(),
            ))
        }
        BackendOutcome::Backend(err) => match err {
            BackendError::SlotPrecondition {
                kind,
                target_slot_id: slot,
            } => Err(Box::new(
                MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    cause: MacosKeychainCause::SlotPrecondition {
                        kind,
                        target_slot_id: slot,
                    },
                    unconsumed_inputs: input.into_unconsumed_inputs(),
                })
                .into_credential_store_error(),
            )),
            BackendError::PreEffectOs {
                kind,
                os_status_code,
                target_slot_id: slot,
            } => Err(Box::new(
                MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind,
                    cause: MacosKeychainCause::OsKeychain {
                        kind,
                        os_status_code,
                        target_slot_id: slot,
                    },
                    unconsumed_inputs: input.into_unconsumed_inputs(),
                })
                .into_credential_store_error(),
            )),
            #[cfg(any(test, feature = "test-support"))]
            BackendError::AmbiguousPostMutation {
                kind,
                os_status_code,
                target_slot_id: slot,
            } => {
                drop(input);
                Err(Box::new(
                    MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                        operation_kind,
                        cause: PostCustodyMacosKeychainCause::OsKeychain {
                            kind,
                            os_status_code,
                            target_slot_id: slot,
                        },
                    })
                    .into_credential_store_error(),
                ))
            }
            #[cfg(any(test, feature = "test-support"))]
            BackendError::SimulatedDeadlineStall => {
                drop(input);
                Err(Box::new(
                    MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                        operation_kind,
                        cause: PostCustodyMacosKeychainCause::OsKeychain {
                            kind: MacosKeychainOsFailureKind::DeadlineExceeded,
                            os_status_code: None,
                            target_slot_id: Some(target_slot_id),
                        },
                    })
                    .into_credential_store_error(),
                ))
            }
        },
    }
}
