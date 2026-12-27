//! `AdapterManagedLease` lease acquisition, reclamation, Keychain mutation, and settlement for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use credential_store_port::error::{
    CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition,
};
use credential_store_port::port::{
    CredentialStoreInvocationEnvelope, CredentialStorePortParams, CredentialStoreSlotObservation,
};
use idempotency_store_port::declaration::{
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};
use zeroize::Zeroize;

use crate::error::{
    MacosKeychainCause, MacosKeychainCauseKind, MacosKeychainError, MacosKeychainOsFailureKind,
    MacosKeychainSlotPreconditionKind, PostCustodyMacosKeychainCause,
    PostCustodyMacosKeychainErrorParams, PreEffectMacosKeychainErrorParams,
};

use super::interface::{
    AcquireOrReplayOutcome, ActiveLeaseContext, BackendError, BackendMutationParams,
    InternalAcquireOrReplayReturn, InternalInvokeReturn, MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX,
    MacosKeychainAdapter,
};
use super::invoke::{BackendOutcome, emit_deadline_exceeded_event, run_backend_with_deadline};
use super::invoke_settlement::{
    NoEffectSettlementParams, OutputProductsSettlementParams, settle_no_effect_and_release_inputs,
    settle_output_products_and_emit, validate_reclaimed_custody,
};
use super::invoke_store::{
    AcquireLeaseSubmitParams, ExpectedPublicOutcomeForm, ResumeStageSubmitParams,
    expected_public_outcome_form, submit_acquire_stage_lease, submit_resume_stage_by_key,
    verify_and_build_settled_replay,
};
use super::sealing::build_stage_input_fingerprint_record;

async fn acquire_or_reclaim_lease(
    adapter: &MacosKeychainAdapter,
    params: &CredentialStorePortParams,
    exec_stage_key: ExecutionStageIdempotencyKey,
    envelope: CredentialStoreInvocationEnvelope,
    expected_outcome: &ExpectedPublicOutcomeForm,
) -> InternalAcquireOrReplayReturn {
    let operation_kind = params.stage_plan_params.operation_kind();
    let stage_key = exec_stage_key.into_stage_idempotency_key();
    let call_started_at_unix_millis = exec_stage_key.issued_at_unix_millis();

    match envelope {
        CredentialStoreInvocationEnvelope::Fresh(input) => {
            let fingerprint_record = match build_stage_input_fingerprint_record(
                adapter.settings.keystore_namespace(),
                &params.stage_plan_params,
                &input,
            ) {
                Ok(rec) => rec,
                Err(mk_err) => {
                    let split = mk_err.split_unconsumed_inputs();
                    return Err(Box::new(
                        MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            cause: match split.error_without_inputs.cause_kind() {
                                MacosKeychainCauseKind::HolderScopeRefused => {
                                    MacosKeychainCause::HolderScopeRefused
                                }
                                MacosKeychainCauseKind::OsKeychain
                                | MacosKeychainCauseKind::SlotPrecondition
                                | MacosKeychainCauseKind::IdempotencyStore
                                | MacosKeychainCauseKind::IdempotencyPrimitive
                                | MacosKeychainCauseKind::SecretBoundary
                                | MacosKeychainCauseKind::SingleUseBoundary => {
                                    MacosKeychainCause::OsKeychain {
                                        kind: MacosKeychainOsFailureKind::SystemCallFailed,
                                        os_status_code: None,
                                        target_slot_id: Some(
                                            params.stage_plan_params.primary_target_slot_id(),
                                        ),
                                    }
                                }
                            },
                            unconsumed_inputs: input.into_unconsumed_inputs(),
                        })
                        .into_credential_store_error(),
                    ));
                }
            };

            let mut staging_key_bytes = match input.single_use_wrapping_key() {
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

            let parts = input.into_parts();
            let mut custody_slots = Vec::new();
            if let Some(wrapper) = parts.single_use_wrapping_key {
                let slot_form = SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor());
                match SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                    slot_index: MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX,
                    slot_form,
                    value: SingleUseCustodyValue::RawWrapper(wrapper),
                }) {
                    Ok(slot) => custody_slots.push(slot),
                    Err(rejected) => {
                        if let Some(ref mut b) = staging_key_bytes {
                            b.zeroize();
                        }
                        let recovered = match rejected.into_unconsumed() {
                            SingleUseCustodyValue::RawWrapper(w) => Some(w),
                            other @ (SingleUseCustodyValue::DeploymentAllocation(_)
                            | SingleUseCustodyValue::IssuanceSecret(_)
                            | SingleUseCustodyValue::SignedIntent(_)
                            | SingleUseCustodyValue::ClaimVoucher(_)) => {
                                drop(other);
                                None
                            }
                        };
                        return Err(Box::new(
                            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                                operation_kind,
                                cause: MacosKeychainCause::SlotPrecondition {
                                    kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                                    target_slot_id: params
                                        .stage_plan_params
                                        .primary_target_slot_id(),
                                },
                                unconsumed_inputs: CredentialStoreUnconsumedInputs {
                                    single_use_wrapping_key: recovered,
                                    secret_material: None,
                                },
                            })
                            .into_credential_store_error(),
                        ));
                    }
                }
            }

            let decision = match submit_acquire_stage_lease(AcquireLeaseSubmitParams {
                adapter,
                stage_key,
                call_started_at_unix_millis,
                operation_kind,
                fingerprint_record: fingerprint_record.clone(),
                custody_slots,
                expected_outcome_form: expected_outcome.outcome_form.clone(),
            })
            .await
            {
                Ok(d) => d,
                Err(err) => {
                    if let Some(ref mut b) = staging_key_bytes {
                        b.zeroize();
                    }
                    return Err(err);
                }
            };

            match decision {
                StageLeaseAcquisitionDecision::SettledReplay(settled) => {
                    if let Some(ref mut b) = staging_key_bytes {
                        b.zeroize();
                    }
                    let output = verify_and_build_settled_replay(
                        &adapter.declaration,
                        &params.stage_plan_params,
                        &expected_outcome.outcome_form,
                        &settled,
                    )?;
                    Ok(AcquireOrReplayOutcome::ReplayedOutput(output))
                }
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                    let reclaimed_wrapping_key = match staging_key_bytes {
                        Some(mut bytes) => {
                            let width = params.stage_plan_params.expected_width();
                            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                                form_descriptor: width.secret_form_descriptor(),
                                secret_bytes: bytes.clone(),
                            });
                            bytes.zeroize();
                            secret.ok().and_then(|s| {
                                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                                    form_descriptor: width.single_use_form_descriptor(),
                                    material: SingleUseMaterial::Secret(s),
                                })
                                .ok()
                            })
                        }
                        None => None,
                    };
                    Ok(AcquireOrReplayOutcome::ActiveLease(ActiveLeaseContext {
                        active_fencing_token: grant.active_fencing_token,
                        granted_at_unix_millis: grant.granted_at_unix_millis,
                        recorded_fingerprint: fingerprint_record,
                        reclaimed_wrapping_key,
                        from_reclaimed_resume: false,
                    }))
                }
            }
        }
        CredentialStoreInvocationEnvelope::ResumeByKey => {
            let decision = submit_resume_stage_by_key(ResumeStageSubmitParams {
                adapter,
                stage_key,
                call_started_at_unix_millis,
                stage_plan_params: &params.stage_plan_params,
                expected_outcome_form: expected_outcome.outcome_form.clone(),
            })
            .await?;
            match decision {
                StageResumeDecision::SettledReplay(settled) => {
                    let output = verify_and_build_settled_replay(
                        &adapter.declaration,
                        &params.stage_plan_params,
                        &expected_outcome.outcome_form,
                        &settled,
                    )?;
                    Ok(AcquireOrReplayOutcome::ReplayedOutput(output))
                }
                StageResumeDecision::ReclaimedInFlight(resumed) => {
                    let already_applied = adapter.backend.is_primary_slot_already_applied(
                        &params.stage_plan_params,
                        resumed.active_fencing_token,
                    );
                    let reclaimed_wrapping_key = if already_applied {
                        drop(resumed.in_flight_custody_slots);
                        None
                    } else {
                        validate_reclaimed_custody(
                            &params.stage_plan_params,
                            resumed.in_flight_custody_slots,
                        )?
                    };
                    Ok(AcquireOrReplayOutcome::ActiveLease(ActiveLeaseContext {
                        active_fencing_token: resumed.active_fencing_token,
                        granted_at_unix_millis: resumed.granted_at_unix_millis,
                        recorded_fingerprint: resumed.recorded_fingerprint,
                        reclaimed_wrapping_key,
                        from_reclaimed_resume: true,
                    }))
                }
            }
        }
    }
}

pub(super) async fn execute_adapter_managed(
    adapter: &MacosKeychainAdapter,
    params: &CredentialStorePortParams,
    exec_stage_key: ExecutionStageIdempotencyKey,
    envelope: CredentialStoreInvocationEnvelope,
    span: &tracing::Span,
) -> InternalInvokeReturn {
    let operation_kind = params.stage_plan_params.operation_kind();
    let target_slot_id = params.stage_plan_params.primary_target_slot_id();
    let stage_key = exec_stage_key.into_stage_idempotency_key();
    let expected_outcome = expected_public_outcome_form(adapter.outcome_record_version);

    let lease_ctx = match acquire_or_reclaim_lease(
        adapter,
        params,
        exec_stage_key,
        envelope,
        &expected_outcome,
    )
    .await?
    {
        AcquireOrReplayOutcome::ActiveLease(ctx) => ctx,
        AcquireOrReplayOutcome::ReplayedOutput(output) => return Ok(output),
    };

    let settled_at_unix_millis = lease_ctx
        .granted_at_unix_millis
        .max(exec_stage_key.issued_at_unix_millis());

    let already_applied = lease_ctx.from_reclaimed_resume
        && adapter.backend.is_primary_slot_already_applied(
            &params.stage_plan_params,
            lease_ctx.active_fencing_token,
        );

    if !already_applied {
        let deadline_millis = adapter.settings.call_deadline_millis();
        let backend = adapter.backend.clone();
        let stage_plan_clone = params.stage_plan_params.clone();
        let mut key_bytes = lease_ctx
            .reclaimed_wrapping_key
            .as_ref()
            .and_then(|w| w.expose_for_custody().ok())
            .map(<[u8]>::to_vec);
        drop(lease_ctx.reclaimed_wrapping_key);

        let mutation_outcome = run_backend_with_deadline(deadline_millis, || {
            backend.apply_irreversible_mutation(BackendMutationParams {
                stage_plan_params: &stage_plan_clone,
                stage_key: exec_stage_key,
                fencing_token: lease_ctx.active_fencing_token,
                wrapping_key_bytes: key_bytes.as_deref(),
            })
        })
        .await;
        if let Some(ref mut bytes) = key_bytes {
            bytes.zeroize();
        }

        match mutation_outcome {
            BackendOutcome::Ok(()) => {}
            BackendOutcome::TimedOut => {
                emit_deadline_exceeded_event(span, operation_kind, deadline_millis);
                return Err(Box::new(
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
                ));
            }
            BackendOutcome::Backend(err) => match err {
                BackendError::SlotPrecondition {
                    kind,
                    target_slot_id: slot,
                } => {
                    let observation = adapter
                        .backend
                        .inspect_slot(params.stage_plan_params.holder_principal(), target_slot_id)
                        .unwrap_or(CredentialStoreSlotObservation::Absent);
                    return Err(
                        settle_no_effect_and_release_inputs(NoEffectSettlementParams {
                            adapter,
                            stage_plan_params: &params.stage_plan_params,
                            stage_key,
                            settled_at_unix_millis,
                            active_fencing_token: lease_ctx.active_fencing_token,
                            recorded_fingerprint: &lease_ctx.recorded_fingerprint,
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            cause: MacosKeychainCause::SlotPrecondition {
                                kind,
                                target_slot_id: slot,
                            },
                            observation,
                        })
                        .await,
                    );
                }
                BackendError::PreEffectOs {
                    kind,
                    os_status_code,
                    target_slot_id: slot,
                } => {
                    let observation = CredentialStoreSlotObservation::Absent;
                    return Err(
                        settle_no_effect_and_release_inputs(NoEffectSettlementParams {
                            adapter,
                            stage_plan_params: &params.stage_plan_params,
                            stage_key,
                            settled_at_unix_millis,
                            active_fencing_token: lease_ctx.active_fencing_token,
                            recorded_fingerprint: &lease_ctx.recorded_fingerprint,
                            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                            cause: MacosKeychainCause::OsKeychain {
                                kind,
                                os_status_code,
                                target_slot_id: slot,
                            },
                            observation,
                        })
                        .await,
                    );
                }
                #[cfg(any(test, feature = "test-support"))]
                BackendError::AmbiguousPostMutation {
                    kind,
                    os_status_code,
                    target_slot_id: slot,
                } => {
                    return Err(Box::new(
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
                    ));
                }
                #[cfg(any(test, feature = "test-support"))]
                BackendError::SimulatedDeadlineStall => {
                    return Err(Box::new(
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
                    ));
                }
            },
        }
    } else {
        drop(lease_ctx.reclaimed_wrapping_key);
    }

    settle_output_products_and_emit(OutputProductsSettlementParams {
        adapter,
        stage_plan_params: &params.stage_plan_params,
        stage_key,
        settled_at_unix_millis,
        active_fencing_token: lease_ctx.active_fencing_token,
        recorded_fingerprint: &lease_ctx.recorded_fingerprint,
        slot_declaration: expected_outcome.slot_declaration,
        expected_outcome_form: expected_outcome.outcome_form,
    })
    .await
}
