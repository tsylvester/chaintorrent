//! `AdapterManagedLease` execution coordinating stage-lease acquisition/reclamation, fenced Linux Secret Service mutation, and data-only settlement for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use credential_store_port::declaration::CredentialStoreStagePlanParams;
use credential_store_port::error::{
    CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition,
};
use credential_store_port::port::CredentialStoreInvocationEnvelope;
use credential_store_port::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;
use idempotency_store_port::declaration::{
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};
use tracing::Span;

use crate::error::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceBackendFailureKind,
    LinuxSecretServiceError, PostCustodyBackendFailureParams, PreEffectBackendFailureParams,
    PreEffectCauseErrorParams,
};

use super::backend::BackendSlotOpError;
use super::backend_seal::SealedSlotMaterial;
use super::idempotency_bridge::{
    build_stage_input_fingerprint_record, submit_acquire_stage_lease, submit_resume_stage_by_key,
    validate_and_seal_reclaimed_custody,
};
use super::idempotency_settlement::{
    SettleNoEffectInput, SettleOutputProductsInput, expected_public_outcome_form,
    submit_settle_no_effect, submit_settle_output_products, verify_and_build_settled_replay,
};
use super::interface::{InternalInvokeResult, LinuxSecretServiceAdapter};
use super::telemetry_and_retry::run_backend_with_retry_and_deadline;

pub(super) async fn execute_adapter_managed(
    adapter: &LinuxSecretServiceAdapter,
    span: &Span,
    plan_params: &CredentialStoreStagePlanParams,
    exec_key: ExecutionStageIdempotencyKey,
    envelope: CredentialStoreInvocationEnvelope,
) -> InternalInvokeResult {
    let operation_kind = plan_params.operation_kind();
    let slot_id = plan_params.primary_target_slot_id();
    let stage_key = exec_key.into_stage_idempotency_key();
    let expected = expected_public_outcome_form(adapter.outcome_record_version);

    let (active_token, granted_at, fingerprint_record, mut prepared_sealed, already_applied) =
        match envelope {
            CredentialStoreInvocationEnvelope::Fresh(input) => {
                let fingerprint_record =
                    match build_stage_input_fingerprint_record(adapter, plan_params, &input) {
                        Ok(rec) => rec,
                        Err(failure_kind) => {
                            return Err(Box::new(
                                LinuxSecretServiceError::new_pre_effect_backend_failure(
                                    PreEffectBackendFailureParams {
                                        disposition:
                                            PreEffectCredentialStoreDisposition::ValueRefusal,
                                        operation_kind,
                                        detail: LinuxSecretServiceBackendFailureDetail {
                                            failure_kind,
                                            slot_id: Some(slot_id),
                                            fencing_token: None,
                                        },
                                        unconsumed_inputs: input.into_unconsumed_inputs(),
                                    },
                                )
                                .into_credential_store_error(),
                            ));
                        }
                    };

                let prepared = match input.single_use_wrapping_key() {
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
                                            disposition:
                                                PreEffectCredentialStoreDisposition::PreEffectFailure,
                                            operation_kind,
                                            detail: LinuxSecretServiceBackendFailureDetail {
                                                failure_kind,
                                                slot_id: Some(slot_id),
                                                fencing_token: None,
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
                                        disposition:
                                            PreEffectCredentialStoreDisposition::ValueRefusal,
                                        operation_kind,
                                        detail: LinuxSecretServiceBackendFailureDetail {
                                            failure_kind: LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
                                            slot_id: Some(slot_id),
                                            fencing_token: None,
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

                let parts = input.into_parts();
                let mut custody_slots = Vec::new();
                if let Some(wrapper) = parts.single_use_wrapping_key {
                    let slot_form = SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor());
                    match SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                        slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
                        slot_form,
                        value: SingleUseCustodyValue::RawWrapper(wrapper),
                    }) {
                        Ok(slot) => custody_slots.push(slot),
                        Err(rejected) => {
                            drop(prepared);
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
                                LinuxSecretServiceError::new_pre_effect_backend_failure(
                                    PreEffectBackendFailureParams {
                                        disposition:
                                            PreEffectCredentialStoreDisposition::ValueRefusal,
                                        operation_kind,
                                        detail: LinuxSecretServiceBackendFailureDetail {
                                            failure_kind: LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
                                            slot_id: Some(slot_id),
                                            fencing_token: None,
                                        },
                                        unconsumed_inputs: CredentialStoreUnconsumedInputs {
                                            single_use_wrapping_key: recovered,
                                            secret_material: None,
                                        },
                                    },
                                )
                                .into_credential_store_error(),
                            ));
                        }
                    }
                }

                let decision = submit_acquire_stage_lease(
                    adapter,
                    stage_key,
                    operation_kind,
                    fingerprint_record.clone(),
                    custody_slots,
                    expected.outcome_form.clone(),
                )
                .await?;

                match decision {
                    StageLeaseAcquisitionDecision::SettledReplay(replay) => {
                        drop(prepared);
                        return verify_and_build_settled_replay(
                            &adapter.declaration,
                            plan_params,
                            &expected.outcome_form,
                            &replay,
                        );
                    }
                    StageLeaseAcquisitionDecision::LeaseGranted(grant) => (
                        grant.active_fencing_token,
                        grant.granted_at_unix_millis,
                        fingerprint_record,
                        prepared,
                        false,
                    ),
                }
            }
            CredentialStoreInvocationEnvelope::ResumeByKey => {
                let decision = submit_resume_stage_by_key(
                    adapter,
                    stage_key,
                    plan_params,
                    expected.outcome_form.clone(),
                )
                .await?;

                match decision {
                    StageResumeDecision::SettledReplay(replay) => {
                        return verify_and_build_settled_replay(
                            &adapter.declaration,
                            plan_params,
                            &expected.outcome_form,
                            &replay,
                        );
                    }
                    StageResumeDecision::ReclaimedInFlight(resumed) => {
                        let applied = adapter.backend.is_primary_slot_already_applied(
                            plan_params,
                            resumed.active_fencing_token,
                        );
                        let prepared = if applied {
                            drop(resumed.in_flight_custody_slots);
                            None
                        } else {
                            validate_and_seal_reclaimed_custody(
                                adapter,
                                plan_params,
                                resumed.in_flight_custody_slots,
                            )
                            .map_err(|failure_kind| {
                                Box::new(
                                    LinuxSecretServiceError::new_post_custody_backend_failure(
                                        PostCustodyBackendFailureParams {
                                            disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                                            operation_kind,
                                            detail: LinuxSecretServiceBackendFailureDetail {
                                                failure_kind,
                                                slot_id: Some(slot_id),
                                                fencing_token: Some(resumed.active_fencing_token),
                                            },
                                        },
                                    )
                                    .into_credential_store_error(),
                                )
                            })?
                        };
                        (
                            resumed.active_fencing_token,
                            resumed.granted_at_unix_millis,
                            resumed.recorded_fingerprint,
                            prepared,
                            applied,
                        )
                    }
                }
            }
        };

    if !already_applied {
        let mut sealed_slot: Option<SealedSlotMaterial> = prepared_sealed.take();
        let mutation_res = run_backend_with_retry_and_deadline(adapter, span, || {
            adapter.backend.apply_irreversible_mutation(
                plan_params,
                exec_key,
                active_token,
                sealed_slot.take(),
            )
        })
        .await;

        if let Err(err) = mutation_res {
            return match err {
                BackendSlotOpError::PreEffectCause(cause) => {
                    let observation = adapter
                        .backend
                        .observe_slot(plan_params.holder_principal(), slot_id);
                    let released = submit_settle_no_effect(SettleNoEffectInput {
                        adapter,
                        stage_plan_params: plan_params,
                        stage_key,
                        granted_at_unix_millis: granted_at,
                        active_fencing_token: active_token,
                        recorded_fingerprint: &fingerprint_record,
                        observation,
                    })
                    .await?;
                    Err(Box::new(
                        LinuxSecretServiceError::new_pre_effect_cause(PreEffectCauseErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            cause,
                            unconsumed_inputs: released,
                        })
                        .into_credential_store_error(),
                    ))
                }
                BackendSlotOpError::BackendFailure(failure_kind) => Err(Box::new(
                    LinuxSecretServiceError::new_post_custody_backend_failure(
                        PostCustodyBackendFailureParams {
                            disposition:
                                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                            operation_kind,
                            detail: LinuxSecretServiceBackendFailureDetail {
                                failure_kind,
                                slot_id: Some(slot_id),
                                fencing_token: Some(active_token),
                            },
                        },
                    )
                    .into_credential_store_error(),
                )),
            };
        }
    }

    submit_settle_output_products(SettleOutputProductsInput {
        adapter,
        stage_plan_params: plan_params,
        stage_key,
        granted_at_unix_millis: granted_at,
        active_fencing_token: active_token,
        recorded_fingerprint: &fingerprint_record,
        slot_declaration: expected.slot_declaration,
        expected_outcome_form: expected.outcome_form,
    })
    .await
}
