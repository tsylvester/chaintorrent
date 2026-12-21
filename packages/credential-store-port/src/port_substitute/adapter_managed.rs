//! `AdapterManagedLease` execution coordinating stage-lease custody, replay, interruption faults, and data-only settlement over [`idempotency_store_port::call`] for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};

use crate::declaration::{CredentialStoreDeclaration, CredentialStoreStagePlanParams};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParams, PreEffectCredentialStoreDisposition, PreEffectMemberErrorParams,
};
use crate::port::{
    CredentialStoreInvocationEnvelope, CredentialStorePortParams, CredentialStorePortPayload,
};
use crate::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;

use super::adapter_managed_settle::{
    NoEffectSettlementInput, OutputProductsSettlementInput, settle_no_effect_and_release_inputs,
    settle_output_products_and_emit,
};
use super::adapter_managed_store::{
    AcquireStageLeaseSubmitInput, ExpectedPublicOutcomeForm, expected_public_outcome_form,
    submit_acquire_stage_lease, submit_resume_stage_by_key, validate_and_seal_reclaimed_custody,
    verify_and_build_settled_replay,
};
use super::identifiers_and_errors::lock_state;
use super::interface::{
    CredentialStorePortSubstitute, CredentialStoreSubstituteMemberError,
    CredentialStoreSubstituteState,
};
use super::interface_contract::{
    AcquireOrReplayOutcome, ActiveLeaseContext, InternalAcquireOrReplayReturn,
    InternalPortInvokeReturn,
};
use super::sealing::{build_stage_input_fingerprint_record, seal_wrapping_key_bytes};
use super::slot_mutations::{
    apply_irreversible_slot_mutation, is_primary_slot_already_applied, observe_slot_under_state,
};

struct AcquireLeaseParams<'a> {
    substitute: &'a CredentialStorePortSubstitute,
    effective_declaration: &'a CredentialStoreDeclaration,
    store_deps: &'a IdempotencyStoreCallDeps,
    stage_plan_params: &'a CredentialStoreStagePlanParams,
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    envelope: CredentialStoreInvocationEnvelope,
    expected_outcome_form: &'a IdempotencyOutcomeRecordForm,
}

async fn acquire_or_reclaim_active_lease(
    params: AcquireLeaseParams<'_>,
) -> InternalAcquireOrReplayReturn {
    let AcquireLeaseParams {
        substitute,
        effective_declaration,
        store_deps,
        stage_plan_params,
        stage_key,
        call_started_at_unix_millis,
        envelope,
        expected_outcome_form,
    } = params;
    let member_identifier = effective_declaration.identifier();
    let operation_kind = stage_plan_params.operation_kind();
    let namespace = effective_declaration.holder_scope().keystore_namespace();

    match envelope {
        CredentialStoreInvocationEnvelope::Fresh(input) => {
            let fingerprint_record = match build_stage_input_fingerprint_record(
                &substitute.keystore_master_seal_key,
                namespace,
                stage_plan_params,
                &input,
            ) {
                Ok(rec) => rec,
                Err(member_err) => {
                    return Err(Box::new(
                        CredentialStoreError::new_pre_effect_member_source(
                            PreEffectMemberErrorParams {
                                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                                operation_kind,
                                member_identifier,
                                source: Box::new(member_err),
                                unconsumed_inputs: input.into_unconsumed_inputs(),
                            },
                        ),
                    ));
                }
            };

            let prepared_sealed = match input.single_use_wrapping_key() {
                Some(wrapper) => match wrapper.expose_for_custody() {
                    Ok(bytes) => match seal_wrapping_key_bytes(
                        &substitute.keystore_master_seal_key,
                        namespace,
                        input.holder_principal(),
                        stage_plan_params.primary_target_slot_id(),
                        stage_plan_params.expected_width(),
                        bytes,
                    ) {
                        Ok(sealed) => Some(sealed),
                        Err(member_err) => {
                            return Err(Box::new(
                                CredentialStoreError::new_pre_effect_member_source(
                                    PreEffectMemberErrorParams {
                                        disposition:
                                            PreEffectCredentialStoreDisposition::PreEffectFailure,
                                        operation_kind,
                                        member_identifier,
                                        source: Box::new(member_err),
                                        unconsumed_inputs: input.into_unconsumed_inputs(),
                                    },
                                ),
                            ));
                        }
                    },
                    Err(wrapper_err) => {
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
                                    unconsumed_inputs: input.into_unconsumed_inputs(),
                                },
                            ),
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
                        drop(prepared_sealed);
                        let reason = rejected.reason().clone();
                        let recovered_wrapper = match rejected.into_unconsumed() {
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
                            CredentialStoreError::new_pre_effect_member_source(
                                PreEffectMemberErrorParams {
                                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                                    operation_kind,
                                    member_identifier,
                                    source: Box::new(
                                        CredentialStoreSubstituteMemberError::OutcomeRecordAssembly(
                                            Box::new(reason),
                                        ),
                                    ),
                                    unconsumed_inputs: CredentialStoreUnconsumedInputs {
                                        single_use_wrapping_key: recovered_wrapper,
                                        secret_material: None,
                                    },
                                },
                            ),
                        ));
                    }
                }
            }

            let decision = match submit_acquire_stage_lease(AcquireStageLeaseSubmitInput {
                substitute,
                store_deps,
                stage_key,
                call_started_at_unix_millis,
                operation_kind,
                fingerprint_record: fingerprint_record.clone(),
                custody_slots,
                expected_outcome_form: expected_outcome_form.clone(),
            })
            .await
            {
                Ok(decision) => decision,
                Err(err) => {
                    drop(prepared_sealed);
                    return Err(err);
                }
            };

            match decision {
                StageLeaseAcquisitionDecision::SettledReplay(settled_replay) => {
                    drop(prepared_sealed);
                    let output = verify_and_build_settled_replay(
                        effective_declaration,
                        stage_plan_params,
                        expected_outcome_form,
                        &settled_replay,
                    )?;
                    Ok(AcquireOrReplayOutcome::ReplayedOutput(output))
                }
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                    Ok(AcquireOrReplayOutcome::ActiveLease(ActiveLeaseContext {
                        active_fencing_token: grant.active_fencing_token,
                        granted_at_unix_millis: grant.granted_at_unix_millis,
                        recorded_fingerprint: fingerprint_record,
                        prepared_sealed,
                        from_reclaimed_resume: false,
                    }))
                }
            }
        }
        CredentialStoreInvocationEnvelope::ResumeByKey => {
            let decision = submit_resume_stage_by_key(
                substitute,
                store_deps,
                stage_key,
                call_started_at_unix_millis,
                stage_plan_params,
                expected_outcome_form.clone(),
            )
            .await?;

            match decision {
                StageResumeDecision::SettledReplay(settled_replay) => {
                    let output = verify_and_build_settled_replay(
                        effective_declaration,
                        stage_plan_params,
                        expected_outcome_form,
                        &settled_replay,
                    )?;
                    Ok(AcquireOrReplayOutcome::ReplayedOutput(output))
                }
                StageResumeDecision::ReclaimedInFlight(resumed) => {
                    tracing::info!(
                        governed_setting = "timing_policy.lease_duration_millis",
                        configured_lease_duration_millis = substitute
                            .idempotency_store_params
                            .plan_params
                            .timing_policy()
                            .lease_duration_millis(),
                        previous_lapsed_fencing_token = resumed.previous_lapsed_token.sequence(),
                        reclaimed_fencing_token = resumed.active_fencing_token.sequence(),
                        operation_kind = operation_kind.name(),
                        "reclaimed lapsed credential-store substitute stage lease"
                    );
                    let already_applied = {
                        let guard = lock_state(&substitute.shared_state);
                        is_primary_slot_already_applied(
                            &guard,
                            stage_plan_params,
                            resumed.active_fencing_token,
                        )
                    };
                    let prepared_sealed = if already_applied {
                        drop(resumed.in_flight_custody_slots);
                        None
                    } else {
                        let active_state = lock_state(&substitute.shared_state).active_state;
                        if active_state
                            == CredentialStoreSubstituteState::AmbiguousBeforeKeystoreMutation
                        {
                            drop(resumed.in_flight_custody_slots);
                            return Err(Box::new(
                                CredentialStoreError::new_post_custody_member_source(
                                    PostCustodyMemberErrorParams {
                                        disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                                        operation_kind,
                                        member_identifier,
                                        source: Box::new(
                                            CredentialStoreSubstituteMemberError::InFlightMutationInterrupted {
                                                operation_kind,
                                            },
                                        ),
                                    },
                                ),
                            ));
                        }
                        validate_and_seal_reclaimed_custody(
                            substitute,
                            namespace,
                            stage_plan_params,
                            resumed.in_flight_custody_slots,
                        )
                        .map_err(|member_err| {
                            Box::new(CredentialStoreError::new_post_custody_member_source(
                                PostCustodyMemberErrorParams {
                                    disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                                    operation_kind,
                                    member_identifier,
                                    source: Box::new(member_err),
                                },
                            ))
                        })?
                    };
                    Ok(AcquireOrReplayOutcome::ActiveLease(ActiveLeaseContext {
                        active_fencing_token: resumed.active_fencing_token,
                        granted_at_unix_millis: resumed.granted_at_unix_millis,
                        recorded_fingerprint: resumed.recorded_fingerprint,
                        prepared_sealed,
                        from_reclaimed_resume: true,
                    }))
                }
            }
        }
    }
}

pub(super) async fn execute_adapter_managed(
    substitute: &CredentialStorePortSubstitute,
    effective_declaration: CredentialStoreDeclaration,
    params: CredentialStorePortParams,
    payload: CredentialStorePortPayload,
) -> InternalPortInvokeReturn {
    let member_identifier = effective_declaration.identifier();
    let operation_kind = params.stage_plan_params.operation_kind();
    let exec_stage_key = payload.idempotency_key;
    let stage_key = exec_stage_key.into_stage_idempotency_key();
    let call_started_at_unix_millis = lock_state(&substitute.shared_state).current_unix_millis;
    let store_deps = substitute.idempotency_store_deps();
    let ExpectedPublicOutcomeForm {
        slot_declaration,
        outcome_form: expected_outcome_form,
    } = expected_public_outcome_form(substitute.outcome_record_version);

    let lease_ctx = match acquire_or_reclaim_active_lease(AcquireLeaseParams {
        substitute,
        effective_declaration: &effective_declaration,
        store_deps: &store_deps,
        stage_plan_params: &params.stage_plan_params,
        stage_key,
        call_started_at_unix_millis,
        envelope: payload.envelope,
        expected_outcome_form: &expected_outcome_form,
    })
    .await?
    {
        AcquireOrReplayOutcome::ActiveLease(ctx) => ctx,
        AcquireOrReplayOutcome::ReplayedOutput(replayed_output) => return Ok(replayed_output),
    };

    let (already_applied, current_state, slot_observation_on_err) = {
        let mut guard = lock_state(&substitute.shared_state);
        let applied = lease_ctx.from_reclaimed_resume
            && is_primary_slot_already_applied(
                &guard,
                &params.stage_plan_params,
                lease_ctx.active_fencing_token,
            );
        if applied {
            drop(lease_ctx.prepared_sealed);
            (true, guard.active_state, None)
        } else if guard.active_state
            == CredentialStoreSubstituteState::AmbiguousBeforeKeystoreMutation
        {
            drop(lease_ctx.prepared_sealed);
            return Err(Box::new(
                CredentialStoreError::new_post_custody_member_source(
                    PostCustodyMemberErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                        operation_kind,
                        member_identifier,
                        source: Box::new(
                            CredentialStoreSubstituteMemberError::InFlightMutationInterrupted {
                                operation_kind,
                            },
                        ),
                    },
                ),
            ));
        } else {
            let mutation_res = apply_irreversible_slot_mutation(
                &mut guard,
                &params.stage_plan_params,
                exec_stage_key,
                lease_ctx.active_fencing_token,
                lease_ctx.prepared_sealed,
            );
            match mutation_res {
                Ok(()) => (false, guard.active_state, None),
                Err(slot_err) => {
                    let observation = observe_slot_under_state(
                        &guard,
                        params.stage_plan_params.holder_principal(),
                        params.stage_plan_params.primary_target_slot_id(),
                    );
                    (false, guard.active_state, Some((slot_err, observation)))
                }
            }
        }
    };

    if let Some((slot_err, observation)) = slot_observation_on_err {
        return Err(
            settle_no_effect_and_release_inputs(NoEffectSettlementInput {
                substitute,
                store_deps: &store_deps,
                member_identifier,
                stage_plan_params: &params.stage_plan_params,
                stage_key,
                call_started_at_unix_millis,
                granted_at_unix_millis: lease_ctx.granted_at_unix_millis,
                active_fencing_token: lease_ctx.active_fencing_token,
                recorded_fingerprint: &lease_ctx.recorded_fingerprint,
                slot_err,
                observation,
            })
            .await,
        );
    }

    if !already_applied
        && current_state == CredentialStoreSubstituteState::AmbiguousAfterKeystoreMutation
    {
        return Err(Box::new(
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                member_identifier,
                source: Box::new(
                    CredentialStoreSubstituteMemberError::InFlightMutationInterrupted {
                        operation_kind,
                    },
                ),
            }),
        ));
    }

    settle_output_products_and_emit(OutputProductsSettlementInput {
        substitute,
        store_deps: &store_deps,
        member_identifier,
        stage_plan_params: &params.stage_plan_params,
        stage_key,
        call_started_at_unix_millis,
        granted_at_unix_millis: lease_ctx.granted_at_unix_millis,
        active_fencing_token: lease_ctx.active_fencing_token,
        recorded_fingerprint: &lease_ctx.recorded_fingerprint,
        slot_declaration,
        expected_outcome_form,
        current_state,
    })
    .await
}
