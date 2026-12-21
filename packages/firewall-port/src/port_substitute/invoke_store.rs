//! Store lease acquisition (`AcquireStageLease` + `RecordAlreadySettled` fallback) and error mapping helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, SettlementOutcomeNarrowing,
    StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, NamespacedExecutionStageKeyParams, NamespacedStageKey,
    ServiceDeduplicationIdentity, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, StageLeaseAcquisitionDecision,
    StageResumeDecision,
};

use crate::declaration::{
    FirewallActivePresenceForm, FirewallOutputFormDescriptor, FirewallPresenceNonce,
    FirewallRuleSpec, FirewallStageEffectMode, FirewallStagePlanParams,
};
use crate::error::{
    FirewallDisposition, FirewallError, FirewallPostCustodyDisposition,
    FirewallPostCustodyMemberParams, FirewallPreEffectDisposition, FirewallPreEffectMemberParams,
    FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams, FirewallReplayedFailureParams,
};
use crate::port::{FirewallInput, FirewallOutput, FirewallOutputVerifyParams, FirewallPortReturn};
use crate::reconcile::{FirewallSettledOutcomeSlot, FirewallSettledRecordDecodeParams};

use super::identifiers_and_errors::lock_state;
use super::interface::{FirewallPortSubstitute, FirewallSubstituteMemberError};
use super::invoke_support::{
    build_store_acquisition_inputs, expected_store_outcome_form, wrap_store_error_to_firewall,
};
use super::invoke_telemetry::emit_lease_duration_event;

pub(super) struct ActiveLeaseGrant {
    pub(super) active_fencing_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) recorded_fingerprint: Option<InputFingerprint>,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) active_presence_form: FirewallActivePresenceForm,
    pub(super) is_reclaimed_lease: bool,
}

pub(super) enum StoreCoordinationOutcome {
    ReplayedOutput(Box<FirewallOutput>),
    Granted(Box<ActiveLeaseGrant>),
}

fn map_replayed_failure_error_or_keep(store_err: &IdempotencyStoreError) -> Option<FirewallError> {
    let Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record)) =
        store_err.refusal_detail()
    else {
        return None;
    };
    let narrowed = observed_record
        .clone()
        .into_record()
        .envelope()
        .clone()
        .into_narrowing();
    match narrowed {
        SettlementOutcomeNarrowing::ObservedSettlement(outcome) => Some(
            FirewallError::from_replayed_failure(FirewallReplayedFailureParams {
                disposition: FirewallDisposition::ValueRefusal,
                outcome,
            }),
        ),
        SettlementOutcomeNarrowing::OutputProducts(_) => None,
    }
}

pub(super) fn map_store_error_for_standard(
    store_err: IdempotencyStoreError,
    nonce: Option<FirewallPresenceNonce>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    if let Some(replayed_err) = map_replayed_failure_error_or_keep(&store_err) {
        if let Some(n) = nonce {
            let _ = n.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            });
        }
        return Err(replayed_err);
    }
    match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
            let _ = store_err.split_unconsumed_single_use_inputs();
            Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
                    unconsumed_presence_nonce: nonce,
                },
            ))
        }
        Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
            let _ = store_err.split_unconsumed_single_use_inputs();
            Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::KeyPayloadMismatch,
                    unconsumed_presence_nonce: nonce,
                },
            ))
        }
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
            | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
        )
        | None => Err(wrap_store_error_to_firewall(store_err, nonce)),
    }
}

fn decode_replay_for_fresh(
    outcome_record: &IdempotencyOutcomeRecord,
    rule_spec: &FirewallRuleSpec,
    effect_mode: FirewallStageEffectMode,
) -> FirewallPortReturn {
    let expected_output_form =
        FirewallOutputFormDescriptor::derive_from_rule_form(rule_spec.rule_form(), effect_mode)
            .map_err(|err| {
                FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    member_source: Box::new(FirewallSubstituteMemberError::InvalidPresenceReceipt(
                        Box::new(err),
                    )),
                })
            })?;
    let output =
        FirewallSettledOutcomeSlot::decode_outcome_record(FirewallSettledRecordDecodeParams {
            outcome_record,
            expected_output_form,
        })
        .map_err(|err| {
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(err))),
            })
        })?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec,
            effect_mode,
        })
        .map_err(|err| {
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutputConstruction(
                    Box::new(err),
                )),
            })
        })?;
    Ok(output)
}

pub(super) fn unexpected_store_output_err(
    unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
) -> FirewallError {
    FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
        disposition: FirewallPreEffectDisposition::PreEffectFailure,
        member_source: Box::new(FirewallSubstituteMemberError::OutcomeCodec(Box::new(
            crate::reconcile::FirewallOutcomeCodecError::UnexpectedSlotCount { actual_count: 0 },
        ))),
        unconsumed_presence_nonce,
    })
}

pub(super) struct StandardFreshInput<'a> {
    pub(super) sub: &'a FirewallPortSubstitute,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) input: FirewallInput,
}

pub(super) async fn coordinate_standard_fresh(
    req: StandardFreshInput<'_>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    let prepared = match build_store_acquisition_inputs(req.sub, &req.input, &req.execution_key) {
        Ok(p) => p,
        Err(member_err) => {
            return Err(FirewallError::from_pre_effect_member(
                FirewallPreEffectMemberParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    member_source: Box::new(member_err),
                    unconsumed_presence_nonce: req.input.into_unconsumed_presence_nonce(),
                },
            ));
        }
    };
    let composite_fp = prepared.fingerprint_record.composite_fingerprint();
    let dedup_clone = prepared.deduplication_identity.clone();
    let active_presence_form = prepared.active_presence_form;
    let custody_form =
        SingleUseCustodySlotForm::RawWrapper(active_presence_form.single_use_form_descriptor());
    let expected_outcome_form = expected_store_outcome_form();
    let acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: req.stage_key.scope_kind(),
        fingerprint_slots: prepared
            .fingerprint_record
            .slots()
            .iter()
            .map(idempotency_store_port::declaration::InputFingerprintSlot::slot_form)
            .collect(),
        custody_slots: vec![custody_form],
        deduplication_form: Some(prepared.deduplication_identity.form_descriptor()),
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let acq_input_form = acq_slots.to_input_form();
    let acq_result = call_idempotency_store(
        req.sub.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: req.sub.store_identifier(),
            plan_params: req.sub.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: req.stage_key,
                call_started_at_unix_millis: req.call_started_at_unix_millis,
            },
            operation_slots: acq_slots,
            store_payload: IdempotencyStorePayload {
                input_form: acq_input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: req.stage_key,
                        input_fingerprint: prepared.fingerprint_record,
                        single_use_custody_inputs: vec![prepared.custody_slot],
                        deduplication_identity: Some(prepared.deduplication_identity),
                        expected_outcome_form: expected_outcome_form.clone(),
                    },
                )),
            },
        },
    )
    .await;

    let parts = req.input.into_parts();
    match acq_result {
        Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
            StageLeaseAcquisitionDecision::SettledReplay(replay) => {
                if let Some(nonce) = parts.presence_authorization {
                    let _ = nonce.commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    });
                }
                let output = decode_replay_for_fresh(
                    &replay.outcome_record,
                    &parts.rule_spec,
                    req.plan_params.effect_mode(),
                )?;
                Ok(StoreCoordinationOutcome::ReplayedOutput(Box::new(output)))
            }
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                if let Some(nonce) = parts.presence_authorization {
                    let _ = nonce.commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    });
                }
                emit_lease_duration_event(
                    req.sub
                        .store_plan_params()
                        .timing_policy()
                        .lease_duration_millis(),
                    grant.active_fencing_token,
                );
                let ns_key =
                    NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
                        namespace: req.sub.store_plan_params().namespace().clone(),
                        execution_key: req.execution_key,
                    });
                {
                    let mut guard = lock_state(&req.sub.shared_state);
                    let _ = guard
                        .staged_specs
                        .insert(ns_key.clone(), parts.rule_spec.clone());
                    let _ = guard
                        .staged_presence_forms
                        .insert(ns_key, active_presence_form);
                }
                Ok(StoreCoordinationOutcome::Granted(Box::new(
                    ActiveLeaseGrant {
                        active_fencing_token: grant.active_fencing_token,
                        granted_at_unix_millis: grant.granted_at_unix_millis,
                        recorded_fingerprint: Some(composite_fp),
                        recorded_deduplication: Some(dedup_clone),
                        rule_spec: parts.rule_spec,
                        active_presence_form,
                        is_reclaimed_lease: false,
                    },
                )))
            }
        },
        Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(unexpected_store_output_err(parts.presence_authorization)),
        Err(store_err) => {
            if matches!(
                store_err.refusal_detail(),
                Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(_))
            ) {
                let _ = store_err.split_unconsumed_single_use_inputs();
                let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                    scope_kind: req.stage_key.scope_kind(),
                    custodied_input_slots: vec![custody_form],
                    expected_outcome_form: expected_outcome_form.clone(),
                };
                let resume_input_form = resume_slots.to_input_form();
                let res_out = call_idempotency_store(
                    req.sub.idempotency_store(),
                    IdempotencyStoreCallParams {
                        identifier: req.sub.store_identifier(),
                        plan_params: req.sub.store_plan_params().clone(),
                    },
                    IdempotencyStoreCallPayload {
                        execution_context: IdempotencyCallExecutionContext {
                            run_key: req.stage_key,
                            call_started_at_unix_millis: req.call_started_at_unix_millis,
                        },
                        operation_slots: resume_slots,
                        store_payload: IdempotencyStorePayload {
                            input_form: resume_input_form,
                            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(
                                ResumeStageByKeyRequest {
                                    stage_key: req.stage_key,
                                    expected_fingerprint: Some(composite_fp),
                                    expected_outcome_form: Some(expected_outcome_form),
                                },
                            )),
                        },
                    },
                )
                .await;
                return match res_out {
                    Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision {
                        StageResumeDecision::SettledReplay(replay) => {
                            if let Some(nonce) = parts.presence_authorization {
                                let _ = nonce.commit(SingleUseCommitParams {
                                    mode: SingleUseCommitMode::DurableStoreCustody,
                                });
                            }
                            let output = decode_replay_for_fresh(
                                &replay.outcome_record,
                                &parts.rule_spec,
                                req.plan_params.effect_mode(),
                            )?;
                            Ok(StoreCoordinationOutcome::ReplayedOutput(Box::new(output)))
                        }
                        StageResumeDecision::ReclaimedInFlight(resumed) => {
                            if let Some(nonce) = parts.presence_authorization {
                                let _ = nonce.commit(SingleUseCommitParams {
                                    mode: SingleUseCommitMode::DurableStoreCustody,
                                });
                            }
                            Ok(StoreCoordinationOutcome::Granted(Box::new(
                                ActiveLeaseGrant {
                                    active_fencing_token: resumed.active_fencing_token,
                                    granted_at_unix_millis: resumed.granted_at_unix_millis,
                                    recorded_fingerprint: Some(
                                        resumed.recorded_fingerprint.composite_fingerprint(),
                                    ),
                                    recorded_deduplication: resumed.recorded_deduplication,
                                    rule_spec: parts.rule_spec,
                                    active_presence_form,
                                    is_reclaimed_lease: false,
                                },
                            )))
                        }
                    },
                    Ok(
                        IdempotencyStoreOutput::StageLeaseOrReplay(_)
                        | IdempotencyStoreOutput::StageLeaseRenewed(_)
                        | IdempotencyStoreOutput::StageOutcomeSettled(_)
                        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
                        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
                        | IdempotencyStoreOutput::LapsedRecordsListed(_)
                        | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
                    ) => Err(unexpected_store_output_err(parts.presence_authorization)),
                    Err(res_err) => {
                        map_store_error_for_standard(res_err, parts.presence_authorization)
                    }
                };
            }
            map_store_error_for_standard(store_err, parts.presence_authorization)
        }
    }
}
