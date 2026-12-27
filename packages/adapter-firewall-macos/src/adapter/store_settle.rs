//! Reclaimed-lease renewal, durable settlement (`SettleStageOutcome`), and single-use `FirewallPresenceNonce` custody recovery helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallFinalityMode, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
    FirewallRuleAppliedStatus, FirewallRuleSpec, FirewallStagePlanParams,
};
use firewall_port::error::{FirewallError, FirewallPreEffectDisposition};
use firewall_port::port::{FirewallOutput, FirewallPortReturn};
use firewall_port::reconcile::{
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, FirewallObservedFactEncodeParams,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParams,
    FirewallSettledRecordDecodeParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, NamespacedExecutionStageKeyParams, NamespacedStageKey,
    ObservedSettlementOutcomeFormParams, ServiceDeduplicationIdentity, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreRefusalDetail, IdempotencyStoreSlotKind, RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, SettleStageOutcomeRequest, StageOutcomeSettledResponse,
    StageResumeDecision,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::error::{
    MacosFirewallBackendSurface, MacosFirewallError, MacosFirewallLocalCause,
    MacosFirewallPreEffectFaultParams,
};

use super::identifiers::lock_state;
use super::interface::MacosFirewallAdapter;
use super::store_coord::{
    ActiveLeaseGrant, StoreCoordinationOutcome, expected_store_outcome_form, lift_store_error,
    map_store_error_for_standard, outcome_slot_declaration, post_custody_codec_error,
};

fn decode_replay_for_resume(
    adapter: &MacosFirewallAdapter,
    outcome_record: &IdempotencyOutcomeRecord,
    plan_params: FirewallStagePlanParams,
) -> FirewallPortReturn {
    for principal_form in PrincipalIdFormDescriptor::ALL {
        let candidate_rule_form =
            plan_params.expected_rule_form(adapter.declaration.identifier(), principal_form);
        if !adapter
            .declaration
            .accepted_rule_forms()
            .contains(&candidate_rule_form)
        {
            continue;
        }
        let Ok(expected_output_form) = FirewallOutputFormDescriptor::derive_from_rule_form(
            candidate_rule_form,
            plan_params.effect_mode(),
        ) else {
            continue;
        };
        if let Ok(output) =
            FirewallSettledOutcomeSlot::decode_outcome_record(FirewallSettledRecordDecodeParams {
                outcome_record,
                expected_output_form,
            })
        {
            return Ok(output);
        }
    }
    Err(post_custody_codec_error(plan_params.operation_kind()))
}

pub(super) struct StandardResumeRequest<'a> {
    pub(super) adapter: &'a MacosFirewallAdapter,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
}

pub(super) async fn coordinate_standard_resume(
    req: StandardResumeRequest<'_>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: req.adapter.store_plan_params().namespace().clone(),
        execution_key: req.execution_key,
    });
    let remembered = {
        let guard = lock_state(&req.adapter.shared_state);
        guard.staged_presence_forms.get(&ns_key).copied()
    };
    let mut candidate_forms = Vec::new();
    if let Some(form) = remembered {
        candidate_forms.push(form);
    }
    for form in FirewallActivePresenceForm::ALL {
        if !candidate_forms.contains(&form)
            && req
                .adapter
                .declaration
                .accepted_presence_forms()
                .contains(&form.into_slot_form())
        {
            candidate_forms.push(form);
        }
    }
    let expected_outcome_form = expected_store_outcome_form();
    let mut last_err = None;
    let operation = req.plan_params.operation_kind();

    for active_form in candidate_forms {
        let custody_form =
            SingleUseCustodySlotForm::RawWrapper(active_form.single_use_form_descriptor());
        let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: req.stage_key.scope_kind(),
            custodied_input_slots: vec![custody_form],
            expected_outcome_form: expected_outcome_form.clone(),
        };
        let resume_input_form = resume_slots.to_input_form();
        let res_out = call_idempotency_store(
            req.adapter.idempotency_store(),
            IdempotencyStoreCallParams {
                identifier: req.adapter.store_identifier(),
                plan_params: req.adapter.store_plan_params().clone(),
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
                            expected_fingerprint: None,
                            expected_outcome_form: Some(expected_outcome_form.clone()),
                        },
                    )),
                },
            },
        )
        .await;
        match res_out {
            Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision {
                StageResumeDecision::SettledReplay(replay) => {
                    let output = decode_replay_for_resume(
                        req.adapter,
                        &replay.outcome_record,
                        req.plan_params,
                    )?;
                    return Ok(StoreCoordinationOutcome::ReplayedOutput(Box::new(output)));
                }
                StageResumeDecision::ReclaimedInFlight(resumed) => {
                    let staged_spec = {
                        let guard = lock_state(&req.adapter.shared_state);
                        guard.staged_specs.get(&ns_key).cloned()
                    };
                    let Some(rule_spec) = staged_spec else {
                        return Err(MacosFirewallError::from_pre_effect_macos_fault(
                            MacosFirewallPreEffectFaultParams {
                                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                                cause: MacosFirewallLocalCause::RuleConflict {
                                    operation,
                                    surface: MacosFirewallBackendSurface::IdempotencyCustody,
                                },
                                unconsumed_presence_nonce: None,
                            },
                        )
                        .into_firewall_error());
                    };
                    return Ok(StoreCoordinationOutcome::Granted(Box::new(
                        ActiveLeaseGrant {
                            active_fencing_token: resumed.active_fencing_token,
                            granted_at_unix_millis: resumed.granted_at_unix_millis,
                            recorded_fingerprint: Some(
                                resumed.recorded_fingerprint.composite_fingerprint(),
                            ),
                            recorded_deduplication: resumed.recorded_deduplication,
                            rule_spec,
                            active_presence_form: active_form,
                            is_reclaimed_lease: false,
                        },
                    )));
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
            ) => return Err(post_custody_codec_error(operation)),
            Err(store_err) => {
                let custody_slot_mismatch = matches!(
                    store_err.refusal_detail(),
                    Some(IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx))
                        if ctx.rejected_slot() == IdempotencyStoreSlotKind::SingleUseCustodyBatch
                );
                if custody_slot_mismatch {
                    last_err = Some(store_err);
                    continue;
                }
                return map_store_error_for_standard(store_err, None);
            }
        }
    }
    match last_err {
        Some(err) => map_store_error_for_standard(err, None),
        None => Err(MacosFirewallError::from_pre_effect_macos_fault(
            MacosFirewallPreEffectFaultParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                cause: MacosFirewallLocalCause::RuleConflict {
                    operation,
                    surface: MacosFirewallBackendSurface::IdempotencyCustody,
                },
                unconsumed_presence_nonce: None,
            },
        )
        .into_firewall_error()),
    }
}

pub(super) struct ReclaimedLeaseRequest<'a> {
    pub(super) adapter: &'a MacosFirewallAdapter,
    pub(super) operation: FirewallOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
}

pub(super) async fn coordinate_reclaimed_lease(
    req: ReclaimedLeaseRequest<'_>,
) -> Result<ActiveLeaseGrant, FirewallError> {
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: req.adapter.store_plan_params().namespace().clone(),
        execution_key: req.execution_key,
    });
    let (staged_spec, presence_form) = {
        let guard = lock_state(&req.adapter.shared_state);
        (
            guard.staged_specs.get(&ns_key).cloned(),
            guard
                .staged_presence_forms
                .get(&ns_key)
                .copied()
                .unwrap_or(FirewallActivePresenceForm::SingleUsePresenceNonce32),
        )
    };
    let Some(rule_spec) = staged_spec else {
        return Err(MacosFirewallError::from_pre_effect_macos_fault(
            MacosFirewallPreEffectFaultParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                cause: MacosFirewallLocalCause::RuleConflict {
                    operation: req.operation,
                    surface: MacosFirewallBackendSurface::IdempotencyCustody,
                },
                unconsumed_presence_nonce: None,
            },
        )
        .into_firewall_error());
    };
    let renew_slots = IdempotencyStoreOperationSlotForms::RenewStageLease {
        scope_kind: req.stage_key.scope_kind(),
    };
    let renew_input_form = renew_slots.to_input_form();
    let renew_out = call_idempotency_store(
        req.adapter.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: req.adapter.store_identifier(),
            plan_params: req.adapter.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: req.stage_key,
                call_started_at_unix_millis: req.call_started_at_unix_millis,
            },
            operation_slots: renew_slots,
            store_payload: IdempotencyStorePayload {
                input_form: renew_input_form,
                input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
                    stage_key: req.stage_key,
                    fencing_token: req.fencing_token,
                }),
            },
        },
    )
    .await
    .map_err(|err| lift_store_error(err, None))?;
    let granted_at_unix_millis = match renew_out {
        IdempotencyStoreOutput::StageLeaseRenewed(renewed) => renewed.renewed_at_unix_millis,
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => req.call_started_at_unix_millis,
    };
    Ok(ActiveLeaseGrant {
        active_fencing_token: req.fencing_token,
        granted_at_unix_millis,
        recorded_fingerprint: None,
        recorded_deduplication: None,
        rule_spec,
        active_presence_form: presence_form,
        is_reclaimed_lease: true,
    })
}

pub(super) struct SettleObservedRequest<'a> {
    pub(super) adapter: &'a MacosFirewallAdapter,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) planned_operation: FirewallOperationKind,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) observed_status: FirewallRuleAppliedStatus,
    pub(super) rule_spec: &'a FirewallRuleSpec,
    pub(super) fact_kind: ObservedSettlementFactKind,
}

pub(super) async fn settle_observed_in_store(
    req: SettleObservedRequest<'_>,
) -> Result<Box<StageOutcomeSettledResponse>, FirewallError> {
    let op = req.planned_operation;
    let observed_fact_bytes =
        FirewallSettledOutcomeSlot::encode_observed_fact(FirewallObservedFactEncodeParams {
            planned_operation: op,
            finality_mode: req.finality_mode,
            observed_status: req.observed_status,
            port_range: req.rule_spec.port_range(),
            rule_label: req.rule_spec.rule_label().clone(),
        })
        .map_err(|_| post_custody_codec_error(op))?;
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: req.fact_kind,
        observed_at_unix_millis: req.settled_at_unix_millis,
        observed_fact_bytes,
    })
    .map_err(|_| post_custody_codec_error(op))?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: req.fencing_token,
        settled_at_unix_millis: req.settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(|_| post_custody_codec_error(op))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: req.adapter.store_plan_params().namespace().clone(),
            stage_key: req.stage_key,
            input_fingerprint: req.recorded_fingerprint,
            deduplication_identity: req.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|_| post_custody_codec_error(op))?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(req.fact_kind),
        },
    );
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: req.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(req.fact_kind),
    };
    let input_form = op_slots.to_input_form();
    let store_out = call_idempotency_store(
        req.adapter.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: req.adapter.store_identifier(),
            plan_params: req.adapter.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: req.stage_key,
                call_started_at_unix_millis: req.call_started_at_unix_millis,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: req.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| lift_store_error(err, None))?;
    match store_out {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(post_custody_codec_error(op)),
    }
}

pub(super) struct SettleOutputRequest<'a> {
    pub(super) adapter: &'a MacosFirewallAdapter,
    pub(super) operation: FirewallOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) output: FirewallOutput,
}

pub(super) async fn settle_output_in_store(
    req: SettleOutputRequest<'_>,
) -> Result<(), FirewallError> {
    let op = req.operation;
    let encoded =
        FirewallSettledOutcomeSlot::try_new(FirewallSettledOutcomeSlotConstructorParams {
            output: req.output,
        })
        .map_err(|_| post_custody_codec_error(op))?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: req.fencing_token,
        settled_at_unix_millis: req.settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![encoded.into_slot()],
        },
    })
    .map_err(|_| post_custody_codec_error(op))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: req.adapter.store_plan_params().namespace().clone(),
            stage_key: req.stage_key,
            input_fingerprint: req.recorded_fingerprint,
            deduplication_identity: req.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![outcome_slot_declaration()],
        })
        .map_err(|_| post_custody_codec_error(op))?;
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: req.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected_store_outcome_form(),
        observed_fact_kind: None,
    };
    let input_form = op_slots.to_input_form();
    let _ = call_idempotency_store(
        req.adapter.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: req.adapter.store_identifier(),
            plan_params: req.adapter.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: req.stage_key,
                call_started_at_unix_millis: req.call_started_at_unix_millis,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: req.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| lift_store_error(err, None))?;
    Ok(())
}

pub(super) fn rehydrate_released_nonce(
    released: RecoveredSingleUseInputs,
    active_form: FirewallActivePresenceForm,
) -> Option<FirewallPresenceNonce> {
    let mut raw_wrappers = released.raw_wrappers;
    if raw_wrappers.len() != 1 {
        return None;
    }
    let raw_slot = raw_wrappers.remove(0);
    if raw_slot.slot_index != FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX {
        return None;
    }
    let nonce_bytes = raw_slot.wrapper.expose_for_custody().ok()?.to_vec();
    let _ = raw_slot
        .wrapper
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .ok()?;
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: active_form.into_slot_form(),
        nonce_bytes,
    })
    .ok()
}
