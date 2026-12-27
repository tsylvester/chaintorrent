//! Key-only `ResumeStageByKey` and reclaimed-lease `RenewStageLease` coordination helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, StageIdempotencyKey,
};
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallStagePlanParams,
};
use firewall_port::error::{
    FirewallError, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
};
use firewall_port::port::FirewallPortReturn;
use firewall_port::reconcile::{FirewallSettledOutcomeSlot, FirewallSettledRecordDecodeParams};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, NamespacedExecutionStageKeyParams, NamespacedStageKey,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, IdempotencyStoreSlotKind,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, StageResumeDecision,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::error::{
    LinuxFirewallError, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallPostCustodyOsFailureKind,
    LinuxFirewallPostCustodyOsFailureParams, LinuxFirewallPreEffectOsFailureKind,
    LinuxFirewallPreEffectOsFailureParams,
};

use super::interface::{LinuxFirewallAdapter, lock_adapter_state};
use super::invoke_rules::{expected_store_outcome_form, wrap_store_error_to_firewall};
use super::invoke_store::{
    ActiveLeaseGrant, StoreCoordinationOutcome, map_store_error_for_standard,
    unexpected_store_output_error,
};

fn decode_replay_for_resume(
    adapter: &LinuxFirewallAdapter,
    outcome_record: &IdempotencyOutcomeRecord,
    plan_params: FirewallStagePlanParams,
) -> FirewallPortReturn {
    for principal_form in PrincipalIdFormDescriptor::ALL {
        let candidate_rule_form =
            plan_params.expected_rule_form(adapter.identifier(), principal_form);
        if !adapter
            .member_declaration()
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
    Err(
        LinuxFirewallError::from_post_custody_os_failure(LinuxFirewallPostCustodyOsFailureParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
            detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                backend: adapter.backend_kind(),
                operation: plan_params.operation_kind(),
                category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                os_errno: None,
                exit_status: None,
            }),
        })
        .into_firewall_error(),
    )
}

fn missing_staged_spec_error(
    adapter: &LinuxFirewallAdapter,
    operation: FirewallOperationKind,
) -> FirewallError {
    LinuxFirewallError::from_pre_effect_os_failure(LinuxFirewallPreEffectOsFailureParams {
        disposition: FirewallPreEffectDisposition::PreEffectFailure,
        failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
        detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
            backend: adapter.backend_kind(),
            operation,
            category: LinuxFirewallOsFailureCategory::RuleConflictOrNotFound,
            os_errno: None,
            exit_status: None,
        }),
        unconsumed_presence_nonce: None,
    })
    .into_firewall_error()
}

pub(super) struct StandardResumeInput<'a> {
    pub(super) adapter: &'a LinuxFirewallAdapter,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
}

pub(super) async fn coordinate_standard_resume(
    req: StandardResumeInput<'_>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    let operation = req.plan_params.operation_kind();
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: req.adapter.store_plan_params().namespace().clone(),
        execution_key: req.execution_key,
    });
    let remembered_presence = {
        let guard = lock_adapter_state(&req.adapter.shared_state);
        guard.staged_presence_forms.get(&ns_key).copied()
    };
    let mut candidate_forms = Vec::new();
    if let Some(form) = remembered_presence {
        candidate_forms.push(form);
    }
    for form in FirewallActivePresenceForm::ALL {
        if !candidate_forms.contains(&form)
            && req
                .adapter
                .member_declaration()
                .accepted_presence_forms()
                .contains(&form.into_slot_form())
        {
            candidate_forms.push(form);
        }
    }
    if candidate_forms.is_empty() {
        candidate_forms.push(FirewallActivePresenceForm::SingleUsePresenceNonce32);
    }
    let expected_outcome_form = expected_store_outcome_form();
    let mut last_err: Option<IdempotencyStoreError> = None;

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
                        let guard = lock_adapter_state(&req.adapter.shared_state);
                        guard.staged_specs.get(&ns_key).cloned()
                    };
                    let Some(rule_spec) = staged_spec else {
                        return Err(missing_staged_spec_error(req.adapter, operation));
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
            ) => return Err(unexpected_store_output_error(req.adapter, operation, None)),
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
                return map_store_error_for_standard(req.adapter, store_err, None);
            }
        }
    }
    match last_err {
        Some(err) => map_store_error_for_standard(req.adapter, err, None),
        None => Err(missing_staged_spec_error(req.adapter, operation)),
    }
}

pub(super) struct ReclaimedLeaseInput<'a> {
    pub(super) adapter: &'a LinuxFirewallAdapter,
    pub(super) operation: FirewallOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
}

pub(super) async fn coordinate_reclaimed_lease(
    req: ReclaimedLeaseInput<'_>,
) -> Result<ActiveLeaseGrant, FirewallError> {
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
    .map_err(|err| wrap_store_error_to_firewall(req.adapter, err, None))?;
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
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: req.adapter.store_plan_params().namespace().clone(),
        execution_key: req.execution_key,
    });
    let (staged_spec, presence_form) = {
        let guard = lock_adapter_state(&req.adapter.shared_state);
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
        return Err(missing_staged_spec_error(req.adapter, req.operation));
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
