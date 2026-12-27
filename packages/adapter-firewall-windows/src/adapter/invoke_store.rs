//! Fresh `AcquireStageLease` (+ `RecordAlreadySettled` fallback) coordination and store-error lifting helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, SettlementOutcomeNarrowing,
    StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPresenceNonce, FirewallRuleSpec, FirewallStageEffectMode, FirewallStagePlanParams,
};
use firewall_port::error::{
    FirewallDisposition, FirewallError, FirewallPostCustodyDisposition,
    FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams,
    FirewallReplayedFailureParams,
};
use firewall_port::port::{
    FirewallInput, FirewallOutput, FirewallOutputVerifyParams, FirewallPortReturn,
};
use firewall_port::reconcile::{FirewallSettledOutcomeSlot, FirewallSettledRecordDecodeParams};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, InputFingerprintSlot, NamespacedExecutionStageKeyParams,
    NamespacedStageKey, ServiceDeduplicationIdentity, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, StageLeaseAcquisitionDecision,
    StageResumeDecision,
};

use crate::error::{
    WindowsFirewallDeclarationFailureParams, WindowsFirewallError, WindowsFirewallFailureKind,
    WindowsFirewallIdempotencyStoreFailureParams, WindowsFirewallPostCustodyLocalParams,
    WindowsFirewallPreEffectLocalParams, WindowsFirewallStoreOnlyFailureParams,
};

use super::interface::{WindowsFirewallAdapter, lock_adapter_state};
use super::invoke_settle::{PrepErr, build_store_acquisition_inputs, expected_store_outcome_form};
use super::rules::build_local_detail;
use super::telemetry::{call_store_instrumented, emit_lease_boundary_if_applicable};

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

pub(super) fn wrap_store_error_to_firewall(
    adapter: &WindowsFirewallAdapter,
    operation: FirewallOperationKind,
    store_err: IdempotencyStoreError,
    unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
) -> FirewallError {
    let lease_duration = adapter
        .store_plan_params
        .timing_policy()
        .lease_duration_millis();
    emit_lease_boundary_if_applicable(&store_err, lease_duration, operation);
    let split = store_err.split_unconsumed_single_use_inputs();
    let clean_err = split.error_without_inputs;
    match unconsumed_presence_nonce {
        Some(nonce) if clean_err.disposition().permits_single_use_recovery() => {
            match WindowsFirewallError::try_from_idempotency_store_error(
                WindowsFirewallIdempotencyStoreFailureParams {
                    error: clean_err,
                    unconsumed_presence_nonce: Some(nonce),
                },
            ) {
                Ok(win_err) => win_err.into_firewall_error(),
                Err(_) => WindowsFirewallError::from_pre_effect_local(
                    WindowsFirewallPreEffectLocalParams {
                        disposition: FirewallPreEffectDisposition::PreEffectFailure,
                        detail: build_local_detail(
                            WindowsFirewallFailureKind::RuleStateDriftObserved,
                            operation,
                            None,
                        ),
                        unconsumed_presence_nonce: None,
                    },
                )
                .into_firewall_error(),
            }
        }
        Some(nonce) => {
            let _ = nonce.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            });
            WindowsFirewallError::from_idempotency_store_without_presence(
                WindowsFirewallStoreOnlyFailureParams { error: clean_err },
            )
            .into_firewall_error()
        }
        None => WindowsFirewallError::from_idempotency_store_without_presence(
            WindowsFirewallStoreOnlyFailureParams { error: clean_err },
        )
        .into_firewall_error(),
    }
}

fn map_replayed_failure(store_err: &IdempotencyStoreError) -> Option<FirewallError> {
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
    adapter: &WindowsFirewallAdapter,
    operation: FirewallOperationKind,
    store_err: IdempotencyStoreError,
    nonce: Option<FirewallPresenceNonce>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    if let Some(replayed_err) = map_replayed_failure(&store_err) {
        if let Some(n) = nonce {
            let _ = n.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            });
        }
        return Err(replayed_err);
    }
    let lease_duration = adapter
        .store_plan_params
        .timing_policy()
        .lease_duration_millis();
    match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
            emit_lease_boundary_if_applicable(&store_err, lease_duration, operation);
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
        | None => Err(wrap_store_error_to_firewall(
            adapter, operation, store_err, nonce,
        )),
    }
}

fn decode_replay_for_fresh(
    operation: FirewallOperationKind,
    outcome_record: &IdempotencyOutcomeRecord,
    rule_spec: &FirewallRuleSpec,
    effect_mode: FirewallStageEffectMode,
) -> FirewallPortReturn {
    let drift = || {
        WindowsFirewallError::from_post_custody_local(WindowsFirewallPostCustodyLocalParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            detail: build_local_detail(
                WindowsFirewallFailureKind::RuleStateDriftObserved,
                operation,
                Some(rule_spec.rule_label().clone()),
            ),
        })
        .into_firewall_error()
    };
    let expected_output_form =
        FirewallOutputFormDescriptor::derive_from_rule_form(rule_spec.rule_form(), effect_mode)
            .map_err(|_| drift())?;
    let output =
        FirewallSettledOutcomeSlot::decode_outcome_record(FirewallSettledRecordDecodeParams {
            outcome_record,
            expected_output_form,
        })
        .map_err(|_| drift())?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec,
            effect_mode,
        })
        .map_err(|_| drift())?;
    Ok(output)
}

pub(super) struct StandardFreshInput<'a> {
    pub(super) adapter: &'a WindowsFirewallAdapter,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) input: FirewallInput,
}

pub(super) async fn coordinate_standard_fresh(
    req: StandardFreshInput<'_>,
) -> Result<StoreCoordinationOutcome, FirewallError> {
    let operation = req.plan_params.operation_kind();
    let prepared = match build_store_acquisition_inputs(req.adapter, &req.input, &req.execution_key)
    {
        Ok(p) => p,
        Err(prep_err) => {
            let label = req.input.rule_spec().rule_label().clone();
            let nonce = req.input.into_unconsumed_presence_nonce();
            let win_err = match prep_err {
                PrepErr::Decl(error) => WindowsFirewallError::from_declaration_error(
                    WindowsFirewallDeclarationFailureParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        error,
                        unconsumed_presence_nonce: nonce,
                    },
                ),
                PrepErr::Envelope => WindowsFirewallError::from_pre_effect_local(
                    WindowsFirewallPreEffectLocalParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        detail: build_local_detail(
                            WindowsFirewallFailureKind::RuleEnvelopeViolation,
                            operation,
                            Some(label),
                        ),
                        unconsumed_presence_nonce: nonce,
                    },
                ),
            };
            return Err(win_err.into_firewall_error());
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
            .map(InputFingerprintSlot::slot_form)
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
    let acq_result = call_store_instrumented(
        &req.adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: req.adapter.store_identifier,
            plan_params: req.adapter.store_plan_params.clone(),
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
                    operation,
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
                let ns_key =
                    NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
                        namespace: req.adapter.store_plan_params.namespace().clone(),
                        execution_key: req.execution_key,
                    });
                {
                    let mut guard = lock_adapter_state(&req.adapter.state);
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
        Ok(_) => Err(WindowsFirewallError::from_pre_effect_local(
            WindowsFirewallPreEffectLocalParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                detail: build_local_detail(
                    WindowsFirewallFailureKind::RuleStateDriftObserved,
                    operation,
                    Some(parts.rule_spec.rule_label().clone()),
                ),
                unconsumed_presence_nonce: parts.presence_authorization,
            },
        )
        .into_firewall_error()),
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
                let res_out = call_store_instrumented(
                    &req.adapter.idempotency_store,
                    IdempotencyStoreCallParams {
                        identifier: req.adapter.store_identifier,
                        plan_params: req.adapter.store_plan_params.clone(),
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
                                operation,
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
                    Ok(_) => Err(WindowsFirewallError::from_pre_effect_local(
                        WindowsFirewallPreEffectLocalParams {
                            disposition: FirewallPreEffectDisposition::PreEffectFailure,
                            detail: build_local_detail(
                                WindowsFirewallFailureKind::RuleStateDriftObserved,
                                operation,
                                Some(parts.rule_spec.rule_label().clone()),
                            ),
                            unconsumed_presence_nonce: parts.presence_authorization,
                        },
                    )
                    .into_firewall_error()),
                    Err(res_err) => map_store_error_for_standard(
                        req.adapter,
                        operation,
                        res_err,
                        parts.presence_authorization,
                    ),
                };
            }
            map_store_error_for_standard(
                req.adapter,
                operation,
                store_err,
                parts.presence_authorization,
            )
        }
    }
}
