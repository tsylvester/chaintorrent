//! Monotonic fencing, key-payload mismatch, and superseded-token rejection check for [`super::run_firewall_port_contract`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};

use crate::call::{FirewallCallParams, FirewallCallPayload, invoke_firewall};
use crate::declaration::{FirewallFinalityMode, FirewallOperationKind, FirewallStageEffectMode};
use crate::error::{FirewallDisposition, FirewallRefusalDetail};
use crate::port::{
    FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallInput, FirewallInputParts,
    FirewallInvocationEnvelope, FirewallPortLeaseContext, FirewallPortParams,
    FirewallPortParamsConstructorParams, FirewallPortPayload,
};
use crate::reconcile::{ReconcileFirewallParams, ReconcileFirewallPayload, reconcile_firewall};

use super::contract_helpers::{
    advance_clock, check_failed, make_call_deps, make_key, make_nonce, make_plan_and_spec,
    make_reconcile_deps, prepare_subject, select_template,
};
use super::interface::{
    FirewallPortContractCheck, FirewallPortContractDeps, FirewallPortContractError,
    FirewallPortContractParams, FirewallSubstituteState, FirewallUnexpectedReconcileErrorDetail,
};
use super::interface_identifiers_and_errors::InternalPortContractUnitReturn;

pub(super) async fn check_monotonic_fencing_and_superseded_rejection(
    deps: &FirewallPortContractDeps,
    params: FirewallPortContractParams,
) -> InternalPortContractUnitReturn {
    let check = FirewallPortContractCheck::MonotonicFencingKeyMismatchAndSupersededRejection;
    let subject = prepare_subject(
        deps,
        check,
        FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation,
        params.initial_unix_millis,
    )
    .await?;
    let decl = subject.registered_member.declaration().clone();
    let tmpl = select_template(check, &decl, false)?;
    let fault_deps = make_call_deps(check, subject.registered_member.clone())?;
    let rec_deps = make_reconcile_deps(check, &subject)?;
    let (apply_plan, spec_a) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        "contract.fence.a",
    )?;
    let (_, spec_b) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        "contract.fence.b",
    )?;
    let key_1 = make_key(
        check,
        IdempotencyScopeKind::StageExecution,
        0x41,
        params.initial_unix_millis,
    )?;
    let run_key = make_key(
        check,
        IdempotencyScopeKind::SagaRun,
        0x40,
        params.initial_unix_millis,
    )?;

    let crash_res = invoke_firewall(
        &fault_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key_1,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_a.clone(),
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x41)?),
                },
            )),
        },
    )
    .await;
    if !matches!(crash_res, Err(ref e) if e.disposition() == FirewallDisposition::AmbiguousInFlightFailure)
    {
        return Err(check_failed(
            check,
            "CrashAfterLeaseBeforeHostMutation did not return AmbiguousInFlightFailure",
        ));
    }

    let live_res = invoke_firewall(
        &fault_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key_1,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_a.clone(),
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x41)?),
                },
            )),
        },
    )
    .await;
    let Err(live_err) = live_res else {
        return Err(check_failed(check, "live lease conflict did not fail"));
    };
    if live_err.refusal_detail() != Some(&FirewallRefusalDetail::LiveLeaseConflict)
        || live_err.into_unconsumed_presence_nonce().is_none()
    {
        return Err(check_failed(
            check,
            "live lease conflict missing detail or recovered nonce",
        ));
    }

    let mismatch_res = invoke_firewall(
        &fault_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key_1,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_b.clone(),
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x42)?),
                },
            )),
        },
    )
    .await;
    let Err(mismatch_err) = mismatch_res else {
        return Err(check_failed(check, "key payload mismatch did not fail"));
    };
    if mismatch_err.refusal_detail() != Some(&FirewallRefusalDetail::KeyPayloadMismatch)
        || mismatch_err.into_unconsumed_presence_nonce().is_none()
    {
        return Err(check_failed(
            check,
            "key payload mismatch missing detail or recovered nonce",
        ));
    }

    let lease_ms = subject
        .store_plan_params
        .timing_policy()
        .lease_duration_millis();
    let after_lapse = advance_clock(&subject, check, lease_ms.saturating_add(1))?;

    let reclaimed_res = reconcile_firewall(
        &rec_deps,
        ReconcileFirewallParams {
            firewall_identifier: decl.identifier(),
            firewall_plan_params: apply_plan,
            store_identifier: subject.store_identifier,
            store_plan_params: subject.store_plan_params.clone(),
        },
        ReconcileFirewallPayload {
            run_key,
            stage_key: key_1,
            call_started_at_unix_millis: after_lapse,
            rule_spec: spec_a,
            custodied_presence_form: tmpl.active_presence,
            expected_fingerprint: None,
            fingerprint_context: Some(subject.fingerprint_context.clone()),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedReconcileError(Box::new(
            FirewallUnexpectedReconcileErrorDetail {
                check,
                diagnostic: "reconciliation after lease lapse failed".to_owned(),
                source,
            },
        ))
    })?;
    if reclaimed_res.resolution.authoritative_fencing_token() <= FencingToken::initial() {
        return Err(check_failed(
            check,
            "reclaimed fencing token did not strictly advance",
        ));
    }

    let key_2 = make_key(
        check,
        IdempotencyScopeKind::StageExecution,
        0x42,
        after_lapse,
    )?;
    let _ = invoke_firewall(
        &fault_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key_2,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: spec_b,
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x42)?),
                },
            )),
        },
    )
    .await;
    let after_lapse_2 = advance_clock(&subject, check, lease_ms.saturating_add(1))?;
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
                    slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                        MultiUseOutputCustodyMode::PublicCanonical,
                    ),
                },
            ),
        });
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: key_2.scope_kind(),
        custodied_input_slots: vec![SingleUseCustodySlotForm::RawWrapper(
            tmpl.active_presence.single_use_form_descriptor(),
        )],
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let resume_input_form = resume_slots.to_input_form();
    let store_res = call_idempotency_store(
        &subject.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: subject.store_identifier,
            plan_params: subject.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: after_lapse_2,
            },
            operation_slots: resume_slots,
            store_payload: IdempotencyStorePayload {
                input_form: resume_input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: key_2,
                    expected_fingerprint: None,
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await;
    let superseded_token = match store_res {
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision {
            StageResumeDecision::ReclaimedInFlight(resumed) => resumed.previous_lapsed_token,
            StageResumeDecision::SettledReplay(_) => {
                return Err(check_failed(check, "expected unsettled in-flight stage"));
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
        )
        | Err(_) => {
            return Err(check_failed(
                check,
                "failed to reclaim stage for superseded-token test",
            ));
        }
    };
    let reclaimed_params = FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
        plan_params: apply_plan,
        lease_context: FirewallPortLeaseContext::ReclaimedLease {
            fencing_token: superseded_token,
        },
    })
    .map_err(|err| check_failed(check, format!("failed to build reclaimed params: {err}")))?;
    let superseded_res = subject
        .recovery_member
        .port_ref()
        .invoke(
            reclaimed_params,
            FirewallPortPayload {
                idempotency_key: key_2,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
    if !matches!(superseded_res, Err(ref e) if e.disposition() == FirewallDisposition::ValueRefusal)
    {
        return Err(check_failed(
            check,
            "superseded fencing token was not rejected",
        ));
    }

    Ok(5)
}
