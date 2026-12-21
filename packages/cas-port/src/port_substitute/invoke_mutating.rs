//! Mutating stage-key fencing, live-lease reclamation, post-custody fault simulation, and settlement dispatch for [`super::CasPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, FencingTokenComparison, InputFingerprint,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams,
};

use crate::declaration::CasInputSlotName;
use crate::error::{
    CasDisposition, CasError, CasIrreversibleOperationTarget, CasLiveLeaseRefusalErrorParams,
    CasPostCustodyDisposition, CasPostCustodyMemberErrorParams, CasPreEffectDisposition,
    CasPreEffectMemberErrorParams, CasPreEffectRefusalErrorParams, CasTicketEligibleRefusalDetail,
    CasTicketlessIrreversibleErrorParams, CasTicketlessIrreversibleRefusalDetail,
};
use crate::port::{CasCallPayload, CasInvocationEnvelope, CasOutput, CasPortParams};

use super::interface::{CasPortSubstitute, CasSubstituteMemberError, CasSubstituteState};
use super::interface_substitute::{
    CasStageKeyRecord, CasSubstituteInnerState, InFlightCasStageRecord, SettledCasOutcome,
    SettledCasStageRecord,
};
use super::invoke_intake::emit_setting_event;
use super::invoke_operations::execute_mutating_settlement;
use super::invoke_precheck::{
    PreCheckDecision, allocate_fencing_token, commit_ticket_to_durable_custody,
    observed_fact_for_operation, precheck_mutating_domain, stamp_output_fencing_token,
    update_high_water_token,
};
use super::invoke_storage::QuotaPlanFailure;

pub(super) fn execute_mutating(
    substitute: &CasPortSubstitute,
    state: &mut CasSubstituteInnerState,
    params: CasPortParams,
    payload: CasCallPayload,
    exec_key: ExecutionStageIdempotencyKey,
    target_op: CasIrreversibleOperationTarget,
    fresh_fingerprint: Option<InputFingerprint>,
) -> Result<CasOutput, Box<CasError>> {
    let member = substitute.declaration.identifier();
    let operation = params.plan_params.operation;
    let recovery_token = payload.recovery_fencing_token;

    if let Some(existing_record) = state.stage_keys.get_mut(&exec_key) {
        match existing_record {
            CasStageKeyRecord::Settled(settled) => {
                if let Some(presented) = recovery_token
                    && presented.compare_to_grant(settled.settled_fencing_token)
                        == FencingTokenComparison::Superseded
                {
                    return Err(Box::new(CasError::from_pre_effect_member(
                        CasPreEffectMemberErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member,
                            source: Box::new(
                                CasSubstituteMemberError::SupersededRecoveryFencingToken {
                                    presented,
                                    current_grant: settled.settled_fencing_token,
                                },
                            ),
                            unconsumed_single_use_ticket: payload
                                .into_unconsumed_single_use_ticket(),
                        },
                    )));
                }
                if let Some(fresh_input) = payload.envelope.as_fresh() {
                    let mismatch = fresh_fingerprint != Some(settled.input_fingerprint)
                        || fresh_input.single_use_ticket.is_some();
                    if mismatch {
                        return Err(Box::new(CasError::from_pre_effect_refusal(
                            CasPreEffectRefusalErrorParams {
                                disposition: CasPreEffectDisposition::ValueRefusal,
                                operation,
                                member: Some(member),
                                detail: CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
                                unconsumed_single_use_ticket: payload
                                    .into_unconsumed_single_use_ticket(),
                            },
                        )));
                    }
                }
                let mut adopted_token: Option<FencingToken> = None;
                if let Some(presented) = recovery_token
                    && presented.compare_to_grant(settled.settled_fencing_token)
                        == FencingTokenComparison::AheadOfGrant
                {
                    settled.settled_fencing_token = presented;
                    if let SettledCasOutcome::CommittedOutput(out) = &mut settled.outcome {
                        stamp_output_fencing_token(out, presented);
                    }
                    adopted_token = Some(presented);
                }
                let replay_result = match &settled.outcome {
                    SettledCasOutcome::CommittedOutput(out) => Ok((**out).clone()),
                    SettledCasOutcome::ObservedFailure(outcome) => {
                        Err(Box::new(CasError::from_ticketless_irreversible_refusal(
                            CasTicketlessIrreversibleErrorParams {
                                disposition: CasDisposition::ValueRefusal,
                                operation: target_op,
                                member: Some(member),
                                detail: CasTicketlessIrreversibleRefusalDetail::ReplayedFailure {
                                    outcome: (**outcome).clone(),
                                },
                            },
                        )))
                    }
                };
                if let Some(tok) = adopted_token {
                    update_high_water_token(state, tok);
                }
                return replay_result;
            }
            CasStageKeyRecord::InFlight(in_flight) => {
                if let Some(presented) = recovery_token
                    && presented.compare_to_grant(in_flight.active_fencing_token)
                        == FencingTokenComparison::Superseded
                {
                    return Err(Box::new(CasError::from_pre_effect_member(
                        CasPreEffectMemberErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member,
                            source: Box::new(
                                CasSubstituteMemberError::SupersededRecoveryFencingToken {
                                    presented,
                                    current_grant: in_flight.active_fencing_token,
                                },
                            ),
                            unconsumed_single_use_ticket: payload
                                .into_unconsumed_single_use_ticket(),
                        },
                    )));
                }
                if let Some(fresh_input) = payload.envelope.as_fresh() {
                    let mismatch = fresh_fingerprint != Some(in_flight.input_fingerprint)
                        || fresh_input.single_use_ticket.is_some();
                    if mismatch {
                        return Err(Box::new(CasError::from_pre_effect_refusal(
                            CasPreEffectRefusalErrorParams {
                                disposition: CasPreEffectDisposition::ValueRefusal,
                                operation,
                                member: Some(member),
                                detail: CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
                                unconsumed_single_use_ticket: payload
                                    .into_unconsumed_single_use_ticket(),
                            },
                        )));
                    }
                }
                let lease_lapsed =
                    state.current_unix_millis >= in_flight.lease_expires_at_unix_millis;
                let supersedes = recovery_token.is_some_and(|presented| {
                    presented.compare_to_grant(in_flight.active_fencing_token)
                        == FencingTokenComparison::AheadOfGrant
                });
                if !lease_lapsed && !supersedes {
                    return Err(Box::new(CasError::from_live_lease_refusal(
                        CasLiveLeaseRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation: target_op,
                            member: Some(member),
                            unconsumed_single_use_ticket: payload
                                .into_unconsumed_single_use_ticket(),
                        },
                    )));
                }
                if lease_lapsed {
                    emit_setting_event("lease_duration_millis", "lapsed_in_flight_reclaimed");
                }
            }
        }
    }

    let (exec_plan, exec_op_input, exec_fingerprint, fresh_ticket) = match state
        .stage_keys
        .get(&exec_key)
    {
        Some(CasStageKeyRecord::InFlight(in_flight)) => (
            in_flight.plan_params,
            in_flight.operation_input.clone(),
            in_flight.input_fingerprint,
            payload.into_unconsumed_single_use_ticket(),
        ),
        Some(CasStageKeyRecord::Settled(_)) => {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation,
                    member,
                    source: Box::new(CasSubstituteMemberError::AdapterPolicyRejected { operation }),
                    unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
                },
            )));
        }
        None => match payload.envelope {
            CasInvocationEnvelope::ResumeByKey => {
                return Err(Box::new(CasError::from_ticketless_irreversible_refusal(
                    CasTicketlessIrreversibleErrorParams {
                        disposition: CasDisposition::ValueRefusal,
                        operation: target_op,
                        member: Some(member),
                        detail: CasTicketlessIrreversibleRefusalDetail::UnknownResumeKey {
                            idempotency_key: exec_key,
                        },
                    },
                )));
            }
            CasInvocationEnvelope::Fresh(fresh_box) => {
                let fresh = *fresh_box;
                let Some(fp) = fresh_fingerprint else {
                    return Err(Box::new(CasError::from_pre_effect_refusal(
                        CasPreEffectRefusalErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            member: Some(member),
                            detail: CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                                expected_slot: CasInputSlotName::TargetRoot,
                            },
                            unconsumed_single_use_ticket: fresh.single_use_ticket,
                        },
                    )));
                };
                (
                    params.plan_params,
                    fresh.operation_input,
                    fp,
                    fresh.single_use_ticket,
                )
            }
        },
    };

    let eviction_prefix = match precheck_mutating_domain(
        state,
        substitute.declaration.max_tarball_byte_length(),
        exec_plan,
        &exec_op_input,
    ) {
        Ok(PreCheckDecision::Evict(roots)) => roots,
        Ok(PreCheckDecision::NoEviction) => Vec::new(),
        Err(QuotaPlanFailure::Refusal(detail)) => {
            return Err(Box::new(CasError::from_pre_effect_refusal(
                CasPreEffectRefusalErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation,
                    member: Some(member),
                    detail: *detail,
                    unconsumed_single_use_ticket: fresh_ticket,
                },
            )));
        }
        Err(QuotaPlanFailure::Overflow(member_err)) => {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation,
                    member,
                    source: Box::new(member_err),
                    unconsumed_single_use_ticket: fresh_ticket,
                },
            )));
        }
    };

    let granted_token = match allocate_fencing_token(state, recovery_token) {
        Ok(tok) => tok,
        Err(member_err) => {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation,
                    member,
                    source: Box::new(member_err),
                    unconsumed_single_use_ticket: fresh_ticket,
                },
            )));
        }
    };

    if state.active_state == CasSubstituteState::AmbiguousAfterCustodyCommit {
        let Some(lease_expires_at_unix_millis) = state
            .current_unix_millis
            .checked_add(state.lease_duration_millis)
        else {
            return Err(Box::new(CasError::from_pre_effect_member(
                CasPreEffectMemberErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation,
                    member,
                    source: Box::new(CasSubstituteMemberError::DeadlineArithmeticOverflow {
                        current_unix_millis: state.current_unix_millis,
                        lease_duration_millis: state.lease_duration_millis,
                    }),
                    unconsumed_single_use_ticket: fresh_ticket,
                },
            )));
        };
        commit_ticket_to_durable_custody(fresh_ticket);
        update_high_water_token(state, granted_token);
        state.stage_keys.insert(
            exec_key,
            CasStageKeyRecord::InFlight(Box::new(InFlightCasStageRecord {
                input_fingerprint: exec_fingerprint,
                plan_params: exec_plan,
                operation_input: exec_op_input,
                active_fencing_token: granted_token,
                lease_expires_at_unix_millis,
            })),
        );
        return Err(Box::new(CasError::from_post_custody_member(
            CasPostCustodyMemberErrorParams {
                disposition: CasPostCustodyDisposition::AmbiguousInFlightFailure,
                operation: target_op,
                member,
                source: Box::new(CasSubstituteMemberError::InFlightCommitInterrupted { operation }),
            },
        )));
    }

    if state.active_state == CasSubstituteState::SettledPostEffectFault {
        let fact_bytes = observed_fact_for_operation(target_op, &exec_op_input);
        let observed =
            match ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                observed_at_unix_millis: state.current_unix_millis,
                observed_fact_bytes: fact_bytes,
            }) {
                Ok(obs) => obs,
                Err(_) => {
                    return Err(Box::new(CasError::from_pre_effect_member(
                        CasPreEffectMemberErrorParams {
                            disposition: CasPreEffectDisposition::PreEffectFailure,
                            operation,
                            member,
                            source: Box::new(CasSubstituteMemberError::PostEffectSettlementFault {
                                operation,
                            }),
                            unconsumed_single_use_ticket: fresh_ticket,
                        },
                    )));
                }
            };
        let settled_outcome =
            match ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
                record_version: substitute.declaration.outcome_record_version(),
                fencing_token: granted_token,
                settled_at_unix_millis: state.current_unix_millis,
                observation: observed,
            }) {
                Ok(out) => out,
                Err(_) => {
                    return Err(Box::new(CasError::from_pre_effect_member(
                        CasPreEffectMemberErrorParams {
                            disposition: CasPreEffectDisposition::PreEffectFailure,
                            operation,
                            member,
                            source: Box::new(CasSubstituteMemberError::PostEffectSettlementFault {
                                operation,
                            }),
                            unconsumed_single_use_ticket: fresh_ticket,
                        },
                    )));
                }
            };
        commit_ticket_to_durable_custody(fresh_ticket);
        update_high_water_token(state, granted_token);
        state.stage_keys.insert(
            exec_key,
            CasStageKeyRecord::Settled(Box::new(SettledCasStageRecord {
                input_fingerprint: exec_fingerprint,
                settled_fencing_token: granted_token,
                outcome: SettledCasOutcome::ObservedFailure(Box::new(settled_outcome)),
            })),
        );
        return Err(Box::new(CasError::from_post_custody_member(
            CasPostCustodyMemberErrorParams {
                disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
                operation: target_op,
                member,
                source: Box::new(CasSubstituteMemberError::PostEffectSettlementFault { operation }),
            },
        )));
    }

    commit_ticket_to_durable_custody(fresh_ticket);
    update_high_water_token(state, granted_token);
    let output = match execute_mutating_settlement(
        state,
        exec_plan,
        &exec_op_input,
        granted_token,
        &eviction_prefix,
    ) {
        Ok(out) => out,
        Err(member_err) => {
            return Err(Box::new(CasError::from_post_custody_member(
                CasPostCustodyMemberErrorParams {
                    disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
                    operation: target_op,
                    member,
                    source: Box::new(member_err),
                },
            )));
        }
    };
    state.stage_keys.insert(
        exec_key,
        CasStageKeyRecord::Settled(Box::new(SettledCasStageRecord {
            input_fingerprint: exec_fingerprint,
            settled_fencing_token: granted_token,
            outcome: SettledCasOutcome::CommittedOutput(Box::new(output.clone())),
        })),
    );
    if state.active_state == CasSubstituteState::PostCommitResponseDropped {
        return Err(Box::new(CasError::from_post_custody_member(
            CasPostCustodyMemberErrorParams {
                disposition: CasPostCustodyDisposition::AmbiguousInFlightFailure,
                operation: target_op,
                member,
                source: Box::new(CasSubstituteMemberError::PostCommitResponseDropped { operation }),
            },
        )));
    }
    Ok(output)
}
