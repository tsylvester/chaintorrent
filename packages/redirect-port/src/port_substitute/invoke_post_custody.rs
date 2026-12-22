//! Post-custody `Fresh` host transition/crash/settlement path and observed-state settlement helper for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationError, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, ObservedSettlementOutcomeFormParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest,
};

use crate::declaration::RedirectDeclarationError;
use crate::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
    RedirectReplayDisposition, RedirectReplayedFailureParams,
};
use crate::port::RedirectPortParams;

use super::host_transitions::{HostTransitionRequest, apply_host_transition_locked};
use super::identifiers_and_errors::lock_state;
use super::interface::{
    RedirectPortSubstitute, RedirectSubstituteMemberError, RedirectSubstituteState,
};
use super::interface_substitute::{
    InternalInvokeReturn, RecordedExecutionInputs, RecordedExecutionOutcome, RecordedHostExecution,
};
use super::invoke_store_helpers::settle_output_to_store;
use super::telemetry::store_output_operation_kind;

pub(super) struct PostCustodyFreshArgs {
    pub(super) params: RedirectPortParams,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) fingerprint: InputFingerprint,
    pub(super) recorded_inputs: RecordedExecutionInputs,
}

pub(super) async fn execute_post_custody_fresh(
    sub: &RedirectPortSubstitute,
    args: PostCustodyFreshArgs,
) -> InternalInvokeReturn {
    let PostCustodyFreshArgs {
        params,
        idempotency_key,
        fencing_token,
        granted_at_unix_millis,
        fingerprint,
        recorded_inputs,
    } = args;
    let expected_output_forms = recorded_inputs.expected_output_forms.clone();
    let (active_state, settled_at, transition_result) = {
        let mut guard = lock_state(&sub.shared_state);
        let state = guard.active_state;
        let now = guard.current_unix_millis.max(granted_at_unix_millis);
        match state {
            RedirectSubstituteState::CrashBeforeHostMutation => {
                let _ = guard.host_executions.insert(
                    idempotency_key,
                    RecordedHostExecution {
                        highest_fencing_token: fencing_token,
                        inputs: recorded_inputs,
                        outcome: RecordedExecutionOutcome::InFlightUnapplied,
                    },
                );
                return Err(Box::new(RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::MutationInterruptedBeforeWrite {
                                operation: params.plan_params.operation,
                                scope: params.plan_params.scope,
                            },
                        ),
                    },
                )));
            }
            RedirectSubstituteState::ExternalDriftDuringInFlight => {
                let observed = match ObservedServiceSettlement::try_new(
                    ObservedServiceSettlementConstructorParams {
                        fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                        observed_at_unix_millis: now,
                        observed_fact_bytes: Vec::new(),
                    },
                ) {
                    Ok(obs) => obs,
                    Err(prim_err) => {
                        return Err(Box::new(RedirectError::from_post_custody_member(
                            RedirectPostCustodyMemberErrorParams {
                                disposition:
                                    RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                                member_source: Box::new(
                                    RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(
                                        Box::new(RedirectDeclarationError::IdempotencyPrimitive(
                                            prim_err,
                                        )),
                                    ),
                                ),
                            },
                        )));
                    }
                };
                let _ = guard.host_executions.insert(
                    idempotency_key,
                    RecordedHostExecution {
                        highest_fencing_token: fencing_token,
                        inputs: recorded_inputs,
                        outcome: RecordedExecutionOutcome::ObservedServiceState(Box::new(observed)),
                    },
                );
                return Err(Box::new(RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::ExternalDriftDuringInFlightWrite {
                                operation: params.plan_params.operation,
                                scope: params.plan_params.scope,
                            },
                        ),
                    },
                )));
            }
            RedirectSubstituteState::CrashAfterHostMutation
            | RedirectSubstituteState::PostSettlementNotificationLost
            | RedirectSubstituteState::Healthy
            | RedirectSubstituteState::PreCustodyHostUnavailable
            | RedirectSubstituteState::PreCustodyPermissionDenied
            | RedirectSubstituteState::ConfigDriftDetected => {
                let res = apply_host_transition_locked(
                    &mut guard,
                    HostTransitionRequest {
                        digest_key: &sub.digest_key,
                        idempotency_key,
                        expected_output_forms: &recorded_inputs.expected_output_forms,
                        authorizing_principal: &recorded_inputs.authorizing_principal,
                        scoped_binding: &recorded_inputs.scoped_binding,
                        target_binding: recorded_inputs.target_binding,
                        loopback_port: recorded_inputs.loopback_port,
                        prior_snapshot: recorded_inputs.prior_snapshot.as_ref(),
                    },
                );
                match res {
                    Ok(output) => {
                        let _ = guard.host_executions.insert(
                            idempotency_key,
                            RecordedHostExecution {
                                highest_fencing_token: fencing_token,
                                inputs: recorded_inputs,
                                outcome: RecordedExecutionOutcome::Committed(Box::new(
                                    output.clone(),
                                )),
                            },
                        );
                        (state, now, Ok(output))
                    }
                    Err(decl_err) => {
                        let _ = guard.host_executions.insert(
                            idempotency_key,
                            RecordedHostExecution {
                                highest_fencing_token: fencing_token,
                                inputs: recorded_inputs,
                                outcome: RecordedExecutionOutcome::InFlightUnapplied,
                            },
                        );
                        (state, now, Err(decl_err))
                    }
                }
            }
        }
    };

    let output = match transition_result {
        Ok(out) => out,
        Err(decl_err) => {
            return Err(Box::new(RedirectError::from_post_custody_member(
                RedirectPostCustodyMemberErrorParams {
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(Box::new(
                            decl_err,
                        )),
                    ),
                },
            )));
        }
    };

    if active_state == RedirectSubstituteState::CrashAfterHostMutation {
        return Err(Box::new(RedirectError::from_post_custody_member(
            RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(
                    RedirectSubstituteMemberError::MutationSettledBeforeStoreCommit {
                        operation: params.plan_params.operation,
                        scope: params.plan_params.scope,
                    },
                ),
            },
        )));
    }

    let settled = settle_output_to_store(
        sub,
        idempotency_key,
        fencing_token,
        fingerprint,
        settled_at,
        &expected_output_forms,
        output,
    )
    .await?;

    if active_state == RedirectSubstituteState::PostSettlementNotificationLost {
        return Err(Box::new(RedirectError::from_post_custody_member(
            RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                member_source: Box::new(
                    RedirectSubstituteMemberError::PostSettlementResponseDropped {
                        operation: params.plan_params.operation,
                        scope: params.plan_params.scope,
                    },
                ),
            },
        )));
    }

    Ok(settled)
}

pub(super) async fn settle_observed_state_to_store(
    sub: &RedirectPortSubstitute,
    idempotency_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    settled_at_unix_millis: u64,
    observed: ObservedServiceSettlement,
) -> RedirectError {
    let stage_key = idempotency_key.into_stage_idempotency_key();
    let fact_kind = observed.fact_kind();
    let effective_ts = settled_at_unix_millis
        .max(observed.observed_at_unix_millis())
        .max(stage_key.issued_at_unix_millis());
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token,
            settled_at_unix_millis: effective_ts,
            payload: SettlementOutcomePayload::ObservedSettlement(observed),
        }) {
            Ok(env) => env,
            Err(prim_err) => {
                return RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::OutcomeRecordAssemblyFailed(Box::new(
                                IdempotencyStoreDeclarationError::IdempotencyPrimitive(prim_err),
                            )),
                        ),
                    },
                );
            }
        };
    let narrowed_obs = match envelope.clone().into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(o) => o,
        SettlementOutcomeNarrowing::OutputProducts(_) => {
            return RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(
                    RedirectSubstituteMemberError::UnexpectedStoreResponseArm {
                        expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                        actual_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                    },
                ),
            });
        }
    };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: sub.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: Vec::new(),
        }) {
            Ok(rec) => rec,
            Err(decl_err) => {
                return RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::OutcomeRecordAssemblyFailed(Box::new(
                                decl_err,
                            )),
                        ),
                    },
                );
            }
        };
    let outcome_record_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let store_res = call_idempotency_store(
        &sub.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: sub.store_member,
            plan_params: sub.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: effective_ts,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_record_form.clone(),
                observed_fact_kind: Some(fact_kind),
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: outcome_record_form,
                    observed_fact_kind: Some(fact_kind),
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await;

    match store_res {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(_)) => {
            let disposition = match fact_kind {
                ObservedSettlementFactKind::NoEffectObserved => {
                    RedirectReplayDisposition::ValueRefusal
                }
                ObservedSettlementFactKind::CounterpartyStateOccupied
                | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                | ObservedSettlementFactKind::RevertedOnServiceState => {
                    RedirectReplayDisposition::SettledPostEffectFailure
                }
            };
            RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
                disposition,
                outcome: narrowed_obs,
            })
        }
        Ok(
            other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_)),
        ) => RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(RedirectSubstituteMemberError::UnexpectedStoreResponseArm {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation_kind(&other),
            }),
        }),
        Err(store_error) => {
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                    Box::new(store_error),
                )),
            })
        }
    }
}
