//! Top-level `ICasPort::invoke` orchestration, stage-key lease fencing, replay decoding, and operation dispatch for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, SettlementOutcomeNarrowing,
    SettlementOutcomePayload,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{CasOperationKind, CasStagePlanParams};
use cas_port::error::{
    CasDisposition, CasError, CasLiveLeaseRefusalErrorParams, CasPreEffectDisposition,
    CasTicketEligibleRefusalDetail, CasTicketlessIrreversibleErrorParams,
    CasTicketlessIrreversibleRefusalDetail,
};
use cas_port::port::{
    CasCallPayload, CasInvocationEnvelope, CasOperationInput, CasOutput, CasPortParams,
};
use cas_port::reconcile::{
    CasOutcomeSlotFrame, CasOutcomeSlotFrameConstructorParams, CasOutcomeSlotSource,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
    IdempotencyStoreRefusalKind,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, SettledStageReplay, StageLeaseAcquisitionDecision, StageResumeDecision,
};
use tracing::Instrument;

use crate::declaration::FILESYSTEM_CAS_IDENTIFIER;
use crate::error::{
    FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
    FilesystemCasPreEffectErrorParams,
};

use super::inner_calls::{lift_idempotency_store_error, to_irreversible_target};
use super::inner_idempotency::{
    invoke_idempotency_acquire, invoke_idempotency_resume, invoke_idempotency_settle,
};
use super::interface::{
    FILESYSTEM_CAS_SPAN_INVOKE, FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapter,
    SettledStageFencingEntry,
};
use super::ops_commit::{
    execute_commit_artifact, execute_compensate_commit, execute_finalize_commit,
};
use super::ops_read_policy::{
    execute_enforce_quota_eviction, execute_inspect_cache_policy, lock_accounting,
};
use super::ops_serve_pin::{execute_pin_project, execute_serve_hit, execute_unpin_project};
use super::validation::{
    DecodedFreshInput, emit_pre_effect_refusal, validate_context_and_acceptance,
    validate_products_and_fingerprint,
};

fn stamp_settled_fencing_token(output: &mut CasOutput, token: FencingToken) {
    match output {
        CasOutput::CommitArtifact(out) => out.settled_fencing_token = token,
        CasOutput::FinalizeCommit(out) => out.settled_fencing_token = token,
        CasOutput::CompensateCommit(out) => out.settled_fencing_token = token,
        CasOutput::PinProject(out) => out.settled_fencing_token = token,
        CasOutput::UnpinProject(out) => out.settled_fencing_token = token,
        CasOutput::EnforceQuotaEviction(out) => out.settled_fencing_token = token,
        CasOutput::ServeHit(_) | CasOutput::InspectCachePolicy(_) => {}
    }
}

fn decode_replayed_output(
    operation: CasOperationKind,
    replay: &SettledStageReplay,
) -> Result<CasOutput, Box<CasError>> {
    let encoded_bytes = match replay.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => {
            slots.first().map(|slot| slot.encoded_bytes())
        }
        SettlementOutcomePayload::ObservedSettlement(_) => None,
    };
    let Some(bytes) = encoded_bytes else {
        return Err(Box::new(
            FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                disposition: CasPreEffectDisposition::PreEffectFailure,
                operation,
                cause: FilesystemCasErrorCause::BoundaryFailure {
                    kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
                },
                unconsumed_single_use_ticket: None,
            })
            .into_cas_error(),
        ));
    };
    let frame = CasOutcomeSlotFrame::try_new(CasOutcomeSlotFrameConstructorParams {
        source: CasOutcomeSlotSource::EncodedSlot {
            expected_operation: operation,
            encoded_bytes: bytes,
        },
    })
    .map_err(|_| {
        Box::new(
            FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                disposition: CasPreEffectDisposition::PreEffectFailure,
                operation,
                cause: FilesystemCasErrorCause::BoundaryFailure {
                    kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
                },
                unconsumed_single_use_ticket: None,
            })
            .into_cas_error(),
        )
    })?;
    Ok(frame.cas_output().clone())
}

fn apply_settled_replay_fencing(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    execution_key: ExecutionStageIdempotencyKey,
    recovery_fencing_token: Option<FencingToken>,
    replay: &SettledStageReplay,
) -> Result<CasOutput, Box<CasError>> {
    let mut state = lock_accounting(adapter);
    let (mut current_token, mut output) = match state.settled_fencing.get(&execution_key) {
        Some(entry) => (entry.active_fencing_token, entry.settled_output.clone()),
        None => {
            let decoded = decode_replayed_output(operation, replay)?;
            let tok = decoded
                .settled_fencing_token()
                .unwrap_or_else(|| replay.outcome_record.fencing_token());
            (tok, decoded)
        }
    };

    if let Some(presented) = recovery_fencing_token {
        if presented < current_token {
            tracing::warn!(
                target: FILESYSTEM_CAS_TRACING_TARGET,
                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                operation = operation.name(),
                disposition = "value_refusal",
                "cas superseded recovery fencing token refused",
            );
            return Err(Box::new(
                FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                    disposition: CasPreEffectDisposition::ValueRefusal,
                    operation,
                    cause: FilesystemCasErrorCause::BoundaryFailure {
                        kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
                    },
                    unconsumed_single_use_ticket: None,
                })
                .into_cas_error(),
            ));
        }
        if presented > current_token {
            current_token = presented;
            stamp_settled_fencing_token(&mut output, presented);
        }
    }

    state.settled_fencing.insert(
        execution_key,
        SettledStageFencingEntry {
            active_fencing_token: current_token,
            settled_output: output.clone(),
        },
    );
    Ok(output)
}

fn map_idempotency_store_protocol_refusal(
    operation: CasOperationKind,
    execution_key: ExecutionStageIdempotencyKey,
    err: IdempotencyStoreError,
    ticket: Option<SingleUseWrapper>,
) -> Box<CasError> {
    let target = to_irreversible_target(operation);
    match (err.refusal_kind(), target) {
        (Some(IdempotencyStoreRefusalKind::RecordNotFound), Some(irrev)) => Box::new(
            CasError::from_ticketless_irreversible_refusal(CasTicketlessIrreversibleErrorParams {
                disposition: CasDisposition::ValueRefusal,
                operation: irrev,
                member: Some(FILESYSTEM_CAS_IDENTIFIER),
                detail: CasTicketlessIrreversibleRefusalDetail::UnknownResumeKey {
                    idempotency_key: execution_key,
                },
            }),
        ),
        (Some(IdempotencyStoreRefusalKind::KeyPayloadMismatch), _) => emit_pre_effect_refusal(
            operation,
            CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
            ticket,
        ),
        (Some(IdempotencyStoreRefusalKind::LiveLeaseConflict), Some(irrev)) => Box::new(
            CasError::from_live_lease_refusal(CasLiveLeaseRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation: irrev,
                member: Some(FILESYSTEM_CAS_IDENTIFIER),
                unconsumed_single_use_ticket: ticket,
            }),
        ),
        (Some(IdempotencyStoreRefusalKind::ReplayedFailure), Some(irrev)) => {
            let outcome_opt = match err.cause() {
                IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::ReplayedFailure(record),
                ) => match record.record().envelope().clone().into_narrowing() {
                    SettlementOutcomeNarrowing::ObservedSettlement(outcome) => Some(outcome),
                    SettlementOutcomeNarrowing::OutputProducts(_) => None,
                },
                IdempotencyStoreCause::MemberSource(_)
                | IdempotencyStoreCause::RefusalDetail(_) => None,
            };
            match outcome_opt {
                Some(outcome) => Box::new(CasError::from_ticketless_irreversible_refusal(
                    CasTicketlessIrreversibleErrorParams {
                        disposition: CasDisposition::SettledPostEffectFailure,
                        operation: irrev,
                        member: Some(FILESYSTEM_CAS_IDENTIFIER),
                        detail: CasTicketlessIrreversibleRefusalDetail::ReplayedFailure { outcome },
                    },
                )),
                None => lift_idempotency_store_error(operation, err, false, ticket),
            }
        }
        _ => lift_idempotency_store_error(operation, err, false, ticket),
    }
}

/// Executes one `ICasPort::invoke` call on [`FilesystemCasAdapter`] inside `FILESYSTEM_CAS_SPAN_INVOKE`.
pub(super) async fn invoke_adapter(
    adapter: &FilesystemCasAdapter,
    params: CasPortParams,
    payload: CasCallPayload,
) -> Result<CasOutput, Box<CasError>> {
    let operation = params.plan_params.operation;
    let envelope_kind = payload.envelope.kind();
    let scope_kind = payload.idempotency_key.scope_kind();
    let fencing_sequence = payload.recovery_fencing_token.map(FencingToken::sequence);

    let invoke_span = tracing::info_span!(
        target: FILESYSTEM_CAS_TRACING_TARGET,
        FILESYSTEM_CAS_SPAN_INVOKE,
        member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
        operation = operation.name(),
        envelope_kind = envelope_kind.name(),
        idempotency_scope = scope_kind.name(),
        fencing_sequence = fencing_sequence,
    );

    invoke_adapter_inner(adapter, params.plan_params, payload)
        .instrument(invoke_span)
        .await
}

async fn invoke_adapter_inner(
    adapter: &FilesystemCasAdapter,
    plan_params: CasStagePlanParams,
    payload: CasCallPayload,
) -> Result<CasOutput, Box<CasError>> {
    let operation = plan_params.operation;
    let execution_key =
        match validate_context_and_acceptance(&adapter.declaration, plan_params, &payload) {
            Ok(key) => key,
            Err(refusal) => return Err(refusal.into_cas_error(operation, payload)),
        };

    let recovery_fencing_token = payload.recovery_fencing_token;
    let stage_key = execution_key.into_stage_idempotency_key();

    match payload.envelope {
        CasInvocationEnvelope::ResumeByKey => {
            let resume_res = invoke_idempotency_resume(adapter, operation, execution_key).await?;
            match resume_res {
                Ok(IdempotencyStoreOutput::StageResumedOrReplay(resumed)) => {
                    match resumed.decision {
                        StageResumeDecision::SettledReplay(replay) => {
                            let out = apply_settled_replay_fencing(
                                adapter,
                                operation,
                                execution_key,
                                recovery_fencing_token,
                                &replay,
                            )?;
                            tracing::info!(
                                target: FILESYSTEM_CAS_TRACING_TARGET,
                                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                                operation = operation.name(),
                                disposition = "settled_replay",
                                "cas settled outcome replayed",
                            );
                            Ok(out)
                        }
                        StageResumeDecision::ReclaimedInFlight(_) => {
                            let Some(irrev) = to_irreversible_target(operation) else {
                                return Err(emit_pre_effect_refusal(
                                    operation,
                                    CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
                                    None,
                                ));
                            };
                            Err(Box::new(CasError::from_ticketless_irreversible_refusal(
                                CasTicketlessIrreversibleErrorParams {
                                    disposition: CasDisposition::ValueRefusal,
                                    operation: irrev,
                                    member: Some(FILESYSTEM_CAS_IDENTIFIER),
                                    detail:
                                        CasTicketlessIrreversibleRefusalDetail::UnknownResumeKey {
                                            idempotency_key: execution_key,
                                        },
                                },
                            )))
                        }
                    }
                }
                Ok(_) => Err(Box::new(
                    FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                        disposition: CasPreEffectDisposition::PreEffectFailure,
                        operation,
                        cause: FilesystemCasErrorCause::BoundaryFailure {
                            kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
                        },
                        unconsumed_single_use_ticket: None,
                    })
                    .into_cas_error(),
                )),
                Err(store_err) => Err(map_idempotency_store_protocol_refusal(
                    operation,
                    execution_key,
                    store_err,
                    None,
                )),
            }
        }
        CasInvocationEnvelope::Fresh(boxed_input) => {
            let (fingerprint, decoded_input) = match validate_products_and_fingerprint(
                &boxed_input,
                &plan_params,
                &adapter.fingerprint_key,
            ) {
                Ok(pair) => pair,
                Err(detail) => {
                    return Err(emit_pre_effect_refusal(
                        operation,
                        *detail,
                        boxed_input.into_unconsumed_single_use_ticket(),
                    ));
                }
            };

            let cas_input = *boxed_input;
            let ticket = cas_input.single_use_ticket;

            if !operation.performs_irreversible_effect() {
                return match (cas_input.operation_input, decoded_input) {
                    (CasOperationInput::ServeHit(_), DecodedFreshInput::TargetRoot(root)) => {
                        execute_serve_hit(adapter, stage_key, root, ticket).await
                    }
                    (CasOperationInput::InspectCachePolicy(_), DecodedFreshInput::Rootless) => {
                        Ok(execute_inspect_cache_policy(adapter, plan_params))
                    }
                    _ => Err(emit_pre_effect_refusal(
                        operation,
                        CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
                        ticket,
                    )),
                };
            }

            let (acquire_res, ticket) =
                invoke_idempotency_acquire(adapter, operation, execution_key, fingerprint, ticket)
                    .await?;

            let lease_token = match acquire_res {
                Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
                    StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                        grant.active_fencing_token
                    }
                    StageLeaseAcquisitionDecision::SettledReplay(replay) => {
                        if ticket.is_some() {
                            return Err(emit_pre_effect_refusal(
                                operation,
                                CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
                                ticket,
                            ));
                        }
                        let out = apply_settled_replay_fencing(
                            adapter,
                            operation,
                            execution_key,
                            recovery_fencing_token,
                            &replay,
                        )?;
                        tracing::info!(
                            target: FILESYSTEM_CAS_TRACING_TARGET,
                            member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                            operation = operation.name(),
                            disposition = "settled_replay",
                            "cas fresh call matched settled outcome",
                        );
                        return Ok(out);
                    }
                },
                Ok(_) => {
                    return Err(Box::new(
                        FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                            disposition: CasPreEffectDisposition::PreEffectFailure,
                            operation,
                            cause: FilesystemCasErrorCause::BoundaryFailure {
                                kind:
                                    FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
                            },
                            unconsumed_single_use_ticket: ticket,
                        })
                        .into_cas_error(),
                    ));
                }
                Err(store_err) => {
                    return Err(map_idempotency_store_protocol_refusal(
                        operation,
                        execution_key,
                        store_err,
                        ticket,
                    ));
                }
            };

            let effective_fencing_token = match recovery_fencing_token {
                Some(presented) if presented > lease_token => presented,
                Some(presented) if presented < lease_token => {
                    return Err(Box::new(
                        FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
                            disposition: CasPreEffectDisposition::ValueRefusal,
                            operation,
                            cause: FilesystemCasErrorCause::BoundaryFailure {
                                kind:
                                    FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
                            },
                            unconsumed_single_use_ticket: ticket,
                        })
                        .into_cas_error(),
                    ));
                }
                _ => lease_token,
            };

            let cas_output = match (cas_input.operation_input, decoded_input) {
                (
                    CasOperationInput::CommitArtifact(commit_in),
                    DecodedFreshInput::CommitArtifact(decoded_commit),
                ) => {
                    execute_commit_artifact(
                        adapter,
                        plan_params,
                        stage_key,
                        effective_fencing_token,
                        commit_in,
                        *decoded_commit,
                        ticket,
                    )
                    .await?
                }
                (
                    CasOperationInput::FinalizeCommit(fin_in),
                    DecodedFreshInput::TargetRoot(root),
                ) => {
                    execute_finalize_commit(
                        adapter,
                        stage_key,
                        effective_fencing_token,
                        root,
                        fin_in,
                        ticket,
                    )
                    .await?
                }
                (CasOperationInput::CompensateCommit(_), DecodedFreshInput::TargetRoot(root)) => {
                    execute_compensate_commit(
                        adapter,
                        stage_key,
                        effective_fencing_token,
                        root.verified_root,
                    )
                    .await?
                }
                (CasOperationInput::PinProject(pin_in), DecodedFreshInput::TargetRoot(root)) => {
                    execute_pin_project(
                        adapter,
                        stage_key,
                        effective_fencing_token,
                        root,
                        pin_in,
                        ticket,
                    )
                    .await?
                }
                (
                    CasOperationInput::UnpinProject(unpin_in),
                    DecodedFreshInput::TargetRoot(root),
                ) => {
                    execute_unpin_project(
                        adapter,
                        stage_key,
                        effective_fencing_token,
                        root,
                        unpin_in,
                        ticket,
                    )
                    .await?
                }
                (
                    CasOperationInput::EnforceQuotaEviction(evict_in),
                    DecodedFreshInput::Rootless,
                ) => {
                    execute_enforce_quota_eviction(
                        adapter,
                        plan_params,
                        stage_key,
                        effective_fencing_token,
                        evict_in,
                        ticket,
                    )
                    .await?
                }
                _ => {
                    return Err(emit_pre_effect_refusal(
                        operation,
                        CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
                        ticket,
                    ));
                }
            };

            invoke_idempotency_settle(
                adapter,
                operation,
                execution_key,
                fingerprint,
                lease_token,
                &cas_output,
            )
            .await?;

            {
                let mut state = lock_accounting(adapter);
                state.settled_fencing.insert(
                    execution_key,
                    SettledStageFencingEntry {
                        active_fencing_token: effective_fencing_token,
                        settled_output: cas_output.clone(),
                    },
                );
            }

            tracing::info!(
                target: FILESYSTEM_CAS_TRACING_TARGET,
                member_id = FILESYSTEM_CAS_IDENTIFIER.name(),
                operation = operation.name(),
                disposition = "ok",
                fencing_sequence = effective_fencing_token.sequence(),
                "cas mutating operation settled",
            );
            Ok(cas_output)
        }
    }
}
