//! [`ISeedHostPort`] implementation for [`super::SeedHostPortSubstitute`] coordinating outer-edge states, pre-decode gating, lock-free durable store custody, mutations, and queries.

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use tracing::{Instrument, info_span};

use crate::declaration::{SeedHostInvocationEnvelope, SeedHostOperationPayload};
use crate::error::{
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause,
    SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
};
use crate::port::{ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    SeedHostPortSubstitute, SeedHostSubstituteMemberError, SeedHostSubstituteState,
};
use super::interface_substitute::{PendingInFlightStage, SettledStageReplayEntry};
use super::invoke_admissibility::check_mutation_admissibility;
use super::invoke_crypto::{encode_lowercase_hex, format_stage_id};
use super::invoke_intake::accept_and_decode_fresh_input;
use super::invoke_mutations::{CommitMutationParams, apply_committed_mutation};
use super::invoke_queries::{
    ChallengeCustodyExecParams, execute_challenge_custody, execute_inspect_archive,
};
use super::invoke_resume::{attach_recovered_ticket, build_pending_action};
use super::invoke_store::{
    AcquireStageLeaseCallParams, StoreAcquireDecision, is_observed_outcome_form,
};
use super::invoke_tracing::{emit_error_event, emit_success_event, output_committed_ticket_form};

impl ISeedHostPort for SeedHostPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        let member_id = self.declaration.member_id();
        let operation = params.plan_params.operation();
        let run_key = encode_lowercase_hex(payload.idempotency_key.correlation_id());
        let stage_id = format_stage_id(&payload.idempotency_key);
        let reconcile_fenced = payload.lease_context.is_some();
        let request_ticket_form = match &payload.envelope {
            SeedHostInvocationEnvelope::Fresh(input) => input.input_form().single_use_ticket_form(),
            SeedHostInvocationEnvelope::ResumeByKey => None,
        };

        let span = info_span!(
            "seed_host_substitute_invoke",
            run_key = %run_key,
            stage_id = %stage_id,
            member_id = member_id.name(),
            operation = operation.name(),
            reconcile_fenced = reconcile_fenced,
        );

        Box::pin(
            async move {
                let start_unix_millis = self.current_store_unix_millis();
                let result = self.invoke_inner(params, payload).await;
                let end_unix_millis = self.current_store_unix_millis();
                let duration_millis = end_unix_millis.saturating_sub(start_unix_millis);
                match &result {
                    Ok(output) => {
                        let ticket_form =
                            request_ticket_form.or_else(|| output_committed_ticket_form(output));
                        emit_success_event(member_id, operation, duration_millis, ticket_form);
                    }
                    Err(err) => emit_error_event(member_id, operation, duration_millis, err),
                }
                result
            }
            .instrument(span),
        )
    }
}

impl SeedHostPortSubstitute {
    async fn invoke_inner(
        &self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> Result<crate::declaration::SeedHostOutput, SeedHostError> {
        let member_id = self.declaration.member_id();
        let plan_params = params.plan_params;
        let operation = plan_params.operation();
        let stage_key = payload.idempotency_key;

        // 1. Read outer-edge state without holding mutex across .await.
        let active_state = {
            let guard = lock_state(&self.shared_state);
            guard.active_state
        };

        match active_state {
            SeedHostSubstituteState::PreEffectUnavailable => {
                let ticket = payload.envelope.into_single_use_ticket();
                return Err(SeedHostError::new(SeedHostErrorParams {
                    operation: Some(operation),
                    cause: SeedHostInfallibleCause::from_member_source(
                        member_id,
                        SeedHostSubstituteMemberError::ServiceBackendOffline { operation },
                        SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                            unconsumed_single_use_ticket: ticket,
                        },
                    ),
                }));
            }
            SeedHostSubstituteState::PreEffectValueRejected => {
                let ticket = payload.envelope.into_single_use_ticket();
                return Err(SeedHostError::new(SeedHostErrorParams {
                    operation: Some(operation),
                    cause: SeedHostInfallibleCause::from_member_source(
                        member_id,
                        SeedHostSubstituteMemberError::ServicePolicyRejected { operation },
                        SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            unconsumed_single_use_ticket: ticket,
                        },
                    ),
                }));
            }
            SeedHostSubstituteState::Healthy
            | SeedHostSubstituteState::AmbiguousInFlightAfterLeaseGrant
            | SeedHostSubstituteState::PostSettlementResponseDropped
            | SeedHostSubstituteState::ObservedNoEffectRefusal => {}
        }

        // 2. Dispatch Fresh vs ResumeByKey.
        match payload.envelope {
            SeedHostInvocationEnvelope::Fresh(input) => {
                if payload.lease_context.is_some() {
                    let ticket = input.into_single_use_ticket();
                    return Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::PreEffectRefusal {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            member_id: Some(member_id),
                            refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
                            unconsumed_single_use_ticket: ticket,
                        },
                    }));
                }
                self.invoke_fresh(plan_params, stage_key, active_state, input)
                    .await
            }
            SeedHostInvocationEnvelope::ResumeByKey => {
                self.invoke_resume_by_key(
                    plan_params,
                    stage_key,
                    active_state,
                    payload.lease_context,
                )
                .await
            }
        }
    }

    async fn invoke_fresh(
        &self,
        plan_params: crate::declaration::SeedHostPlanParams,
        stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
        active_state: SeedHostSubstituteState,
        input: crate::declaration::SeedHostInput,
    ) -> Result<crate::declaration::SeedHostOutput, SeedHostError> {
        let member_id = self.declaration.member_id();
        let operation = plan_params.operation();

        let decoded = match accept_and_decode_fresh_input(
            &self.declaration,
            &self.digest_secret,
            plan_params,
            &stage_key,
            &input,
        ) {
            Ok(d) => d,
            Err(err) => {
                let ticket = input.into_single_use_ticket();
                return Err(attach_recovered_ticket(err, ticket));
            }
        };

        // Read-only operations execute directly without acquiring durable store leases.
        if !operation.is_irreversible() {
            let guard = lock_state(&self.shared_state);
            return match input.payload() {
                SeedHostOperationPayload::ChallengeCustody(req) => {
                    let root = decoded.target_root.ok_or_else(|| {
                        SeedHostError::new(SeedHostErrorParams {
                            operation: Some(operation),
                            cause: SeedHostInfallibleCause::PreEffectRefusal {
                                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                member_id: Some(member_id),
                                refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                                    stage_key,
                                },
                                unconsumed_single_use_ticket: None,
                            },
                        })
                    })?;
                    let ch_view = decoded.challenge_request_view.as_ref().ok_or_else(|| {
                        SeedHostError::new(SeedHostErrorParams {
                            operation: Some(operation),
                            cause: SeedHostInfallibleCause::PreEffectRefusal {
                                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                member_id: Some(member_id),
                                refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                                    stage_key,
                                },
                                unconsumed_single_use_ticket: None,
                            },
                        })
                    })?;
                    execute_challenge_custody(
                        ChallengeCustodyExecParams {
                            declaration: &self.declaration,
                            digest_secret: &self.digest_secret,
                            plan_params,
                            expected_output_form: &decoded.expected_output_form,
                            req,
                            target_root: root,
                            ch_view,
                        },
                        &guard,
                    )
                }
                SeedHostOperationPayload::InspectArchive(req) => execute_inspect_archive(
                    &self.declaration,
                    &self.digest_secret,
                    &guard,
                    plan_params,
                    req,
                    decoded.target_root,
                ),
                SeedHostOperationPayload::PinCustody(_)
                | SeedHostOperationPayload::Settlement(_)
                | SeedHostOperationPayload::UpdateHoldingPolicy(_)
                | SeedHostOperationPayload::EvictVoluntary(_) => {
                    Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::from_member_source(
                            member_id,
                            SeedHostSubstituteMemberError::ServicePolicyRejected { operation },
                            SeedHostDispositionCustody::PreEffect {
                                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                unconsumed_single_use_ticket: None,
                            },
                        ),
                    }))
                }
            };
        }

        // Build PendingStageAction from borrowed input prior to consuming input for its ticket.
        let action = build_pending_action(
            &input,
            decoded.target_root,
            decoded.pin_object_bytes,
            decoded.pin_total_byte_length,
        );
        let ticket_form = input.input_form().single_use_ticket_form();
        let ticket = input.into_single_use_ticket();

        // Check if stage_key is already recorded (settled or in-flight) ahead of current holding state.
        let (is_already_known_key, recorded_outcome_form) = {
            let guard = lock_state(&self.shared_state);
            let settled_form = guard
                .settled_outputs
                .get(&stage_key)
                .map(|entry| entry.outcome_form.clone());
            let known = settled_form.is_some() || guard.pending_stages.contains_key(&stage_key);
            (known, settled_form)
        };

        // For unseen keys, evaluate holding admissibility ahead of acquiring lease or consuming ticket.
        let ticket = if !is_already_known_key {
            let guard = lock_state(&self.shared_state);
            check_mutation_admissibility(
                &self.declaration,
                &guard,
                plan_params,
                &action,
                None,
                ticket,
            )?
        } else {
            ticket
        };

        let expect_observed = match recorded_outcome_form {
            Some(ref form) => is_observed_outcome_form(form),
            None => active_state == SeedHostSubstituteState::ObservedNoEffectRefusal,
        };

        let acquire = self
            .acquire_stage_lease(AcquireStageLeaseCallParams {
                operation,
                stage_key,
                input_fingerprint: decoded.input_fingerprint,
                target_root: decoded.target_root,
                ticket_form,
                ticket_digest: decoded.ticket_keyed_digest,
                expect_observed_settlement: expect_observed,
            })
            .await;

        let (fencing_token, expected_outcome_form) = match acquire {
            Ok(StoreAcquireDecision::LeaseGranted {
                fencing_token,
                expected_outcome_form,
            }) => (fencing_token, expected_outcome_form),
            Ok(StoreAcquireDecision::SettledReplay) => {
                // Commit any duplicate Fresh replay ticket via DurableStoreCustody before returning settled output.
                if let Some(t) = ticket {
                    let _ = t.commit_for_custody_or_emission(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    });
                }
                return self.lookup_settled_replay_output(operation, stage_key);
            }
            Err(store_err) => {
                return Err(self.map_store_error(operation, stage_key, store_err, ticket, false));
            }
        };

        // ObservedNoEffectRefusal: settle data-only NoEffectObserved outcome and return unconsumed ticket once!
        if active_state == SeedHostSubstituteState::ObservedNoEffectRefusal {
            if is_observed_outcome_form(&expected_outcome_form) {
                match self
                    .settle_observed_no_effect_outcome(
                        stage_key,
                        fencing_token,
                        decoded.input_fingerprint,
                        decoded.target_root,
                    )
                    .await
                {
                    Ok(settled_form) => {
                        let mut guard = lock_state(&self.shared_state);
                        let _ = guard.pending_stages.remove(&stage_key);
                        guard.settled_outputs.insert(
                            stage_key,
                            SettledStageReplayEntry {
                                outcome_form: settled_form,
                                output: None,
                            },
                        );
                    }
                    Err(store_err) => {
                        return Err(
                            self.map_store_error(operation, stage_key, store_err, ticket, false)
                        );
                    }
                }
                return Err(SeedHostError::new(SeedHostErrorParams {
                    operation: Some(operation),
                    cause: SeedHostInfallibleCause::from_member_source(
                        member_id,
                        SeedHostSubstituteMemberError::ServicePolicyRejected { operation },
                        SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            unconsumed_single_use_ticket: ticket,
                        },
                    ),
                }));
            }
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    SeedHostSubstituteMemberError::ServicePolicyRejected { operation },
                    SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: None,
                    },
                ),
            }));
        }

        // Now commit the single-use ticket into durable custody once.
        let (commit_receipt, ticket_deployment_id) = match ticket {
            Some(t) => {
                match t.commit_for_custody_or_emission(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                }) {
                    Ok(committed) => (
                        Some(committed.commit_receipt),
                        committed.emitted_deployment_id,
                    ),
                    Err(commit_err) => {
                        return Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                            member_id: Some(member_id),
                            refusal: crate::error::SeedHostAnyDispositionRefusal::BoundaryValidation {
                                slot: Some(crate::error::SeedHostSlotBoundary::Input(
                                    crate::declaration::SeedHostInputSlot::SingleUseTicket,
                                )),
                                source: Box::new(crate::error::SeedHostBoundaryError::Declaration(
                                    commit_err.reason().clone(),
                                )),
                            },
                            custody: SeedHostDispositionCustody::PreEffect {
                                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                unconsumed_single_use_ticket: Some(commit_err.into_unconsumed()),
                            },
                        },
                    }));
                    }
                }
            }
            None => (None, None),
        };

        let pending_record = PendingInFlightStage {
            operation,
            expected_output_form: decoded.expected_output_form.clone(),
            input_fingerprint: decoded.input_fingerprint,
            deduplication_identity: decoded.deduplication_identity,
            single_use_ticket_form: ticket_form,
            ticket_deployment_id: ticket_deployment_id.clone(),
            expected_outcome_form: expected_outcome_form.clone(),
            action: action.clone(),
        };

        // AmbiguousInFlightAfterLeaseGrant: persist pending stage and leave lease unsettled without mutating holdings.
        if active_state == SeedHostSubstituteState::AmbiguousInFlightAfterLeaseGrant {
            {
                let mut guard = lock_state(&self.shared_state);
                guard.pending_stages.insert(stage_key, pending_record);
            }
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    SeedHostSubstituteMemberError::InFlightMutationInterrupted {
                        operation,
                        stage_key,
                        fencing_token,
                    },
                    SeedHostDispositionCustody::PostOrInFlight {
                        disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                    },
                ),
            }));
        }

        // Apply committed/provisional mutation synchronously under mutex, then drop mutex before store settlement!
        let output = {
            let mut guard = lock_state(&self.shared_state);
            apply_committed_mutation(
                &CommitMutationParams {
                    declaration: &self.declaration,
                    digest_secret: &self.digest_secret,
                    plan_params,
                    expected_output_form: &decoded.expected_output_form,
                    ticket_deployment_id,
                    commit_receipt,
                },
                &mut guard,
                &action,
            )?
        };

        let total_held_bytes = output.capacity_snapshot().total_held_bytes();
        if let Err(store_err) = self
            .settle_output_products_outcome(
                operation,
                stage_key,
                fencing_token,
                decoded.input_fingerprint,
                decoded.target_root,
                total_held_bytes,
            )
            .await
        {
            return Err(self.map_store_error(operation, stage_key, store_err, None, true));
        }

        {
            let mut guard = lock_state(&self.shared_state);
            let _ = guard.pending_stages.remove(&stage_key);
            guard.settled_outputs.insert(
                stage_key,
                SettledStageReplayEntry {
                    outcome_form: expected_outcome_form,
                    output: Some(output.clone()),
                },
            );
        }

        if active_state == SeedHostSubstituteState::PostSettlementResponseDropped {
            return Err(SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    SeedHostSubstituteMemberError::PostSettlementNotificationDropped {
                        operation,
                        stage_key,
                        fencing_token,
                    },
                    SeedHostDispositionCustody::PostOrInFlight {
                        disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
                    },
                ),
            }));
        }

        Ok(output)
    }
}
