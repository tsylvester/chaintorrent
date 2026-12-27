//! `Fresh(SeedHostInput)` invocation lifecycle for [`OwnedSeedHostAdapter`] (`SW-03@v2`, `ST-06`, `XA-03@v2`, `XA-10@v3`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostCustodyAuditStatus, SeedHostCustodyState, SeedHostIdentifier,
    SeedHostInput, SeedHostPlanParams,
};
use seed_host_port::error::{
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostPreEffectRefusal,
};
use seed_host_port::port::SeedHostPortReturn;
use tracing::Span;

use crate::error::{OwnedScheduleOrPowerPausedErrorParams, OwnedSeedHostError};

use super::adapter_impl::evaluate_schedule_and_power_gate;
use super::inner_clock::unix_millis_to_utc_day_and_minute;
use super::interface::{
    EvaluateScheduleAndPowerGateDeps, EvaluateScheduleAndPowerGateParams,
    EvaluateScheduleAndPowerGatePayload, OwnedHoldingBaseline, OwnedInFlightStageRecord,
    OwnedPendingStageAction, OwnedSeedHostAdapter, OwnedSettledStageRecord,
    ReadEnvironmentStateParams, ReadEnvironmentStatePayload,
};
use super::invoke_admissibility::check_mutation_admissibility;
use super::invoke_intake::{DecodedFreshMutating, DecodedFreshPayload, accept_and_decode_fresh};
use super::invoke_persist::PersistHoldingParams;
use super::invoke_store::{AcquireStageLeaseParams, SettleStageOutcomeParams, StoreLeaseDecision};
use super::telemetry::emit_pause_refused;

fn attach_ticket_if_allowed(
    err: OwnedSeedHostError,
    ticket: Option<seed_host_port::declaration::SeedHostSingleUseTicket>,
) -> OwnedSeedHostError {
    match ticket {
        Some(t) if err.disposition().admits_single_use_recovery() => {
            match err.try_with_unconsumed_ticket(t) {
                Ok(e) => e,
                Err(ae) => ae.into_parts().error,
            }
        }
        _ => err,
    }
}

impl OwnedSeedHostAdapter {
    pub(super) async fn invoke_fresh(
        &self,
        invoke_span: &Span,
        plan_params: SeedHostPlanParams,
        stage_key: StageIdempotencyKey,
        input: SeedHostInput,
    ) -> SeedHostPortReturn {
        let operation = plan_params.operation();
        let decoded = accept_and_decode_fresh(
            invoke_span,
            self.declaration(),
            &self.digest_secret,
            plan_params,
            stage_key,
            input,
        )?;
        let expected_output_form = decoded.expected_output_form;

        match decoded.payload {
            DecodedFreshPayload::InspectArchive {
                object_role,
                target_root,
                deployment_id,
                holding_kind,
            } => {
                let start_mono = self
                    .read_monotonic_millis(invoke_span, operation, stage_key)
                    .map_err(OwnedSeedHostError::into_seed_host_error)?;
                let deadline_mono = start_mono.saturating_add(self.settings.call_deadline_millis());
                let _ = self
                    .check_deadline(invoke_span, operation, stage_key, deadline_mono, false)
                    .map_err(OwnedSeedHostError::into_seed_host_error)?;
                self.execute_inspect_archive(
                    plan_params,
                    object_role,
                    target_root,
                    deployment_id.as_ref(),
                    holding_kind,
                )
            }
            DecodedFreshPayload::ChallengeCustody {
                object_role,
                target_root,
                challenge_view,
            } => {
                let start_mono = self
                    .read_monotonic_millis(invoke_span, operation, stage_key)
                    .map_err(OwnedSeedHostError::into_seed_host_error)?;
                let deadline_mono = start_mono.saturating_add(self.settings.call_deadline_millis());
                let _ = self
                    .check_deadline(invoke_span, operation, stage_key, deadline_mono, false)
                    .map_err(OwnedSeedHostError::into_seed_host_error)?;
                self.execute_challenge_custody(
                    plan_params,
                    &expected_output_form,
                    object_role,
                    target_root,
                    &challenge_view,
                )
            }
            DecodedFreshPayload::Mutating(boxed) => {
                let DecodedFreshMutating {
                    action,
                    target_root,
                    input_fingerprint,
                    deduplication_identity,
                    ticket,
                    ticket_form,
                    ticket_digest,
                } = *boxed;
                let start_mono = match self.read_monotonic_millis(invoke_span, operation, stage_key)
                {
                    Ok(m) => m,
                    Err(err) => {
                        return Err(attach_ticket_if_allowed(err, ticket).into_seed_host_error());
                    }
                };
                let deadline_mono = start_mono.saturating_add(self.settings.call_deadline_millis());
                if let Err(err) =
                    self.check_deadline(invoke_span, operation, stage_key, deadline_mono, false)
                {
                    return Err(attach_ticket_if_allowed(err, ticket).into_seed_host_error());
                }
                let wall_millis =
                    match self.read_wall_clock_millis(invoke_span, operation, stage_key) {
                        Ok(w) => w,
                        Err(err) => {
                            return Err(
                                attach_ticket_if_allowed(err, ticket).into_seed_host_error()
                            );
                        }
                    };

                let requires_seeding_gate = match &action {
                    OwnedPendingStageAction::PinCustody(spec) => {
                        spec.seeding_directive == ObjectSeedingDirective::Seed
                    }
                    OwnedPendingStageAction::UpdateHoldingPolicy(spec) => {
                        spec.seeding_directive == ObjectSeedingDirective::Seed
                    }
                    OwnedPendingStageAction::Settlement(_)
                    | OwnedPendingStageAction::EvictVoluntary(_) => false,
                };
                if requires_seeding_gate {
                    let env = self.environment_state(
                        ReadEnvironmentStateParams {},
                        ReadEnvironmentStatePayload {},
                    );
                    let (utc_day, utc_minute_of_day) =
                        unix_millis_to_utc_day_and_minute(wall_millis);
                    if let Err(reason) = evaluate_schedule_and_power_gate(
                        &EvaluateScheduleAndPowerGateDeps {},
                        EvaluateScheduleAndPowerGateParams {
                            schedule_windows: self.settings.schedule_windows(),
                            pause_on_battery: self.settings.pause_on_battery(),
                            pause_on_metered_connection: self
                                .settings
                                .pause_on_metered_connection(),
                        },
                        EvaluateScheduleAndPowerGatePayload {
                            utc_day,
                            utc_minute_of_day,
                            environment: env,
                        },
                    ) {
                        emit_pause_refused(invoke_span, reason);
                        return Err(OwnedSeedHostError::from_schedule_or_power_paused(
                            OwnedScheduleOrPowerPausedErrorParams {
                                operation: Some(operation),
                                reason,
                                unconsumed_single_use_ticket: ticket,
                            },
                        )
                        .into_seed_host_error());
                    }
                }

                let existing_settled = {
                    let guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.settled_outputs.get(&stage_key).cloned()
                };
                if let Some(settled) = existing_settled
                    && settled.input_fingerprint == input_fingerprint
                {
                    return Ok(settled.output);
                }

                if let OwnedPendingStageAction::PinCustody(spec) = &action
                    && let Err(err) =
                        self.verify_pin_outboard_and_slices(invoke_span, operation, stage_key, spec)
                {
                    return Err(attach_ticket_if_allowed(err, ticket).into_seed_host_error());
                }

                let admissibility_res = {
                    let guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.settled_outputs.contains_key(&stage_key) {
                        Ok(())
                    } else {
                        check_mutation_admissibility(
                            invoke_span,
                            &guard,
                            plan_params,
                            &action,
                            None,
                        )
                    }
                };
                if let Err(err) = admissibility_res {
                    let with_ticket = match ticket {
                        Some(t) => {
                            let guard = self
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            check_mutation_admissibility(
                                invoke_span,
                                &guard,
                                plan_params,
                                &action,
                                Some(t),
                            )
                            .err()
                            .unwrap_or(err)
                        }
                        None => err,
                    };
                    return Err(with_ticket);
                }

                let lease_decision = match self
                    .acquire_stage_lease(
                        invoke_span,
                        AcquireStageLeaseParams {
                            operation,
                            stage_key,
                            wall_unix_millis: wall_millis,
                            input_fingerprint,
                            target_root,
                            ticket_form,
                            ticket_digest,
                        },
                    )
                    .await
                {
                    Ok(d) => d,
                    Err(owned_err) => {
                        return Err(self.map_store_error(
                            invoke_span,
                            operation,
                            stage_key,
                            owned_err,
                            ticket,
                            false,
                        ));
                    }
                };

                let fencing_token = match lease_decision {
                    StoreLeaseDecision::SettledReplay => {
                        let settled = {
                            let guard = self
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.settled_outputs.get(&stage_key).cloned()
                        };
                        if let Some(s) = settled {
                            return Ok(s.output);
                        }
                        return Err(SeedHostError::new(SeedHostErrorParams {
                            operation: Some(operation),
                            cause: SeedHostInfallibleCause::PreEffectRefusal {
                                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                member_id: Some(SeedHostIdentifier::Owned),
                                refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                                    stage_key,
                                },
                                unconsumed_single_use_ticket: ticket,
                            },
                        }));
                    }
                    StoreLeaseDecision::LeaseGranted { fencing_token } => fencing_token,
                };

                {
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.in_flight_stages.insert(
                        stage_key,
                        OwnedInFlightStageRecord {
                            plan_params,
                            expected_output_form: expected_output_form.clone(),
                            input_fingerprint,
                            deduplication_identity,
                            target_root,
                            action: action.clone(),
                            active_fencing_token: fencing_token,
                        },
                    );
                }

                if let OwnedPendingStageAction::PinCustody(spec) = &action {
                    let preview_baseline = OwnedHoldingBaseline {
                        object_role: spec.object_role,
                        root: spec.root,
                        scheme_id: spec.scheme_id,
                        deployment_id: spec.deployment_id.clone(),
                        parameter_set_digest: spec.parameter_set_digest.clone(),
                        piece_geometry: spec.piece_geometry.clone(),
                        total_byte_length: spec.total_byte_length,
                        holding_kind: spec.holding_kind,
                        custody_state: SeedHostCustodyState::VerifiedSeeding,
                        seeding_directive: spec.seeding_directive,
                        audit_status: Some(SeedHostCustodyAuditStatus::LocalOutboard),
                        locators: spec.locators.clone(),
                        outboard: spec.outboard.clone(),
                        verified_slices: spec.verified_slices.clone(),
                        lru_sequence: 1_u64,
                    };
                    if let Err(err) = self
                        .persist_holding_with_retry(
                            invoke_span,
                            PersistHoldingParams {
                                operation,
                                stage_key,
                                fencing_token,
                                input_fingerprint,
                                baseline: &preview_baseline,
                                deadline_monotonic_millis: deadline_mono,
                            },
                        )
                        .await
                    {
                        return Err(attach_ticket_if_allowed(err, ticket).into_seed_host_error());
                    }
                }

                let (output, persisted_baseline) = self.apply_mutating_action_in_memory(
                    invoke_span,
                    plan_params,
                    Some(&expected_output_form),
                    &action,
                    ticket,
                    stage_key,
                )?;

                if let Some(baseline) = persisted_baseline
                    && !matches!(action, OwnedPendingStageAction::PinCustody(_))
                    && let Err(err) = self
                        .persist_holding_with_retry(
                            invoke_span,
                            PersistHoldingParams {
                                operation,
                                stage_key,
                                fencing_token,
                                input_fingerprint,
                                baseline: &baseline,
                                deadline_monotonic_millis: deadline_mono,
                            },
                        )
                        .await
                {
                    return Err(err.into_seed_host_error());
                }

                if let Err(owned_err) = self
                    .settle_stage_outcome(
                        invoke_span,
                        SettleStageOutcomeParams {
                            operation,
                            stage_key,
                            wall_unix_millis: wall_millis,
                            fencing_token,
                            input_fingerprint,
                            target_root,
                            total_held_bytes: output.capacity_snapshot().total_held_bytes(),
                        },
                    )
                    .await
                {
                    return Err(self.map_store_error(
                        invoke_span,
                        operation,
                        stage_key,
                        owned_err,
                        None,
                        true,
                    ));
                }

                {
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let _ = guard.in_flight_stages.remove(&stage_key);
                    guard.settled_outputs.insert(
                        stage_key,
                        OwnedSettledStageRecord {
                            input_fingerprint,
                            output: output.clone(),
                        },
                    );
                }

                Ok(output)
            }
        }
    }
}
