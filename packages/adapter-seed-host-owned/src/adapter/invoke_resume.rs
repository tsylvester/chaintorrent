//! `ResumeByKey` and lapsed-lease reconciliation invocation lifecycle for [`OwnedSeedHostAdapter`] (`SW-03@v2`, `XA-03@v2`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use seed_host_port::declaration::{SeedHostIdentifier, SeedHostPlanParams};
use seed_host_port::error::{
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostLeaseTokenFailurePhase,
    SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
};
use seed_host_port::port::{SeedHostLeaseContext, SeedHostPortReturn};
use tracing::Span;

use crate::error::OwnedSeedHostError;

use super::interface::{OwnedSeedHostAdapter, OwnedSettledStageRecord};
use super::invoke_admissibility::accept_resume_by_key;
use super::invoke_persist::PersistHoldingParams;
use super::invoke_store::{SettleStageOutcomeParams, StoreResumeDecision};

impl OwnedSeedHostAdapter {
    pub(super) async fn invoke_resume(
        &self,
        invoke_span: &Span,
        plan_params: SeedHostPlanParams,
        stage_key: StageIdempotencyKey,
        lease_context: Option<SeedHostLeaseContext>,
    ) -> SeedHostPortReturn {
        let operation = plan_params.operation();
        let _expected_output_form =
            accept_resume_by_key(invoke_span, self.declaration(), plan_params)?;

        let start_mono = self
            .read_monotonic_millis(invoke_span, operation, stage_key)
            .map_err(OwnedSeedHostError::into_seed_host_error)?;
        let deadline_mono = start_mono.saturating_add(self.settings.call_deadline_millis());
        let _ = self
            .check_deadline(invoke_span, operation, stage_key, deadline_mono, false)
            .map_err(OwnedSeedHostError::into_seed_host_error)?;
        let wall_millis = self
            .read_wall_clock_millis(invoke_span, operation, stage_key)
            .map_err(OwnedSeedHostError::into_seed_host_error)?;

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

        let in_flight = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.in_flight_stages.get(&stage_key).cloned()
        };

        let (fencing_token, record) = match lease_context {
            Some(ctx) => {
                let Some(rec) = in_flight else {
                    return Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::PreEffectRefusal {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            member_id: Some(SeedHostIdentifier::Owned),
                            refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
                            unconsumed_single_use_ticket: None,
                        },
                    }));
                };
                if ctx.fencing_token < rec.active_fencing_token {
                    return Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::SupersededLeaseToken {
                            member_id: Some(SeedHostIdentifier::Owned),
                            stage_key,
                            presented_token: ctx.fencing_token,
                            current_grant: rec.active_fencing_token,
                            phase: SeedHostLeaseTokenFailurePhase::PreEffect {
                                unconsumed_single_use_ticket: None,
                            },
                        },
                    }));
                }
                if ctx.deduplication_identity != rec.deduplication_identity {
                    return Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::PreEffectRefusal {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            member_id: Some(SeedHostIdentifier::Owned),
                            refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key },
                            unconsumed_single_use_ticket: None,
                        },
                    }));
                }
                (ctx.fencing_token, rec)
            }
            None => {
                let decision = match self
                    .resume_stage_by_key(invoke_span, operation, stage_key, wall_millis)
                    .await
                {
                    Ok(d) => d,
                    Err(owned_err) => {
                        return Err(self.map_store_error(
                            invoke_span,
                            operation,
                            stage_key,
                            owned_err,
                            None,
                            false,
                        ));
                    }
                };
                match decision {
                    StoreResumeDecision::SettledReplay => {
                        let settled_again = {
                            let guard = self
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.settled_outputs.get(&stage_key).cloned()
                        };
                        if let Some(s) = settled_again {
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
                                unconsumed_single_use_ticket: None,
                            },
                        }));
                    }
                    StoreResumeDecision::Reclaimed { fencing_token } => {
                        let Some(rec) = in_flight else {
                            return Err(SeedHostError::new(SeedHostErrorParams {
                                operation: Some(operation),
                                cause: SeedHostInfallibleCause::PreEffectRefusal {
                                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                    member_id: Some(SeedHostIdentifier::Owned),
                                    refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound {
                                        stage_key,
                                    },
                                    unconsumed_single_use_ticket: None,
                                },
                            }));
                        };
                        (fencing_token, rec)
                    }
                }
            }
        };

        let (output, persisted_baseline) = self.apply_mutating_action_in_memory(
            invoke_span,
            record.plan_params,
            Some(&record.expected_output_form),
            &record.action,
            None,
            stage_key,
        )?;

        if let Some(baseline) = persisted_baseline
            && let Err(err) = self
                .persist_holding_with_retry(
                    invoke_span,
                    PersistHoldingParams {
                        operation,
                        stage_key,
                        fencing_token,
                        input_fingerprint: record.input_fingerprint,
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
                    input_fingerprint: record.input_fingerprint,
                    target_root: record.target_root,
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
                    input_fingerprint: record.input_fingerprint,
                    output: output.clone(),
                },
            );
        }

        Ok(output)
    }
}
