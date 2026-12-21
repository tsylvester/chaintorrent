//! Post-reclamation host settlement observation, observed-state settlement, and `UnappliedOnHost` re-execution for [`super::engine`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};

use crate::declaration::{
    RedirectDeclarationError, RedirectExecutionPayload, RedirectInvocationEnvelope, RedirectOutput,
};
use crate::error::{RedirectDisposition, RedirectReceiptSlot};
use crate::port::{
    RedirectObserveParams, RedirectObservePayload, RedirectPortParams, RedirectPortValidationError,
    RedirectSettlementObservation, RedirectValidatedObservationView,
};

use super::engine_helpers::{
    ObservedSettleInputs, ReclaimedStageContext, attach_released_single_use_to_value_refusal,
    extract_released_single_use, settle_observed_fact_record, settle_validated_output_product,
};
use super::interface::{
    RedirectReconcileError, RedirectReconcileOutcome, RedirectReconcilePayload,
    RedirectReconcileReturn, RedirectRefusalSettlementError, RedirectRefusalSettlementFailure,
    RedirectSettledObservedState,
};
use super::settled_codec::validated_settled_params_from_view;

pub(super) async fn handle_reclaimed_stage(
    ctx: ReclaimedStageContext<'_>,
    payload: RedirectReconcilePayload,
) -> (u64, RedirectReconcileReturn) {
    let started_at = payload.reconcile_started_at_unix_millis;
    let base_settled_at = started_at
        .max(ctx.resumed.granted_at_unix_millis)
        .max(ctx.stage_key.issued_at_unix_millis());

    let observation = match ctx
        .registered_member
        .port
        .observe_settlement(
            RedirectObserveParams {
                plan_params: ctx.params.redirect_plan_params,
                expected_active_scope_form: ctx.expected_output_forms.active_scope_form,
                reclaimed_lease_token: ctx.resumed.active_fencing_token,
            },
            RedirectObservePayload {
                idempotency_key: payload.idempotency_key,
                recorded_input_fingerprint: ctx
                    .resumed
                    .recorded_fingerprint
                    .composite_fingerprint(),
                authorizing_principal: payload.authorizing_principal,
                scoped_binding: payload.scoped_binding,
                prior_snapshot: payload.prior_snapshot,
            },
        )
        .await
    {
        Ok(obs) => obs,
        Err(redirect_error) => {
            return (
                base_settled_at,
                Err(RedirectReconcileError::RedirectPort(Box::new(
                    redirect_error,
                ))),
            );
        }
    };

    match observation {
        RedirectSettlementObservation::CommittedOutput(output) => {
            let obs_for_verify = RedirectSettlementObservation::CommittedOutput(output);
            let validated_view = match obs_for_verify.verify_receipt(&ctx.expected_output_forms) {
                Ok(RedirectValidatedObservationView::CommittedOutput(view)) => view,
                Ok(
                    RedirectValidatedObservationView::UnappliedOnHost
                    | RedirectValidatedObservationView::ObservedServiceState(_),
                ) => {
                    return (
                        base_settled_at,
                        Err(RedirectReconcileError::ObservationReceipt(
                            RedirectPortValidationError::DeclarationReceipt {
                                expected_slot: RedirectReceiptSlot::OutputBackupSnapshot,
                                source: Box::new(
                                    RedirectDeclarationError::OutputOperationMismatch {
                                        expected_operation: ctx.expected_output_forms.operation,
                                        actual_operation: ctx.expected_output_forms.operation,
                                    },
                                ),
                            },
                        )),
                    );
                }
                Err(validation_err) => {
                    return (
                        base_settled_at,
                        Err(RedirectReconcileError::ObservationReceipt(validation_err)),
                    );
                }
            };
            let output_owned: RedirectOutput = match obs_for_verify {
                RedirectSettlementObservation::CommittedOutput(boxed) => *boxed,
                RedirectSettlementObservation::UnappliedOnHost
                | RedirectSettlementObservation::ObservedServiceState(_) => {
                    return (
                        base_settled_at,
                        Err(RedirectReconcileError::ObservationReceipt(
                            RedirectPortValidationError::DeclarationReceipt {
                                expected_slot: RedirectReceiptSlot::OutputBackupSnapshot,
                                source: Box::new(
                                    RedirectDeclarationError::OutputOperationMismatch {
                                        expected_operation: ctx.expected_output_forms.operation,
                                        actual_operation: ctx.expected_output_forms.operation,
                                    },
                                ),
                            },
                        )),
                    );
                }
            };
            let settled_params = match validated_settled_params_from_view(
                output_owned,
                &validated_view.backup_snapshot,
            ) {
                Ok(p) => p,
                Err(decl_err) => {
                    return (
                        base_settled_at,
                        Err(RedirectReconcileError::ObservationReceipt(
                            RedirectPortValidationError::DeclarationReceipt {
                                expected_slot: RedirectReceiptSlot::OutputBackupSnapshot,
                                source: Box::new(decl_err),
                            },
                        )),
                    );
                }
            };
            match settle_validated_output_product(
                &ctx,
                payload.run_key,
                base_settled_at,
                settled_params,
            )
            .await
            {
                Ok((end_ts, reconciled)) => (
                    end_ts,
                    Ok(RedirectReconcileOutcome::CommittedHostOutput(Box::new(
                        reconciled,
                    ))),
                ),
                Err(err) => (base_settled_at, Err(err)),
            }
        }
        RedirectSettlementObservation::ObservedServiceState(observed_settlement) => {
            let observed = *observed_settlement;
            let fact_kind = observed.fact_kind();
            let settled_at = base_settled_at.max(observed.observed_at_unix_millis());
            let expected_release = match fact_kind {
                ObservedSettlementFactKind::NoEffectObserved => ctx.expected_custody_count,
                ObservedSettlementFactKind::CounterpartyStateOccupied
                | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                | ObservedSettlementFactKind::RevertedOnServiceState => 0_usize,
            };
            let (settled_outcome, mut settled) =
                match settle_observed_fact_record(ObservedSettleInputs {
                    store_deps: &ctx.deps.idempotency_store,
                    params: ctx.params,
                    run_key: payload.run_key,
                    call_started_at_unix_millis: settled_at,
                    stage_key: ctx.stage_key,
                    resumed: ctx.resumed,
                    settled_at_unix_millis: settled_at,
                    observed_settlement: observed,
                })
                .await
                {
                    Ok(pair) => pair,
                    Err(RedirectRefusalSettlementError::IdempotencyStore(err)) => {
                        return (
                            settled_at,
                            Err(RedirectReconcileError::IdempotencyStore(err)),
                        );
                    }
                    Err(RedirectRefusalSettlementError::OutcomeRecordAssembly(err)) => {
                        return (
                            settled_at,
                            Err(RedirectReconcileError::OutcomeRecordAssembly(err)),
                        );
                    }
                    Err(RedirectRefusalSettlementError::UnexpectedStoreOutput {
                        actual_operation,
                    }) => {
                        return (
                            settled_at,
                            Err(RedirectReconcileError::UnexpectedStoreOutput {
                                expected_operation:
                                    IdempotencyStoreOperationKind::SettleStageOutcome,
                                actual_operation,
                            }),
                        );
                    }
                    Err(RedirectRefusalSettlementError::ReleasedCustodyMismatch {
                        expected_slots,
                        actual_slots,
                    }) => {
                        return (
                            settled_at,
                            Err(RedirectReconcileError::CustodySlotMismatch {
                                expected_slots,
                                actual_slots,
                            }),
                        );
                    }
                };
            let released_single_use =
                match extract_released_single_use(&mut settled, expected_release) {
                    Ok(su) => su,
                    Err((expected_slots, actual_slots)) => {
                        return (
                            settled_at.max(settled.settled_at_unix_millis),
                            Err(RedirectReconcileError::CustodySlotMismatch {
                                expected_slots,
                                actual_slots,
                            }),
                        );
                    }
                };
            (
                settled_at.max(settled.settled_at_unix_millis),
                Ok(RedirectReconcileOutcome::ObservedServiceSettlement(
                    Box::new(RedirectSettledObservedState {
                        settled_outcome,
                        reclaimed_fencing_token: settled.settled_fencing_token,
                        previous_lapsed_token: ctx.resumed.previous_lapsed_token,
                        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                        released_single_use,
                    }),
                )),
            )
        }
        RedirectSettlementObservation::UnappliedOnHost => {
            handle_unapplied_reexecution(
                ctx,
                payload.run_key,
                payload.idempotency_key,
                base_settled_at,
            )
            .await
        }
    }
}

async fn handle_unapplied_reexecution(
    ctx: ReclaimedStageContext<'_>,
    run_key: StageIdempotencyKey,
    idempotency_key: ExecutionStageIdempotencyKey,
    base_settled_at: u64,
) -> (u64, RedirectReconcileReturn) {
    let invoke_result = ctx
        .registered_member
        .port
        .invoke(
            RedirectPortParams {
                plan_params: ctx.params.redirect_plan_params,
                reclaimed_lease_token: Some(ctx.resumed.active_fencing_token),
            },
            RedirectExecutionPayload {
                idempotency_key,
                envelope: RedirectInvocationEnvelope::ResumeByKey,
            },
        )
        .await;

    match invoke_result {
        Err(redirect_error) => match redirect_error.disposition() {
            RedirectDisposition::ValueRefusal => {
                let observed_no_effect = match ObservedServiceSettlement::try_new(
                    ObservedServiceSettlementConstructorParams {
                        fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        observed_at_unix_millis: base_settled_at,
                        observed_fact_bytes: Vec::new(),
                    },
                ) {
                    Ok(obs) => obs,
                    Err(prim_err) => {
                        return (
                            base_settled_at,
                            Err(RedirectReconcileError::RefusalSettlement(Box::new(
                                RedirectRefusalSettlementFailure {
                                    redirect_error,
                                    settlement_error:
                                        RedirectRefusalSettlementError::OutcomeRecordAssembly(
                                            Box::new(
                                                IdempotencyStoreDeclarationError::IdempotencyPrimitive(
                                                    prim_err,
                                                ),
                                            ),
                                        ),
                                },
                            ))),
                        );
                    }
                };
                let (_settled_outcome, mut settled) =
                    match settle_observed_fact_record(ObservedSettleInputs {
                        store_deps: &ctx.deps.idempotency_store,
                        params: ctx.params,
                        run_key,
                        call_started_at_unix_millis: base_settled_at,
                        stage_key: ctx.stage_key,
                        resumed: ctx.resumed,
                        settled_at_unix_millis: base_settled_at,
                        observed_settlement: observed_no_effect,
                    })
                    .await
                    {
                        Ok(pair) => pair,
                        Err(settlement_error) => {
                            return (
                                base_settled_at,
                                Err(RedirectReconcileError::RefusalSettlement(Box::new(
                                    RedirectRefusalSettlementFailure {
                                        redirect_error,
                                        settlement_error,
                                    },
                                ))),
                            );
                        }
                    };
                let released_single_use =
                    match extract_released_single_use(&mut settled, ctx.expected_custody_count) {
                        Ok(su) => su,
                        Err((expected_slots, actual_slots)) => {
                            return (
                            base_settled_at.max(settled.settled_at_unix_millis),
                            Err(RedirectReconcileError::RefusalSettlement(Box::new(
                                RedirectRefusalSettlementFailure {
                                    redirect_error,
                                    settlement_error:
                                        RedirectRefusalSettlementError::ReleasedCustodyMismatch {
                                            expected_slots,
                                            actual_slots,
                                        },
                                },
                            ))),
                        );
                        }
                    };
                let recovered = attach_released_single_use_to_value_refusal(
                    redirect_error,
                    released_single_use,
                );
                (
                    base_settled_at.max(settled.settled_at_unix_millis),
                    Err(RedirectReconcileError::RedirectPort(Box::new(recovered))),
                )
            }
            RedirectDisposition::PreEffectFailure
            | RedirectDisposition::SettledPostEffectFailure
            | RedirectDisposition::AmbiguousInFlightFailure => (
                base_settled_at,
                Err(RedirectReconcileError::RedirectPort(Box::new(
                    redirect_error,
                ))),
            ),
        },
        Ok(output) => {
            let validated_view = match output.verify_receipt(&ctx.expected_output_forms) {
                Ok(view) => view,
                Err(decl_err) => {
                    return (
                        base_settled_at,
                        Err(RedirectReconcileError::EmittedOutputReceipt(Box::new(
                            decl_err,
                        ))),
                    );
                }
            };
            let settled_params =
                match validated_settled_params_from_view(output, &validated_view.backup_snapshot) {
                    Ok(p) => p,
                    Err(decl_err) => {
                        return (
                            base_settled_at,
                            Err(RedirectReconcileError::EmittedOutputReceipt(Box::new(
                                decl_err,
                            ))),
                        );
                    }
                };
            match settle_validated_output_product(&ctx, run_key, base_settled_at, settled_params)
                .await
            {
                Ok((end_ts, reconciled)) => (
                    end_ts,
                    Ok(RedirectReconcileOutcome::ReExecutedHostOutput(Box::new(
                        reconciled,
                    ))),
                ),
                Err(err) => (base_settled_at, Err(err)),
            }
        }
    }
}
