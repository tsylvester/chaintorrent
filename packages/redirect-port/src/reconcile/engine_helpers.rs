//! Pre-store validation, store-output narrowing, settled-record commitment, and single-use custody helpers for [`super::engine`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, MIN_ISSUED_AT_UNIX_MILLIS, ObservedServiceSettlement, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationError, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, ObservedSettlementOutcomeFormParams, SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, ResumedInFlightStage,
    SettleStageOutcomeRequest, StageOutcomeSettledResponse, StageResumedOrReplayResponse,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::acceptance::{RedirectAcceptanceDeps, RedirectAcceptanceParams, accept_redirect};
use crate::declaration::{
    RedirectBackupSnapshot, RedirectConsentSlotForm, RedirectDeclarationError,
    RedirectOutputSlotForms,
};
use crate::error::{
    RedirectError, RedirectErrorCause, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
    RedirectRefusalDetailNarrowing, RedirectReplayDisposition, RedirectReplayedFailureParams,
};
use crate::port::RedirectPortValidationError;

use super::interface::{
    RedirectOutcomeSlotVersion, RedirectPriorSnapshotFormMismatch, RedirectReconcileDeps,
    RedirectReconcileError, RedirectReconcileMember, RedirectReconcileParams,
    RedirectReconcilePayload, RedirectReconciledOutput, RedirectRefusalSettlementError,
    RedirectSettledOutcomeRecordParams, RedirectSettledOutput,
    ValidatedRedirectSettledOutputParams,
};

const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

pub(super) struct PreStoreValidated<'a> {
    pub(super) registered_member: &'a RedirectReconcileMember,
    pub(super) expected_output_forms: RedirectOutputSlotForms,
    pub(super) expected_custodied_slots: Vec<SingleUseCustodySlotForm>,
}

pub(super) struct ReclaimedStageContext<'a> {
    pub(super) deps: &'a RedirectReconcileDeps,
    pub(super) params: &'a RedirectReconcileParams,
    pub(super) registered_member: &'a RedirectReconcileMember,
    pub(super) expected_output_forms: RedirectOutputSlotForms,
    pub(super) expected_custody_count: usize,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) resumed: &'a ResumedInFlightStage,
}

pub(super) struct OutputSettleRequest<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) params: &'a RedirectReconcileParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) outcome_record: IdempotencyOutcomeRecord,
}

pub(super) struct ObservedSettleInputs<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) params: &'a RedirectReconcileParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) resumed: &'a ResumedInFlightStage,
    pub(super) settled_at_unix_millis: u64,
    pub(super) observed_settlement: ObservedServiceSettlement,
}

pub(super) fn validate_pre_store<'a>(
    deps: &'a RedirectReconcileDeps,
    params: &RedirectReconcileParams,
    payload: &RedirectReconcilePayload,
) -> Result<PreStoreValidated<'a>, RedirectReconcileError> {
    let Some(registered_member) = deps.redirect_members.get(&params.redirect_member) else {
        return Err(RedirectReconcileError::UnselectedMember {
            identifier: params.redirect_member,
        });
    };
    if registered_member.declaration.identifier() != params.redirect_member {
        return Err(RedirectReconcileError::UnselectedMember {
            identifier: params.redirect_member,
        });
    }
    if payload.reconcile_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(RedirectReconcileError::ZeroStartTimestamp);
    }

    let expected_output_forms = accept_redirect(
        &RedirectAcceptanceDeps,
        RedirectAcceptanceParams {
            declaration: &registered_member.declaration,
            plan_params: params.redirect_plan_params,
            execution_scope: Some(payload.idempotency_key.execution_scope_kind()),
        },
        payload.input_slot_forms,
    )
    .map_err(RedirectReconcileError::Acceptance)?;

    let payload_snapshot_form = payload
        .prior_snapshot
        .as_deref()
        .map(RedirectBackupSnapshot::form);
    if payload_snapshot_form != payload.input_slot_forms.prior_snapshot {
        return Err(RedirectReconcileError::PriorSnapshotFormMismatch(Box::new(
            RedirectPriorSnapshotFormMismatch {
                declared_slot_form: payload.input_slot_forms.prior_snapshot,
                payload_snapshot_form,
            },
        )));
    }

    let _ = payload
        .authorizing_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_output_forms.active_scope_form.principal_form,
        })
        .map_err(|deployment_error| {
            RedirectReconcileError::ObservePayload(
                RedirectPortValidationError::DeclarationReceipt {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    source: Box::new(RedirectDeclarationError::DeploymentIdentity(
                        deployment_error,
                    )),
                },
            )
        })?;
    let _ = payload
        .scoped_binding
        .verify_receipt(expected_output_forms.active_scope_form.scoped_binding)
        .map_err(|declaration_error| {
            RedirectReconcileError::ObservePayload(
                RedirectPortValidationError::DeclarationReceipt {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    source: Box::new(declaration_error),
                },
            )
        })?;
    if let (Some(snapshot), Some(expected_prior_form)) = (
        payload.prior_snapshot.as_deref(),
        payload.input_slot_forms.prior_snapshot,
    ) {
        let _ = snapshot
            .verify_receipt(expected_prior_form)
            .map_err(|declaration_error| {
                RedirectReconcileError::ObservePayload(
                    RedirectPortValidationError::DeclarationReceipt {
                        expected_slot: RedirectReceiptSlot::InputPriorSnapshot,
                        source: Box::new(declaration_error),
                    },
                )
            })?;
    }

    let expected_custodied_slots = match payload.input_slot_forms.consent_nonce {
        RedirectConsentSlotForm::SagaGoverned => Vec::new(),
        RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => {
            vec![SingleUseCustodySlotForm::RawWrapper(
                nonce_length.into_single_use_form_descriptor(),
            )]
        }
    };

    Ok(PreStoreValidated {
        registered_member,
        expected_output_forms,
        expected_custodied_slots,
    })
}

pub(super) fn custody_slots_conform(
    expected_custodied_slots: &[SingleUseCustodySlotForm],
    resumed: &ResumedInFlightStage,
) -> bool {
    if resumed.in_flight_custody_slots.len() != expected_custodied_slots.len() {
        return false;
    }
    resumed
        .in_flight_custody_slots
        .iter()
        .zip(expected_custodied_slots.iter())
        .all(|(slot, expected_form)| slot.slot_form() == *expected_form)
}

pub(super) fn expect_resumed_output(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageResumedOrReplayResponse>, RedirectReconcileError> {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(RedirectReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn expect_settled_output(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageOutcomeSettledResponse>, RedirectReconcileError> {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(RedirectReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn expect_refusal_settled_output(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageOutcomeSettledResponse>, RedirectRefusalSettlementError> {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(RedirectRefusalSettlementError::UnexpectedStoreOutput {
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) async fn settle_output_record(
    req: OutputSettleRequest<'_>,
) -> Result<Box<StageOutcomeSettledResponse>, RedirectReconcileError> {
    let outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let store_output = call_idempotency_store(
        req.store_deps,
        IdempotencyStoreCallParams {
            identifier: req.params.store_member,
            plan_params: req.params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: req.run_key,
                call_started_at_unix_millis: req.call_started_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: req.stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_form.clone(),
                observed_fact_kind: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: req.stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form,
                    observed_fact_kind: None,
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: req.fencing_token,
                        outcome_record: req.outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| RedirectReconcileError::IdempotencyStore(Box::new(err)))?;

    expect_settled_output(store_output)
}

pub(super) async fn settle_validated_output_product(
    ctx: &ReclaimedStageContext<'_>,
    run_key: StageIdempotencyKey,
    base_settled_at: u64,
    settled_params: ValidatedRedirectSettledOutputParams,
) -> Result<RedirectReconciledOutput, RedirectReconcileError> {
    let settled_output = RedirectSettledOutput::from_validated_output(settled_params);
    let outcome_record = settled_output
        .to_outcome_record(RedirectSettledOutcomeRecordParams {
            namespace: ctx.params.store_plan_params.namespace().clone(),
            stage_key: ctx.stage_key,
            input_fingerprint: ctx.resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: ctx.resumed.recorded_deduplication.clone(),
            fencing_token: ctx.resumed.active_fencing_token,
            settled_at_unix_millis: base_settled_at,
        })
        .map_err(|decl_err| RedirectReconcileError::OutcomeRecordAssembly(Box::new(decl_err)))?;
    let settled = settle_output_record(OutputSettleRequest {
        store_deps: &ctx.deps.idempotency_store,
        params: ctx.params,
        run_key,
        call_started_at_unix_millis: base_settled_at,
        stage_key: ctx.stage_key,
        fencing_token: ctx.resumed.active_fencing_token,
        outcome_record,
    })
    .await?;
    Ok(RedirectReconciledOutput {
        output: settled_output.into_output(),
        active_fencing_token: settled.settled_fencing_token,
        previous_lapsed_token: Some(ctx.resumed.previous_lapsed_token),
        settled_at_unix_millis: settled.settled_at_unix_millis,
        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
    })
}

pub(super) async fn settle_observed_fact_record(
    inputs: ObservedSettleInputs<'_>,
) -> Result<
    (ObservedSettlementOutcome, Box<StageOutcomeSettledResponse>),
    RedirectRefusalSettlementError,
> {
    let fact_kind = inputs.observed_settlement.fact_kind();
    let settled_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: inputs.resumed.active_fencing_token,
            settled_at_unix_millis: inputs.settled_at_unix_millis,
            observation: inputs.observed_settlement.clone(),
        })
        .map_err(|err| {
            RedirectRefusalSettlementError::OutcomeRecordAssembly(Box::new(
                IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
            ))
        })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: inputs.resumed.active_fencing_token,
        settled_at_unix_millis: inputs.settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(inputs.observed_settlement),
    })
    .map_err(|err| {
        RedirectRefusalSettlementError::OutcomeRecordAssembly(Box::new(
            IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
        ))
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: inputs.params.store_plan_params.namespace().clone(),
            stage_key: inputs.stage_key,
            input_fingerprint: inputs.resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: inputs.resumed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|err| RedirectRefusalSettlementError::OutcomeRecordAssembly(Box::new(err)))?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let store_output = call_idempotency_store(
        inputs.store_deps,
        IdempotencyStoreCallParams {
            identifier: inputs.params.store_member,
            plan_params: inputs.params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: inputs.run_key,
                call_started_at_unix_millis: inputs.call_started_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: inputs.stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_form.clone(),
                observed_fact_kind: Some(fact_kind),
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: inputs.stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form,
                    observed_fact_kind: Some(fact_kind),
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: inputs.resumed.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| RedirectRefusalSettlementError::IdempotencyStore(Box::new(err)))?;

    let settled = expect_refusal_settled_output(store_output)?;
    Ok((settled_outcome, settled))
}

pub(super) fn extract_released_single_use(
    settled: &mut StageOutcomeSettledResponse,
    expected_release_count: usize,
) -> Result<Option<SingleUseWrapper>, (usize, usize)> {
    let actual_total = settled.released_unconsumed_inputs.total_slot_count();
    let actual_raw = settled.released_unconsumed_inputs.raw_wrappers.len();
    if actual_total != expected_release_count || actual_raw != expected_release_count {
        return Err((expected_release_count, actual_total));
    }
    Ok(settled
        .released_unconsumed_inputs
        .raw_wrappers
        .drain(..)
        .next()
        .map(|slot| slot.wrapper))
}

pub(super) fn attach_released_single_use_to_value_refusal(
    redirect_error: RedirectError,
    released_single_use: Option<SingleUseWrapper>,
) -> RedirectError {
    let parts = redirect_error.into_parts();
    let recovered = released_single_use.or(parts.unconsumed_single_use);
    match parts.cause {
        RedirectErrorCause::MemberSource(member_source) => {
            RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                member_source,
                unconsumed_single_use: recovered,
            })
        }
        RedirectErrorCause::RefusalDetail(detail) => match detail.into_narrowing() {
            RedirectRefusalDetailNarrowing::Live(live_detail) => {
                RedirectError::from_pre_effect_refusal_detail(
                    RedirectPreEffectRefusalDetailParams {
                        disposition: RedirectPreEffectDisposition::ValueRefusal,
                        detail: live_detail,
                        unconsumed_single_use: recovered,
                    },
                )
            }
            RedirectRefusalDetailNarrowing::ReplayedFailure(outcome) => {
                RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
                    disposition: RedirectReplayDisposition::ValueRefusal,
                    outcome,
                })
            }
        },
    }
}
