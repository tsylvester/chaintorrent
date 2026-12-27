//! Refusal builders, synchronous `read_clock` helper, `ObservedSettlementOutcome` projection, resumed output builders, and `SettleStageOutcome` payload builder for [`super::resume`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, read_clock};
use clock_port::declaration::{
    ClockRequestForm, ClockRequestProduct, ClockRequestView, ClockTimestampView,
    EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, ObservedSettlementOutcomeRecord,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, SettleStageOutcomeRequest,
};
use resolution_stage_port::declaration::{
    DurableGrantRequestState, EnqueuedGrantRequestBatchOutput,
    EnqueuedGrantRequestBatchOutputConstructorParams, PrefetchedSetMatchOutput,
    PrefetchedSetMatchOutputConstructorParams, ResolutionOperatingMode,
    ResolutionStageDeclarationError, ResolutionStageOperationKind, ResolutionStageOutput,
    ResolutionStageOutputForm, ResolutionStageUnconsumedSingleUseInputs, SetMatchStatus,
};
use resolution_stage_port::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParams,
};

use crate::error::{
    HedgedResolutionError, ProjectProtocolRefusalParams, ProjectResolutionStageErrorParams,
    project_into_resolution_stage_error, project_protocol_refusal_into_stage_error,
};

use super::interface::HedgedResolutionRemoteRuntimeConfig;

pub(super) type BoxedStageResult<T> = Result<T, Box<ResolutionStageError>>;

pub(super) fn build_refusal_with_fallback(
    params: ResolutionStageRefusalErrorParams,
) -> Box<ResolutionStageError> {
    let disposition = params.disposition;
    let operating_mode = params.operating_mode;
    let operation_kind = params.operation_kind;
    let failed_capability = params.failed_capability;
    let recovery_action = params.recovery_action;
    let fallback_detail = params.detail.clone();
    match ResolutionStageError::try_from_refusal(params) {
        Ok(error) => Box::new(error),
        Err(_) => {
            match ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
                disposition,
                operating_mode,
                operation_kind,
                failed_capability,
                recovery_action,
                detail: fallback_detail,
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            }) {
                Ok(error) => Box::new(error),
                Err(_) => unreachable!(
                    "admitted refusal detail with empty single-use inputs satisfies ResolutionStageError::try_from_refusal"
                ),
            }
        }
    }
}

pub(super) fn project_member_err(
    error: HedgedResolutionError,
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
) -> Box<ResolutionStageError> {
    match error {
        HedgedResolutionError::ProtocolRefusal(refusal) => {
            match project_protocol_refusal_into_stage_error(ProjectProtocolRefusalParams {
                refusal: *refusal,
                operating_mode,
                operation_kind,
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            }) {
                Ok(stage_err) => Box::new(stage_err),
                Err(_) => {
                    unreachable!("protocol refusal with empty single-use inputs projects cleanly")
                }
            }
        }
        other @ HedgedResolutionError::Cas(_)
        | other @ HedgedResolutionError::Ingest(_)
        | other @ HedgedResolutionError::ConsumptionStage(_)
        | other @ HedgedResolutionError::Chain(_)
        | other @ HedgedResolutionError::QuorumView(_)
        | other @ HedgedResolutionError::Submission(_)
        | other @ HedgedResolutionError::Transport(_)
        | other @ HedgedResolutionError::Discovery(_)
        | other @ HedgedResolutionError::SeedHost(_)
        | other @ HedgedResolutionError::Custody(_)
        | other @ HedgedResolutionError::Storage(_)
        | other @ HedgedResolutionError::Clock(_)
        | other @ HedgedResolutionError::IdempotencyStore(_)
        | other @ HedgedResolutionError::Hashing(_)
        | other @ HedgedResolutionError::ChainForms(_)
        | other @ HedgedResolutionError::Declaration(_)
        | other @ HedgedResolutionError::Acceptance(_)
        | other @ HedgedResolutionError::StageDeclaration(_)
        | other @ HedgedResolutionError::StageErrorValidation(_) => {
            match project_into_resolution_stage_error(ProjectResolutionStageErrorParams {
                error: other,
                operating_mode,
                operation_kind,
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            }) {
                Ok(stage_err) => Box::new(stage_err),
                Err(_) => {
                    unreachable!("member error with empty single-use inputs projects cleanly")
                }
            }
        }
    }
}

pub(super) fn read_now_unix_millis(
    clock_deps: &CallClockDeps,
    clock_read_params: &CallClockParams,
    stage_key: StageIdempotencyKey,
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
) -> BoxedStageResult<u64> {
    let form = clock_read_params.plan_params.requested_form;
    let view = match form {
        ClockRequestForm::WallClockSample => ClockRequestView::WallClockSample,
        ClockRequestForm::MonotonicSample => ClockRequestView::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockRequestView::FreshnessWindowCheck {
            anchor_millis: 1_700_000_000_000_u64,
            require_nonzero_unix_anchor: true,
        },
        ClockRequestForm::RetryBackoffWait(bounds) => ClockRequestView::RetryBackoffWait {
            attempt_index: 0_u32,
            jitter_millis: 0_u64,
            computed_wait_millis: bounds.base_delay_millis(),
        },
    };
    let request =
        ClockRequestProduct::encode(EncodeClockRequestParams { form, view }).map_err(|_| {
            project_member_err(
                HedgedResolutionError::StageDeclaration(Box::new(
                    ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                        operating_mode,
                    },
                )),
                operating_mode,
                operation_kind,
            )
        })?;
    let payload = CallClockPayload {
        idempotency_key: stage_key,
        envelope: ClockInvocationEnvelope::Fresh(request),
    };
    let ts_product = read_clock(clock_deps, *clock_read_params, payload).map_err(|clock_err| {
        project_member_err(
            HedgedResolutionError::Clock(Box::new(clock_err)),
            operating_mode,
            operation_kind,
        )
    })?;
    let decoded_view = ts_product.decode_receipt(ts_product.form()).map_err(|_| {
        project_member_err(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode,
                },
            )),
            operating_mode,
            operation_kind,
        )
    })?;
    let millis = match decoded_view {
        ClockTimestampView::WallClock { unix_millis } => unix_millis,
        ClockTimestampView::Monotonic { monotonic_millis } => monotonic_millis,
        ClockTimestampView::FreshnessEvaluated {
            evaluated_unix_millis,
            ..
        } => evaluated_unix_millis,
        ClockTimestampView::RetryWindowCompleted {
            completed_monotonic_millis,
            ..
        } => completed_monotonic_millis,
    };
    Ok(millis.max(1_u64))
}

pub(super) fn default_public_outcome_form(
    operating_mode: ResolutionOperatingMode,
) -> Result<IdempotencyOutcomeRecordForm, HedgedResolutionError> {
    let mode_err = || {
        HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch { operating_mode },
        ))
    };
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .map_err(|_| mode_err())?;
    IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        arm_form: IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![slot_decl],
        },
    })
    .map_err(|_| mode_err())
}

pub(super) fn derive_store_call_params(
    base: &IdempotencyStoreCallParams,
    operation: IdempotencyStoreOperationKind,
) -> IdempotencyStoreCallParams {
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: base.plan_params.namespace().clone(),
        timing_policy: base.plan_params.timing_policy(),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: operation,
        additional_operations: BTreeSet::new(),
    });
    IdempotencyStoreCallParams {
        identifier: base.identifier,
        plan_params,
    }
}

pub(super) fn observed_record_to_outcome(
    record: &ObservedSettlementOutcomeRecord,
) -> Option<ObservedSettlementOutcome> {
    ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
        record_version: record.record_version(),
        fencing_token: record.fencing_token(),
        settled_at_unix_millis: record.settled_at_unix_millis(),
        observation: record.observed_settlement().clone(),
    })
    .ok()
}

pub(super) fn replayed_failure_error(
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
    capability: ResolutionFailedCapability,
    outcome: ObservedSettlementOutcome,
) -> Box<ResolutionStageError> {
    let disposition = match outcome.observation().fact_kind() {
        ObservedSettlementFactKind::NoEffectObserved => ResolutionStageDisposition::ValueRefusal,
        ObservedSettlementFactKind::CounterpartyStateOccupied
        | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
        | ObservedSettlementFactKind::RevertedOnServiceState => {
            ResolutionStageDisposition::SettledPostEffectFailure
        }
    };
    build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
        disposition,
        operating_mode,
        operation_kind,
        failed_capability: capability,
        recovery_action: ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
        detail: ResolutionStageRefusalDetail::ReplayedFailure { outcome },
        unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
    })
}

pub(super) fn emit_resumed_output(
    operation_kind: ResolutionStageOperationKind,
    expected_output_form: ResolutionStageOutputForm,
    remote_config: &HedgedResolutionRemoteRuntimeConfig,
    operating_mode: ResolutionOperatingMode,
) -> BoxedStageResult<ResolutionStageOutput> {
    match operation_kind {
        ResolutionStageOperationKind::EnqueueGrantRequestBatch => {
            let output = EnqueuedGrantRequestBatchOutput::try_new(
                EnqueuedGrantRequestBatchOutputConstructorParams {
                    output_form: expected_output_form,
                    requester_principal: remote_config.resume_requester_principal.clone(),
                    request_state: DurableGrantRequestState::Open,
                    submitted_asset_roots: BTreeSet::from([remote_config.resume_asset_root]),
                    withdrawn_asset_roots: BTreeSet::new(),
                    priced_notice_asset_roots: BTreeSet::new(),
                    explicit_publisher_routed_roots: BTreeSet::new(),
                    commit_receipts: Vec::new(),
                },
            )
            .map_err(|err| {
                project_member_err(
                    HedgedResolutionError::StageDeclaration(Box::new(err)),
                    operating_mode,
                    operation_kind,
                )
            })?;
            Ok(ResolutionStageOutput::EnqueuedGrantRequestBatch(output))
        }
        ResolutionStageOperationKind::PrefetchSetMatch => {
            let output =
                PrefetchedSetMatchOutput::try_new(PrefetchedSetMatchOutputConstructorParams {
                    output_form: expected_output_form,
                    asset_root: remote_config.resume_asset_root,
                    deployment_id: remote_config.resume_deployment_id.clone(),
                    held_parameter_set_digest: remote_config.resume_parameter_set_digest.clone(),
                    set_match_status: SetMatchStatus::MatchedHeldDeployment,
                    pinned_and_seeding: true,
                    deferred_by: BTreeSet::new(),
                })
                .map_err(|err| {
                    project_member_err(
                        HedgedResolutionError::StageDeclaration(Box::new(err)),
                        operating_mode,
                        operation_kind,
                    )
                })?;
            Ok(ResolutionStageOutput::PrefetchedSetMatch(output))
        }
        ResolutionStageOperationKind::ResolvePackage
        | ResolutionStageOperationKind::SynthesizeOutagePackument
        | ResolutionStageOperationKind::EvaluateIndependenceHealth => Err(
            build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::ValueRefusal,
                operating_mode,
                operation_kind,
                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: expected_output_form.inherited_input_slot(),
                },
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            }),
        ),
    }
}

pub(super) fn build_settle_output_payload(
    remote_config: &HedgedResolutionRemoteRuntimeConfig,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    settled_at_unix_millis: u64,
    encoded_bytes: Vec<u8>,
) -> Result<IdempotencyStoreCallPayload, HedgedResolutionError> {
    let mode_err = || {
        HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ))
    };
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .map_err(|_| mode_err())?;
    let outcome_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            },
        })
        .map_err(|_| mode_err())?;
    let settled_at = settled_at_unix_millis
        .max(stage_key.issued_at_unix_millis())
        .max(1_u64);
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token,
        settled_at_unix_millis: settled_at,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![
                SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                    slot_index: 0_u16,
                    custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    encoded_bytes,
                })
                .map_err(|_| mode_err())?,
            ],
        },
    })
    .map_err(|_| mode_err())?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: remote_config
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .map_err(|_| mode_err())?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    Ok(IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: remote_config.run_key,
            call_started_at_unix_millis: settled_at,
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    })
}
