//! Store scan/resume output classification, store/stage error mapping, and post-invoke output conformance verification for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, SettlementOutcomeNarrowing, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
    IdempotencyStoreRefusalKind,
};
use idempotency_store_port::port::IdempotencyStoreOutput;

use crate::acceptance::FirstFinderStageAcceptedOutputForms;
use crate::declaration::FirstFinderBootstrapPhase;
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPostEffectDisposition, FirstFinderPreEffectDisposition,
    FirstFinderRecoveryAction, FirstFinderStageError, FirstFinderStageRefusalDetail,
    FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
};
use crate::port::FirstFinderStageOutput;

use super::interface::{ResumeOutputClassification, ScanOutputClassification};
use super::interface_errors::FirstFinderStageReconcileSourceError;
use super::interface_identifiers::FirstFinderReconcileEscalationReason;
use super::interface_outcomes::{
    FirstFinderReconcileEscalationCause, FirstFinderReconcileRecordOutcome,
    FirstFinderSettledFailureSummary, FirstFinderUnresolvableRecord,
    FirstFinderUnresolvableSummary,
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

pub(super) fn map_scan_store_error(
    phase: FirstFinderBootstrapPhase,
    store_error: IdempotencyStoreError,
) -> FirstFinderStageError {
    let payload = match store_error.disposition() {
        IdempotencyStoreDisposition::ValueRefusal => {
            FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                source: Box::new(store_error),
                unconsumed_inputs: None,
            }
        }
        IdempotencyStoreDisposition::PreEffectFailure => {
            FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                source: Box::new(store_error),
                unconsumed_inputs: None,
            }
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            FirstFinderValidatedErrorPayload::PostEffectMemberSource {
                disposition: FirstFinderPostEffectDisposition::SettledPostEffect,
                source: Box::new(store_error),
            }
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            FirstFinderValidatedErrorPayload::PostEffectMemberSource {
                disposition: FirstFinderPostEffectDisposition::AmbiguousInFlight,
                source: Box::new(store_error),
            }
        }
    };
    FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase,
        failed_capability: FirstFinderFailedCapability::DurableJobCustody,
        recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
        payload,
    })
}

pub(super) fn classify_scan_output(
    phase: FirstFinderBootstrapPhase,
    output: IdempotencyStoreOutput,
) -> ScanOutputClassification {
    match output {
        IdempotencyStoreOutput::LapsedRecordsListed(listed) => {
            if listed.table_kind != IdempotencyRecordTableKind::StageLeasesAndOutcomes {
                let source = FirstFinderStageReconcileSourceError::UnexpectedStoreScanTable {
                    actual_table: listed.table_kind,
                };
                return ScanOutputClassification::Failed(FirstFinderStageError::from_validated(
                    FirstFinderValidatedErrorParams {
                        phase,
                        failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                        recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                            disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                            source: Box::new(source),
                            unconsumed_inputs: None,
                        },
                    },
                ));
            }
            ScanOutputClassification::Listed(listed)
        }
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            let source = FirstFinderStageReconcileSourceError::UnexpectedStoreScanOutput {
                expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
                actual_operation: store_output_operation_kind(&other),
            };
            ScanOutputClassification::Failed(FirstFinderStageError::from_validated(
                FirstFinderValidatedErrorParams {
                    phase,
                    failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                    recovery_action: FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                    payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                        disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                        source: Box::new(source),
                        unconsumed_inputs: None,
                    },
                },
            ))
        }
    }
}

pub(super) fn classify_resume_output(
    exec_key: ExecutionStageIdempotencyKey,
    previous_lapsed_token: Option<FencingToken>,
    output: IdempotencyStoreOutput,
) -> ResumeOutputClassification {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => {
            ResumeOutputClassification::Resumed(resp)
        }
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            ResumeOutputClassification::Unresolvable(
                FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box::new(
                    FirstFinderUnresolvableRecord {
                        summary: FirstFinderUnresolvableSummary {
                            stage_key: exec_key.into_stage_idempotency_key(),
                            previous_lapsed_token,
                            reclaimed_fencing_token: None,
                            escalation_reason:
                                FirstFinderReconcileEscalationReason::UnexpectedStoreOutputArm,
                            observed_stage_disposition: None,
                            observed_failed_capability: Some(
                                FirstFinderFailedCapability::DurableJobCustody,
                            ),
                            recommended_recovery_action:
                                FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                            observed_store_disposition: None,
                            observed_store_refusal_kind: None,
                        },
                        cause: FirstFinderReconcileEscalationCause::ProtocolInvariant(
                            FirstFinderReconcileEscalationReason::UnexpectedStoreOutputArm,
                        ),
                    },
                )),
            )
        }
    }
}

pub(super) fn unexpected_saga_key_outcome(
    saga_key: StageIdempotencyKey,
    lapsed_token: FencingToken,
) -> FirstFinderReconcileRecordOutcome {
    FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box::new(
        FirstFinderUnresolvableRecord {
            summary: FirstFinderUnresolvableSummary {
                stage_key: saga_key,
                previous_lapsed_token: Some(lapsed_token),
                reclaimed_fencing_token: None,
                escalation_reason: FirstFinderReconcileEscalationReason::UnexpectedSagaRunKey,
                observed_stage_disposition: None,
                observed_failed_capability: Some(FirstFinderFailedCapability::DurableJobCustody),
                recommended_recovery_action:
                    FirstFinderRecoveryAction::WaitForActiveLeaseOrInspectStore,
                observed_store_disposition: None,
                observed_store_refusal_kind: None,
            },
            cause: FirstFinderReconcileEscalationCause::ProtocolInvariant(
                FirstFinderReconcileEscalationReason::UnexpectedSagaRunKey,
            ),
        },
    ))
}

pub(super) fn classify_resume_store_error(
    exec_key: ExecutionStageIdempotencyKey,
    previous_lapsed_token: Option<FencingToken>,
    store_error: IdempotencyStoreError,
) -> FirstFinderReconcileRecordOutcome {
    if let Some(detail) = store_error.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record) => {
                match observed_record.record().envelope().clone().into_narrowing() {
                    SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome) => {
                        return FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(
                            Box::new(FirstFinderSettledFailureSummary {
                                stage_key: exec_key,
                                observed_outcome,
                            }),
                        );
                    }
                    SettlementOutcomeNarrowing::OutputProducts(_) => {
                        let disposition = store_error.disposition();
                        let refusal_kind = store_error.refusal_kind();
                        return FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(
                            Box::new(FirstFinderUnresolvableRecord {
                                summary: FirstFinderUnresolvableSummary {
                                    stage_key: exec_key.into_stage_idempotency_key(),
                                    previous_lapsed_token,
                                    reclaimed_fencing_token: None,
                                    escalation_reason:
                                        FirstFinderReconcileEscalationReason::StoreResumeFailure,
                                    observed_stage_disposition: None,
                                    observed_failed_capability: Some(
                                        FirstFinderFailedCapability::DurableJobCustody,
                                    ),
                                    recommended_recovery_action:
                                        FirstFinderRecoveryAction::InspectSettledOutcomeRecord,
                                    observed_store_disposition: Some(disposition),
                                    observed_store_refusal_kind: refusal_kind,
                                },
                                cause: FirstFinderReconcileEscalationCause::StoreError(Box::new(
                                    store_error,
                                )),
                            }),
                        );
                    }
                }
            }
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx) => {
                return FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict {
                    stage_key: exec_key,
                    active_fencing_token: ctx.active_fencing_token(),
                };
            }
            IdempotencyStoreRefusalDetail::RecordNotFound(_) => {
                return FirstFinderReconcileRecordOutcome::SkippedRecordAbsent {
                    stage_key: exec_key,
                };
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {}
        }
    }

    let disposition = store_error.disposition();
    let refusal_kind = store_error.refusal_kind();
    let (escalation_reason, recommended_recovery_action) = match refusal_kind {
        Some(IdempotencyStoreRefusalKind::KeyPayloadMismatch) => (
            FirstFinderReconcileEscalationReason::KeyPayloadMismatch,
            FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
        ),
        Some(IdempotencyStoreRefusalKind::SupersededFencingToken) => (
            FirstFinderReconcileEscalationReason::SupersededFencingToken,
            FirstFinderRecoveryAction::ReconcileUnderExistingKey,
        ),
        Some(IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput) => (
            FirstFinderReconcileEscalationReason::AlreadyClaimedSingleUseOutput,
            FirstFinderRecoveryAction::DoNotReclaimConsumedOutput,
        ),
        Some(
            IdempotencyStoreRefusalKind::ReceiptFormRefusal
            | IdempotencyStoreRefusalKind::UnselectedIdentifier,
        ) => (
            FirstFinderReconcileEscalationReason::StoreResumeFailure,
            FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
        ),
        Some(IdempotencyStoreRefusalKind::RecordAlreadySettled) => (
            FirstFinderReconcileEscalationReason::StoreResumeFailure,
            FirstFinderRecoveryAction::InspectSettledOutcomeRecord,
        ),
        Some(
            IdempotencyStoreRefusalKind::LeaseLapsed
            | IdempotencyStoreRefusalKind::RecordNotSettled
            | IdempotencyStoreRefusalKind::LiveLeaseConflict
            | IdempotencyStoreRefusalKind::RecordNotFound
            | IdempotencyStoreRefusalKind::ReplayedFailure,
        )
        | None => (
            FirstFinderReconcileEscalationReason::StoreResumeFailure,
            FirstFinderRecoveryAction::ReconcileUnderExistingKey,
        ),
    };

    FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box::new(
        FirstFinderUnresolvableRecord {
            summary: FirstFinderUnresolvableSummary {
                stage_key: exec_key.into_stage_idempotency_key(),
                previous_lapsed_token,
                reclaimed_fencing_token: None,
                escalation_reason,
                observed_stage_disposition: None,
                observed_failed_capability: Some(FirstFinderFailedCapability::DurableJobCustody),
                recommended_recovery_action,
                observed_store_disposition: Some(disposition),
                observed_store_refusal_kind: refusal_kind,
            },
            cause: FirstFinderReconcileEscalationCause::StoreError(Box::new(store_error)),
        },
    ))
}

pub(super) fn classify_stage_error(
    exec_key: ExecutionStageIdempotencyKey,
    previous_lapsed_token: FencingToken,
    reclaimed_fencing_token: FencingToken,
    stage_error: FirstFinderStageError,
) -> FirstFinderReconcileRecordOutcome {
    if let Some(detail) = stage_error.refusal_detail() {
        match detail {
            FirstFinderStageRefusalDetail::LiveLeaseConflict {
                active_fencing_token,
                ..
            } => {
                return FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict {
                    stage_key: exec_key,
                    active_fencing_token: *active_fencing_token,
                };
            }
            FirstFinderStageRefusalDetail::ReplayedFailure { outcome } => {
                return FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(Box::new(
                    FirstFinderSettledFailureSummary {
                        stage_key: exec_key,
                        observed_outcome: outcome.clone(),
                    },
                ));
            }
            FirstFinderStageRefusalDetail::ReceiptFormRefusal(_)
            | FirstFinderStageRefusalDetail::UnselectedIdentifier { .. }
            | FirstFinderStageRefusalDetail::KeyPayloadMismatch(_)
            | FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {}
        }
    }

    let escalation_reason = match stage_error.refusal_detail() {
        Some(FirstFinderStageRefusalDetail::KeyPayloadMismatch(_)) => {
            FirstFinderReconcileEscalationReason::KeyPayloadMismatch
        }
        Some(FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput { .. }) => {
            FirstFinderReconcileEscalationReason::AlreadyClaimedSingleUseOutput
        }
        Some(
            FirstFinderStageRefusalDetail::ReceiptFormRefusal(_)
            | FirstFinderStageRefusalDetail::UnselectedIdentifier { .. }
            | FirstFinderStageRefusalDetail::LiveLeaseConflict { .. }
            | FirstFinderStageRefusalDetail::ReplayedFailure { .. },
        )
        | None => FirstFinderReconcileEscalationReason::StagePortFailure,
    };

    FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box::new(
        FirstFinderUnresolvableRecord {
            summary: FirstFinderUnresolvableSummary {
                stage_key: exec_key.into_stage_idempotency_key(),
                previous_lapsed_token: Some(previous_lapsed_token),
                reclaimed_fencing_token: Some(reclaimed_fencing_token),
                escalation_reason,
                observed_stage_disposition: Some(stage_error.disposition()),
                observed_failed_capability: Some(stage_error.failed_capability()),
                recommended_recovery_action: stage_error.recovery_action(),
                observed_store_disposition: None,
                observed_store_refusal_kind: None,
            },
            cause: FirstFinderReconcileEscalationCause::StageError(Box::new(stage_error)),
        },
    ))
}

pub(super) fn verify_post_invoke_output_conformance(
    accepted_output_forms: FirstFinderStageAcceptedOutputForms,
    exec_key: ExecutionStageIdempotencyKey,
    reclaimed_fencing_token: FencingToken,
    stage_output: &FirstFinderStageOutput,
) -> bool {
    match stage_output {
        FirstFinderStageOutput::ForegroundCasServed(_) => false,
        FirstFinderStageOutput::BootstrapCompleted(completed) => {
            completed.output_form() == accepted_output_forms.bootstrap_completed()
        }
        FirstFinderStageOutput::BootstrapCheckpointRecorded(checkpoint) => {
            checkpoint.output_form() == accepted_output_forms.bootstrap_checkpoint_recorded()
                && checkpoint.idempotency_key() == exec_key
                && checkpoint.fencing_token() == reclaimed_fencing_token
        }
    }
}
