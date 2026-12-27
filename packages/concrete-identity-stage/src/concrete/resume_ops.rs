//! `ResumeByKey` lapsed-lease continuation, monotonic fencing enforcement, inner custody/submission reconciliation, and settled replay for [`AccountLifecycleStage`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use custody_port::reconcile::{CustodyReconcileError, CustodyUnresolvableCause, reconcile_custody};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyStoreInputForm, ObservedSettlementOutcomeRecord,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};
use identity_stage_port::declaration::{
    IdentityStageOperationKind, IdentityStageOutput, IdentityStagePlanParameters,
    IdentityStageUnconsumedInputs,
};
use identity_stage_port::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageSettledOrInFlightRefusalDetail,
    IdentityStageSettledOrInFlightRefusalParams,
};
use submission_port::reconcile::{SubmissionReconcileError, reconcile_submission_lapsed_lease};

use crate::declaration::account_lifecycle_output_form_bundle;
use crate::error::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
    RestoreFsmRefusal, RestoreFsmState,
};

use super::interface::AccountLifecycleStage;
use super::store_helpers::{
    SettleStageOutputParams, build_replayed_output, build_stage_expected_outcome_form,
    build_stage_input_fingerprint, extract_observed_outcome, read_wall_clock_unix_millis,
    settle_stage_output,
};

fn map_store_error_for_resume(
    operation: IdentityStageOperationKind,
    store_err: IdempotencyStoreError,
) -> IdentityStageError {
    if let Some(detail) = store_err.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return IdentityStageError::settled_or_in_flight_refusal(
                    IdentityStageSettledOrInFlightRefusalParams {
                        detail:
                            IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                        failed_capability: IdentityStageFailedCapability::from_operation_kind(
                            operation,
                        ),
                    },
                );
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return IdentityStageError::pre_effect_refusal(
                    IdentityStagePreEffectRefusalParams {
                        detail: IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    },
                );
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed) => {
                let cloned = (**observed).clone();
                if let Some(outcome) = extract_observed_outcome(cloned) {
                    return IdentityStageError::settled_or_in_flight_refusal(
                        IdentityStageSettledOrInFlightRefusalParams {
                            detail: IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                                outcome,
                            },
                            failed_capability: IdentityStageFailedCapability::from_operation_kind(
                                operation,
                            ),
                        },
                    );
                }
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {}
        }
    }
    let split = store_err.split_unconsumed_single_use_inputs();
    drop(split.recovered_inputs);
    IdentityLifecycleError::IdempotencyStore(Box::new(split.error_without_inputs))
        .into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        })
}

fn map_custody_reconcile_err(err: CustodyReconcileError) -> IdentityLifecycleError {
    match err {
        CustodyReconcileError::CustodyLiveLeaseConflict(custody_err) => {
            IdentityLifecycleError::Custody(Box::new(custody_err))
        }
        CustodyReconcileError::DefinitiveNoEffectSettled(definitive) => {
            let parts = definitive.into_parts();
            drop(parts.released_single_use_inputs);
            IdentityLifecycleError::Custody(Box::new(parts.custody_error))
        }
        CustodyReconcileError::SettledPostEffectObserved(settled) => {
            IdentityLifecycleError::Custody(Box::new(settled.custody_error))
        }
        CustodyReconcileError::UnresolvableInFlight(unresolvable) => match unresolvable.cause {
            CustodyUnresolvableCause::PortAmbiguous(custody_err) => {
                IdentityLifecycleError::Custody(Box::new(custody_err))
            }
            CustodyUnresolvableCause::OutputConformance(_) => {
                IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed)
            }
        },
        CustodyReconcileError::IdempotencyStore(store_err) => {
            let split = store_err.split_unconsumed_single_use_inputs();
            drop(split.recovered_inputs);
            IdentityLifecycleError::IdempotencyStore(Box::new(split.error_without_inputs))
        }
        CustodyReconcileError::SettlementStoreAfterCustodyFailure(compound) => {
            let split = compound.store_error.split_unconsumed_single_use_inputs();
            drop(split.recovered_inputs);
            IdentityLifecycleError::IdempotencyStore(Box::new(split.error_without_inputs))
        }
        CustodyReconcileError::ZeroStartTimestamp
        | CustodyReconcileError::UnselectedCustodyMember { .. }
        | CustodyReconcileError::ReadOnlyOperationUnsupported { .. }
        | CustodyReconcileError::ExecutionKeyScopeMismatch { .. }
        | CustodyReconcileError::VerificationExpectationOperationMismatch { .. }
        | CustodyReconcileError::CustodyAcceptance(_)
        | CustodyReconcileError::IneligibleCustodiedSlot { .. }
        | CustodyReconcileError::IncompatibleExpectedOutcomeForm { .. }
        | CustodyReconcileError::UnsupportedOutcomeRecordVersion { .. }
        | CustodyReconcileError::UnexpectedStoreOutputVariant { .. }
        | CustodyReconcileError::DeduplicationIdentityMismatch { .. }
        | CustodyReconcileError::IdempotencyPrimitive(_)
        | CustodyReconcileError::IdempotencyDeclaration(_) => {
            IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::InvalidStateTransition {
                from_state: RestoreFsmState::CrashResumeAndRoleGate,
                to_state: RestoreFsmState::ActiveSignerAudit,
            })
        }
    }
}

fn map_submission_reconcile_err(err: SubmissionReconcileError) -> IdentityLifecycleError {
    match err {
        SubmissionReconcileError::Submission(sub_err) => {
            let split = sub_err.into_recovery_split();
            drop(split.unconsumed_signed_intent);
            IdentityLifecycleError::Submission(Box::new(split.error_without_input))
        }
        SubmissionReconcileError::IdempotencyStore(store_err) => {
            let split = store_err.split_unconsumed_single_use_inputs();
            drop(split.recovered_inputs);
            IdentityLifecycleError::IdempotencyStore(Box::new(split.error_without_inputs))
        }
        SubmissionReconcileError::Declaration(_)
        | SubmissionReconcileError::Composition(_)
        | SubmissionReconcileError::IdempotencyPrimitive(_)
        | SubmissionReconcileError::IdempotencyStoreDeclaration(_)
        | SubmissionReconcileError::IntentAndVoucherForms(_)
        | SubmissionReconcileError::UnknownIdentifierName { .. }
        | SubmissionReconcileError::NonIrreversibleOperationDisallowed { .. }
        | SubmissionReconcileError::ZeroCallStartTimestamp
        | SubmissionReconcileError::UnselectedSubmissionMember { .. }
        | SubmissionReconcileError::MemberDeclarationIdentifierMismatch { .. }
        | SubmissionReconcileError::OutcomeRecordVersionNotEmitted { .. }
        | SubmissionReconcileError::StoreHolderAuthorityInsufficient { .. }
        | SubmissionReconcileError::DeduplicationChainMismatch { .. }
        | SubmissionReconcileError::UnexpectedSponsorSlotOnInput { .. }
        | SubmissionReconcileError::MissingRerunSponsorSlot { .. }
        | SubmissionReconcileError::SponsorSlotFormMismatch { .. }
        | SubmissionReconcileError::SponsorSlotDeduplicationMismatch { .. }
        | SubmissionReconcileError::QuotaActionDisallowed { .. }
        | SubmissionReconcileError::StoreOutputOperationMismatch { .. }
        | SubmissionReconcileError::RecordedDeduplicationMismatch
        | SubmissionReconcileError::CustodySlotContractInvalid { .. }
        | SubmissionReconcileError::CustodySignedIntentFormMismatch { .. }
        | SubmissionReconcileError::CustodyDeduplicationMismatch
        | SubmissionReconcileError::UnexpectedReleasedCustody { .. }
        | SubmissionReconcileError::PortResponseIdentityMismatch { .. }
        | SubmissionReconcileError::PortResponseDeduplicationMismatch
        | SubmissionReconcileError::PortReceiptFormDisallowed { .. }
        | SubmissionReconcileError::PortReceiptFundingMismatch { .. }
        | SubmissionReconcileError::PortReceiptTierBelowMinimum { .. }
        | SubmissionReconcileError::PortTimestampPrecedesKeyIssue { .. }
        | SubmissionReconcileError::RerunReturnedAbsent => {
            IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
        }
    }
}

pub(super) async fn execute_resume_invocation(
    stage: &AccountLifecycleStage,
    plan_params: IdentityStagePlanParameters,
    idempotency_key: ExecutionStageIdempotencyKey,
) -> Result<IdentityStageOutput, IdentityStageError> {
    let op = plan_params.operation_kind();
    let stage_key = idempotency_key.into_stage_idempotency_key();
    let output_form_bundle = account_lifecycle_output_form_bundle(&plan_params).map_err(|err| {
        IdentityLifecycleError::StageDeclaration(err).into_identity_stage_error(
            IdentityLifecycleProjectionParams {
                operation: op,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            },
        )
    })?;

    let call_started_at_unix_millis = read_wall_clock_unix_millis(
        &stage.deps.clock,
        stage.runtime_config.clock_read_params,
        stage_key,
    )
    .map_err(|err| {
        err.into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation: op,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        })
    })?;

    let expected_outcome_form = build_stage_expected_outcome_form().map_err(|err| {
        err.into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation: op,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        })
    })?;
    let (expected_fp_record, _) = build_stage_input_fingerprint(op, stage_key).map_err(|err| {
        err.into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation: op,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        })
    })?;

    let resume_out = call_idempotency_store(
        &stage.deps.idempotency_store,
        stage.runtime_config.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage.runtime_config.run_key,
                call_started_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: stage_key.scope_kind(),
                custodied_input_slots: Vec::new(),
                expected_outcome_form: expected_outcome_form.clone(),
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind: stage_key.scope_kind(),
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form: expected_outcome_form.clone(),
                },
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key,
                    expected_fingerprint: Some(expected_fp_record.composite_fingerprint()),
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await
    .map_err(|store_err| map_store_error_for_resume(op, store_err))?;

    let reclaimed = match resume_out {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => match resp.decision {
            StageResumeDecision::SettledReplay(settled) => {
                match ObservedSettlementOutcomeRecord::classify(settled.outcome_record) {
                    ClassifiedOutcomeRecord::OutputProducts(_) => {
                        return build_replayed_output(
                            &stage.runtime_config.resume_defaults,
                            &plan_params,
                            output_form_bundle,
                        )
                        .map_err(|err| {
                            err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                                operation: op,
                                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                            })
                        });
                    }
                    ClassifiedOutcomeRecord::ObservedSettlement(observed) => {
                        return match extract_observed_outcome(*observed) {
                            Some(outcome) => {
                                Err(IdentityStageError::settled_or_in_flight_refusal(
                                    IdentityStageSettledOrInFlightRefusalParams {
                                        detail:
                                            IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                                                outcome,
                                            },
                                        failed_capability:
                                            IdentityStageFailedCapability::from_operation_kind(op),
                                    },
                                ))
                            }
                            None => Err(IdentityLifecycleError::LifecycleStage(
                                LifecycleStageRefusal::MissingInFlightCheckpoint,
                            )
                            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                                operation: op,
                                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                            })),
                        };
                    }
                }
            }
            StageResumeDecision::ReclaimedInFlight(reclaimed) => reclaimed,
        },
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            return Err(IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            )
            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation: op,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            }));
        }
    };

    if reclaimed.active_fencing_token <= reclaimed.previous_lapsed_token {
        drop(reclaimed.in_flight_custody_slots);
        return Err(IdentityStageError::settled_or_in_flight_refusal(
            IdentityStageSettledOrInFlightRefusalParams {
                detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                failed_capability: IdentityStageFailedCapability::from_operation_kind(op),
            },
        ));
    }
    drop(reclaimed.in_flight_custody_slots);

    match op {
        IdentityStageOperationKind::RecoverIdentity
        | IdentityStageOperationKind::UpgradeCustodyInPlace
        | IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
            if let (Some(reconcile_deps), Some((r_params, r_payload))) = (
                stage.deps.custody_reconcile.as_ref(),
                stage.runtime_config.custody_reconcile_config.clone(),
            ) {
                let _ = reconcile_custody(reconcile_deps, r_params, r_payload)
                    .await
                    .map_err(|err| {
                        map_custody_reconcile_err(err).into_identity_stage_error(
                            IdentityLifecycleProjectionParams {
                                operation: op,
                                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                            },
                        )
                    })?;
            }
        }
        IdentityStageOperationKind::BindIdentity
        | IdentityStageOperationKind::RegisterEnvelopeKeys
        | IdentityStageOperationKind::RotatePqKeyCommitment
        | IdentityStageOperationKind::AdmitDevice
        | IdentityStageOperationKind::RescopeDevice
        | IdentityStageOperationKind::RevokeDevice
        | IdentityStageOperationKind::RotateAuthority => {
            if let (Some(reconcile_deps), Some((r_params, r_payload))) = (
                stage.deps.submission_reconcile.as_ref(),
                stage.runtime_config.submission_reconcile_config.clone(),
            ) {
                let _ = reconcile_submission_lapsed_lease(reconcile_deps, r_params, r_payload)
                    .await
                    .map_err(|err| {
                        map_submission_reconcile_err(err).into_identity_stage_error(
                            IdentityLifecycleProjectionParams {
                                operation: op,
                                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                            },
                        )
                    })?;
            }
        }
        IdentityStageOperationKind::CoordinateQ17gPairing => {}
    }

    settle_stage_output(
        stage,
        SettleStageOutputParams {
            stage_key,
            operation: op,
            active_fencing_token: reclaimed.active_fencing_token,
            input_fingerprint: reclaimed.recorded_fingerprint.composite_fingerprint(),
            fallback_timestamp_millis: call_started_at_unix_millis,
        },
    )
    .await?;

    build_replayed_output(
        &stage.runtime_config.resume_defaults,
        &plan_params,
        output_form_bundle,
    )
    .map_err(|err| {
        err.into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation: op,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        })
    })
}
