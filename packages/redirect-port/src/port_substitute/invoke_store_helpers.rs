//! Slot-mapping, store-error mapping, and durable output settlement helpers shared by `invoke_fresh`, `invoke_post_custody`, and `invoke_resume`.

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementFactKind,
    SettlementOutcomeNarrowing, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest,
};

use crate::acceptance::RedirectCompositionRefusal;
use crate::declaration::{
    RedirectBackupBaselineState, RedirectDeclarationError, RedirectOperationKind, RedirectOutput,
    RedirectOutputSlotForms,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPostCustodyMemberErrorParams, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
    RedirectReplayDisposition, RedirectReplayedFailureParams,
};
use crate::reconcile::{
    RedirectOutcomeSlotVersion, RedirectSettledOutcomeRecordParams, RedirectSettledOutput,
    ValidatedRedirectBaselineParts, ValidatedRedirectSettledOutputParams,
};

use super::host_transitions::binding_parts_from_form_and_root;
use super::interface::{RedirectPortSubstitute, RedirectSubstituteMemberError};
use super::interface_substitute::InternalInvokeReturn;

pub(super) const fn store_output_operation_kind(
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

pub(super) const fn receipt_slot_for_acceptance_refusal(
    refusal: &RedirectCompositionRefusal,
) -> RedirectReceiptSlot {
    match refusal {
        RedirectCompositionRefusal::DisallowedExecutionScope { .. } => {
            RedirectReceiptSlot::ExecutionIdempotencyScope
        }
        RedirectCompositionRefusal::ConsentFormOperationDisallowed(_)
        | RedirectCompositionRefusal::PresenceNonceBoundsExceeded(_) => {
            RedirectReceiptSlot::InputConsentNonce
        }
        RedirectCompositionRefusal::MissingPriorSnapshotForTransition { .. }
        | RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle { .. }
        | RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply(_)
        | RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch(_) => {
            RedirectReceiptSlot::InputPriorSnapshot
        }
        RedirectCompositionRefusal::FinalityModeMismatch { .. }
        | RedirectCompositionRefusal::MissingCompensationWiring { .. }
        | RedirectCompositionRefusal::MissingFinalizerWiring { .. }
        | RedirectCompositionRefusal::CrashRepetitionDisallowed { .. }
        | RedirectCompositionRefusal::ScopeTargetScopeMismatch { .. }
        | RedirectCompositionRefusal::ScopeTargetBackupPolicyMismatch { .. }
        | RedirectCompositionRefusal::UnacceptedScope(_)
        | RedirectCompositionRefusal::UnacceptedBackupPolicy(_)
        | RedirectCompositionRefusal::UnacceptedTargetBinding(_)
        | RedirectCompositionRefusal::UnacceptedPrincipalForm(_)
        | RedirectCompositionRefusal::UnacceptedCommitmentScheme(_)
        | RedirectCompositionRefusal::UnacceptedMerkleCodec(_) => {
            RedirectReceiptSlot::InputScopeTarget
        }
    }
}

pub(super) const fn receipt_slot_for_declaration_error(
    error: &RedirectDeclarationError,
) -> RedirectReceiptSlot {
    match error {
        RedirectDeclarationError::ExecutionScopeDisallowedForOperation { .. } => {
            RedirectReceiptSlot::ExecutionIdempotencyScope
        }
        RedirectDeclarationError::ConsentFormDisallowedForOperation { .. }
        | RedirectDeclarationError::ConsentSlotFormMismatch { .. }
        | RedirectDeclarationError::InvalidPresenceNonceDescriptor { .. }
        | RedirectDeclarationError::PresenceNonceLengthOutOfBounds { .. }
        | RedirectDeclarationError::SingleUseWrapper(_) => RedirectReceiptSlot::InputConsentNonce,
        RedirectDeclarationError::BackupSnapshotFormMismatch { .. }
        | RedirectDeclarationError::UnexpectedPriorSnapshotForApply
        | RedirectDeclarationError::MissingPriorSnapshotForTransition { .. }
        | RedirectDeclarationError::InvalidPriorSnapshotLifecycleForOperation { .. } => {
            RedirectReceiptSlot::InputPriorSnapshot
        }
        RedirectDeclarationError::OutputOperationMismatch { .. } => {
            RedirectReceiptSlot::OutputOperation
        }
        RedirectDeclarationError::SecretWrapper(_)
        | RedirectDeclarationError::IdempotencyPrimitive(_)
        | RedirectDeclarationError::DeploymentIdentity(_)
        | RedirectDeclarationError::MerkleCommitment(_)
        | RedirectDeclarationError::UnknownIdentifierName { .. }
        | RedirectDeclarationError::UnknownIdentifierTag { .. }
        | RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { .. }
        | RedirectDeclarationError::PassthroughCountExceedsMaximum { .. }
        | RedirectDeclarationError::InvalidPresentMerkleRootForm { .. }
        | RedirectDeclarationError::ScopeDisallowsDirectoryRoot { .. }
        | RedirectDeclarationError::ScopeRequiresDirectoryRoot { .. }
        | RedirectDeclarationError::NonIrreversibleDeclaration
        | RedirectDeclarationError::UnsupportedFinalityMode { .. }
        | RedirectDeclarationError::EmptyAcceptedSet { .. }
        | RedirectDeclarationError::IncompleteCohesiveOperationSet { .. }
        | RedirectDeclarationError::IncompleteRequiredRelationSet { .. }
        | RedirectDeclarationError::IncompatibleAcceptedTargetBindings { .. }
        | RedirectDeclarationError::InvertedPresenceNonceBounds { .. }
        | RedirectDeclarationError::PostAdmissionRefusalRequired
        | RedirectDeclarationError::ScopedBindingFormMismatch { .. }
        | RedirectDeclarationError::ScopeFormMismatch { .. }
        | RedirectDeclarationError::LoopbackPortMismatch { .. }
        | RedirectDeclarationError::TranscriptLengthOverflow => {
            RedirectReceiptSlot::InputScopeTarget
        }
    }
}

pub(super) fn pre_effect_receipt_refusal(
    expected_slot: RedirectReceiptSlot,
    declaration_error: Option<RedirectDeclarationError>,
    unconsumed_single_use: Option<SingleUseWrapper>,
) -> RedirectError {
    RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
        disposition: RedirectPreEffectDisposition::ValueRefusal,
        detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot,
            declaration_error,
        },
        unconsumed_single_use,
    })
}

pub(super) fn map_store_error_to_redirect_error(
    store_error: IdempotencyStoreError,
    operation: RedirectOperationKind,
    map_record_not_found_to_unrecorded_resume: bool,
) -> RedirectError {
    let mut split = store_error.split_unconsumed_single_use_inputs();
    let recovered_single_use = if split.recovered_inputs.raw_wrappers.is_empty() {
        None
    } else {
        Some(split.recovered_inputs.raw_wrappers.remove(0).wrapper)
    };
    let err = split.error_without_inputs;

    match err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
            return RedirectError::from_pre_effect_refusal_detail(
                RedirectPreEffectRefusalDetailParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    detail: RedirectLiveRefusalDetail::KeyPayloadMismatch,
                    unconsumed_single_use: recovered_single_use,
                },
            );
        }
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
            return RedirectError::from_pre_effect_refusal_detail(
                RedirectPreEffectRefusalDetailParams {
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                    unconsumed_single_use: recovered_single_use,
                },
            );
        }
        Some(IdempotencyStoreRefusalDetail::RecordNotFound(_))
            if map_record_not_found_to_unrecorded_resume =>
        {
            return RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                member_source: Box::new(RedirectSubstituteMemberError::UnrecordedResumeKey {
                    operation,
                }),
                unconsumed_single_use: None,
            });
        }
        Some(IdempotencyStoreRefusalDetail::ReplayedFailure(outcome_record)) => {
            match outcome_record.record().envelope().clone().into_narrowing() {
                SettlementOutcomeNarrowing::ObservedSettlement(observed) => {
                    let disposition = match observed.observation().fact_kind() {
                        ObservedSettlementFactKind::NoEffectObserved => {
                            RedirectReplayDisposition::ValueRefusal
                        }
                        ObservedSettlementFactKind::CounterpartyStateOccupied
                        | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                        | ObservedSettlementFactKind::RevertedOnServiceState => {
                            RedirectReplayDisposition::SettledPostEffectFailure
                        }
                    };
                    return RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
                        disposition,
                        outcome: observed,
                    });
                }
                SettlementOutcomeNarrowing::OutputProducts(_) => {
                    return RedirectError::from_post_custody_member(
                        RedirectPostCustodyMemberErrorParams {
                            disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                            member_source: Box::new(
                                RedirectSubstituteMemberError::StoreOperationFailed(Box::new(err)),
                            ),
                        },
                    );
                }
            }
        }
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
        )
        | None => {}
    }

    match err.disposition() {
        IdempotencyStoreDisposition::ValueRefusal
        | IdempotencyStoreDisposition::PreEffectFailure => {
            RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                    Box::new(err),
                )),
                unconsumed_single_use: recovered_single_use,
            })
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                    Box::new(err),
                )),
            })
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                    Box::new(err),
                )),
            })
        }
    }
}

pub(super) fn build_settled_output(
    output: RedirectOutput,
    expected_forms: &RedirectOutputSlotForms,
) -> Result<RedirectSettledOutput, RedirectDeclarationError> {
    let view = output.verify_receipt(expected_forms)?;
    let snap_view = view.backup_snapshot;
    let binding_parts =
        binding_parts_from_form_and_root(snap_view.form.scoped_binding, snap_view.directory_root)?;
    let baseline_parts = match (
        snap_view.prior_baseline_state,
        snap_view.prior_config_root,
        snap_view.preserved_passthrough_count,
    ) {
        (RedirectBackupBaselineState::PriorAbsent, _, _) => {
            ValidatedRedirectBaselineParts::PriorAbsent
        }
        (
            RedirectBackupBaselineState::PriorPresent,
            Some(prior_root),
            Some(preserved_passthrough_count),
        ) => ValidatedRedirectBaselineParts::PriorPresent {
            prior_root,
            preserved_passthrough_count,
        },
        (RedirectBackupBaselineState::PriorPresent, None, _)
        | (RedirectBackupBaselineState::PriorPresent, Some(_), None) => {
            return Err(RedirectDeclarationError::BackupSnapshotFormMismatch {
                expected_form: snap_view.form,
                actual_form: output.backup_snapshot.form(),
            });
        }
    };
    Ok(RedirectSettledOutput::from_validated_output(
        ValidatedRedirectSettledOutputParams {
            output,
            principal_view: snap_view.authorizing_principal,
            binding_parts,
            baseline_parts,
            applied_config_root: snap_view.applied_config_root,
        },
    ))
}

pub(super) async fn settle_output_to_store(
    sub: &RedirectPortSubstitute,
    idempotency_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    settled_at_unix_millis: u64,
    expected_output_forms: &RedirectOutputSlotForms,
    output: RedirectOutput,
) -> InternalInvokeReturn {
    let settled_output = match build_settled_output(output, expected_output_forms) {
        Ok(s) => s,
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
    let stage_key = idempotency_key.into_stage_idempotency_key();
    let outcome_record =
        match settled_output.to_outcome_record(RedirectSettledOutcomeRecordParams {
            namespace: sub.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            fencing_token,
            settled_at_unix_millis,
        }) {
            Ok(rec) => rec,
            Err(decl_err) => {
                return Err(Box::new(RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::OutcomeRecordAssemblyFailed(Box::new(
                                decl_err,
                            )),
                        ),
                    },
                )));
            }
        };
    let outcome_record_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let store_res = call_idempotency_store(
        &sub.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: sub.store_member,
            plan_params: sub.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: settled_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_record_form.clone(),
                observed_fact_kind: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: outcome_record_form,
                    observed_fact_kind: None,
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
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(_)) => Ok(settled_output.into_output()),
        Ok(
            other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_)),
        ) => Err(Box::new(RedirectError::from_post_custody_member(
            RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(
                    RedirectSubstituteMemberError::UnexpectedStoreResponseArm {
                        expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                        actual_operation: store_output_operation_kind(&other),
                    },
                ),
            },
        ))),
        Err(store_error) => Err(Box::new(RedirectError::from_post_custody_member(
            RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(RedirectSubstituteMemberError::StoreOperationFailed(
                    Box::new(store_error),
                )),
            },
        ))),
    }
}
