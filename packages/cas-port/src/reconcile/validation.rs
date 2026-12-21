//! Pre-store input validation, settled replay verification, and reclaimed in-flight lease invariant verification for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode,
    SettlementOutcomePayload, StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUsePayloadKind, SingleUseWrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, ServiceDeduplicationIdentity,
    SingleUseCustodyValue,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStage, SettledStageReplay,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleRootParams, MerkleCommitmentError, MerkleRootNarrowing,
    MerkleRootProduct, MerkleRootView,
};

use crate::acceptance::{
    CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, accept_cas_forms,
};
use crate::declaration::{
    CasInputSlotName, CasMemberDeclaration, CasOperationKind, CasOutputSlotForms,
    CasReadOnlyOperationKind,
};
use crate::error::CasTicketEligibleRefusalDetail;
use crate::port::{CasInput, CasOperationInput, CasOutput, CasVerifyPreDecodeReceiptParams};

use super::interface::{
    CAS_RECONCILE_OUTCOME_SLOT_INDEX, CasOutcomeSlotFrame, CasOutcomeSlotFrameConstructorParams,
    CasOutcomeSlotSource, CasReconcileDeps, CasReconcileError, CasReconcileParams,
    CasReconcilePayload, CasReconcileRecordViolation, CasReconcileRegisteredMember,
    CasReconcileReplayReport, CasReconcileRetryInputRefusal, CasReconcileRetryMode,
    CasReconcileReturn, CasReconcileSuccessReturn, CasRootTargetedOperationKind,
    RetryInputsValidationReturn,
};

pub(super) struct ValidatedPreStoreContext<'a> {
    pub(super) cas_member: &'a CasReconcileRegisteredMember,
    pub(super) exec_stage_key: ExecutionStageIdempotencyKey,
    pub(super) root_or_evict_op: Option<CasRootTargetedOperationKind>,
    pub(super) expected_cas_output_forms: CasOutputSlotForms,
    pub(super) rerun_decoded_root: Option<CtMerkle512Root>,
}

pub(super) struct ValidatedReclaimedLease {
    pub(super) active_fencing_token: FencingToken,
    pub(super) previous_lapsed_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) recorded_fingerprint: boundary_wrappers::idempotency_primitives::InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) recorded_root: Option<CtMerkle512Root>,
    pub(super) reconstructed_ticket: Option<SingleUseWrapper>,
}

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

pub(super) const fn output_verified_root(output: &CasOutput) -> Option<CtMerkle512Root> {
    match output {
        CasOutput::CommitArtifact(out) => Some(out.committed_artifact.verified_root),
        CasOutput::FinalizeCommit(out) => Some(out.committed_artifact.verified_root),
        CasOutput::CompensateCommit(out) => Some(out.compensated_root),
        CasOutput::PinProject(out) => Some(out.verified_root),
        CasOutput::UnpinProject(out) => Some(out.verified_root),
        CasOutput::EnforceQuotaEviction(_)
        | CasOutput::ServeHit(_)
        | CasOutput::InspectCachePolicy(_) => None,
    }
}

fn operation_input_target_root(input: &CasOperationInput) -> Option<&MerkleRootProduct> {
    match input {
        CasOperationInput::CommitArtifact(inner) => Some(&inner.target_root),
        CasOperationInput::FinalizeCommit(inner) => Some(&inner.target_root),
        CasOperationInput::CompensateCommit(inner) => Some(&inner.target_root),
        CasOperationInput::ServeHit(inner) => Some(&inner.target_root),
        CasOperationInput::PinProject(inner) => Some(&inner.target_root),
        CasOperationInput::UnpinProject(inner) => Some(&inner.target_root),
        CasOperationInput::EnforceQuotaEviction(_) | CasOperationInput::InspectCachePolicy(_) => {
            None
        }
    }
}

fn decode_plaintext_public_ct_root(
    product: &MerkleRootProduct,
) -> Result<CtMerkle512Root, MerkleCommitmentError> {
    let accepted_form = product.form();
    let decoded = product.decode_receipt(DecodeMerkleRootParams { accepted_form })?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => match root.into_narrowing() {
            MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Ok(ct_root),
            MerkleRootNarrowing::Blake3Bao1k(_) => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        },
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
    }
}

fn validate_retry_inputs(
    params: &CasReconcileParams,
    payload: &CasReconcilePayload,
) -> RetryInputsValidationReturn {
    if params.cas_plan_params.operation == CasOperationKind::EnforceQuotaEviction
        && payload.expected_target_root.is_some()
    {
        return Err(CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::PreDecodeRefusal(Box::new(
                CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TargetRoot,
                },
            )),
        )));
    }
    let CasReconcileRetryMode::RerunOnUnknownKey(operation_input) = &payload.retry_mode else {
        return Ok(None);
    };
    let actual_operation = operation_input.operation_kind();
    let expected_operation = params.cas_plan_params.operation;
    if actual_operation != expected_operation {
        return Err(CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::OperationMismatch {
                expected_operation,
                actual_operation,
            },
        )));
    }
    let candidate_input = CasInput {
        operation_input: (**operation_input).clone(),
        single_use_ticket: None,
    };
    candidate_input
        .verify_pre_decode_receipt(CasVerifyPreDecodeReceiptParams { expected_operation })
        .map_err(|detail| {
            CasReconcileError::RetryInputMismatch(Box::new(
                CasReconcileRetryInputRefusal::PreDecodeRefusal(detail),
            ))
        })?;
    let mut projected_forms = candidate_input.input_slot_forms();
    projected_forms.single_use_ticket_form = payload.input_forms.single_use_ticket_form;
    if projected_forms != payload.input_forms {
        return Err(CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::SlotFormsMismatch {
                declared_forms: Box::new(payload.input_forms),
                projected_forms: Box::new(projected_forms),
            },
        )));
    }
    let Some(target_root_product) = operation_input_target_root(operation_input) else {
        return Ok(None);
    };
    let actual_root = decode_plaintext_public_ct_root(target_root_product).map_err(|err| {
        CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::TargetRootDecode(Box::new(err)),
        ))
    })?;
    if let Some(expected_root) = payload.expected_target_root
        && actual_root != expected_root
    {
        return Err(CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::TargetRootMismatch {
                expected_root: Box::new(expected_root),
                actual_root: Box::new(actual_root),
            },
        )));
    }
    Ok(Some(actual_root))
}

pub(super) fn validate_pre_store<'a>(
    deps: &'a CasReconcileDeps,
    params: &CasReconcileParams,
    payload: &CasReconcilePayload,
) -> Result<ValidatedPreStoreContext<'a>, CasReconcileError> {
    let cas_member = match deps.cas_members.get(&params.cas_identifier) {
        Some(member) if member.declaration.identifier() == params.cas_identifier => member,
        Some(_) | None => {
            return Err(CasReconcileError::UnselectedCasMember {
                identifier: params.cas_identifier,
            });
        }
    };
    let store_member = match deps.store_call_deps.members.get(&params.store_identifier) {
        Some(member) if member.declaration.identifier() == params.store_identifier => member,
        Some(_) | None => {
            return Err(CasReconcileError::UnselectedStoreMember {
                identifier: params.store_identifier,
            });
        }
    };
    if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(CasReconcileError::ZeroObservationTimestamp);
    }
    let exec_stage_key = match payload.stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            return Err(CasReconcileError::SagaRunScopeRejected);
        }
        StageIdempotencyKeyNarrowing::Execution(key) => key,
    };
    let root_or_evict_op = match params.cas_plan_params.operation {
        CasOperationKind::ServeHit => {
            return Err(CasReconcileError::ReadOnlyOperationRejected {
                operation: CasReadOnlyOperationKind::ServeHit,
            });
        }
        CasOperationKind::InspectCachePolicy => {
            return Err(CasReconcileError::ReadOnlyOperationRejected {
                operation: CasReadOnlyOperationKind::InspectCachePolicy,
            });
        }
        CasOperationKind::CommitArtifact => Some(CasRootTargetedOperationKind::CommitArtifact),
        CasOperationKind::FinalizeCommit => Some(CasRootTargetedOperationKind::FinalizeCommit),
        CasOperationKind::CompensateCommit => Some(CasRootTargetedOperationKind::CompensateCommit),
        CasOperationKind::PinProject => Some(CasRootTargetedOperationKind::PinProject),
        CasOperationKind::UnpinProject => Some(CasRootTargetedOperationKind::UnpinProject),
        CasOperationKind::EnforceQuotaEviction => None,
    };
    let expected_cas_output_forms = accept_cas_forms(
        &CasAcceptanceDeps {},
        CasAcceptanceParams {
            declaration: cas_member.declaration.clone(),
            plan_params: params.cas_plan_params,
        },
        CasAcceptancePayload {
            input_forms: payload.input_forms,
            requested_execution_scope: Some(payload.stage_key.scope_kind()),
        },
    )
    .map_err(|refusal| CasReconcileError::CasAcceptance(Box::new(refusal)))?;

    if !params
        .store_plan_params
        .admitted_tables()
        .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)
        || !params
            .store_plan_params
            .admitted_operations()
            .contains(&IdempotencyStoreOperationKind::ResumeStageByKey)
    {
        return Err(CasReconcileError::StoreHolderPermissionMissing {
            missing_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        });
    }
    if !params
        .store_plan_params
        .admitted_operations()
        .contains(&IdempotencyStoreOperationKind::SettleStageOutcome)
    {
        return Err(CasReconcileError::StoreHolderPermissionMissing {
            missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        });
    }
    let required_version = cas_member.declaration.outcome_record_version();
    if !store_member
        .declaration
        .supported_record_versions()
        .contains(&required_version)
    {
        return Err(CasReconcileError::UnsupportedStoreRecordVersion { required_version });
    }
    let rerun_decoded_root = validate_retry_inputs(params, payload)?;
    Ok(ValidatedPreStoreContext {
        cas_member,
        exec_stage_key,
        root_or_evict_op,
        expected_cas_output_forms,
        rerun_decoded_root,
    })
}

pub(super) fn validate_settled_replay(
    params: &CasReconcileParams,
    payload: &CasReconcilePayload,
    cas_decl: &CasMemberDeclaration,
    exec_stage_key: ExecutionStageIdempotencyKey,
    expected_cas_output_forms: &CasOutputSlotForms,
    replay: SettledStageReplay,
) -> CasReconcileReturn {
    let record = replay.outcome_record;
    if record.stage_key() != payload.stage_key {
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::StageKeyMismatch {
                expected_key: Box::new(payload.stage_key),
                actual_key: Box::new(record.stage_key()),
            },
        )));
    }
    let expected_version = cas_decl.outcome_record_version();
    if record.record_version() != expected_version {
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::OutcomeRecordVersionMismatch {
                expected_version,
                actual_version: record.record_version(),
            },
        )));
    }
    let encoded_bytes = match record.envelope().payload() {
        SettlementOutcomePayload::ObservedSettlement(_) => {
            return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                CasReconcileRecordViolation::OutcomeSlotLayoutInvalid { slot_count: 0 },
            )));
        }
        SettlementOutcomePayload::OutputProducts { slots } => {
            if slots.len() != 1 {
                return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                    CasReconcileRecordViolation::OutcomeSlotLayoutInvalid {
                        slot_count: slots.len(),
                    },
                )));
            }
            let slot = &slots[0];
            if slot.slot_index() != CAS_RECONCILE_OUTCOME_SLOT_INDEX
                || slot.custody_mode() != OutputSlotCustodyMode::PublicMultiUse
            {
                return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                    CasReconcileRecordViolation::OutcomeSlotLayoutInvalid { slot_count: 1 },
                )));
            }
            slot.encoded_bytes()
        }
    };
    let frame = CasOutcomeSlotFrame::try_new(CasOutcomeSlotFrameConstructorParams {
        source: CasOutcomeSlotSource::EncodedSlot {
            expected_operation: params.cas_plan_params.operation,
            encoded_bytes,
        },
    })
    .map_err(|err| {
        CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::SettledReplayDecode(Box::new(err)),
        ))
    })?;
    let cas_output = frame.into_cas_output();
    if &cas_output.output_slot_forms() != expected_cas_output_forms {
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::OutcomeSlotLayoutInvalid { slot_count: 1 },
        )));
    }
    let record_token = record.fencing_token();
    if cas_output.settled_fencing_token() != Some(record_token) {
        let offending_token = cas_output
            .settled_fencing_token()
            .unwrap_or_else(FencingToken::initial);
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::NonMonotonicFencingGrant {
                previous_lapsed_token: offending_token,
                active_fencing_token: record_token,
            },
        )));
    }
    if let Some(expected_root) = payload.expected_target_root
        && output_verified_root(&cas_output) != Some(expected_root)
    {
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::DeduplicationSchemeOrRootMismatch {
                expected_root: Some(Box::new(expected_root)),
            },
        )));
    }
    Ok(CasReconcileSuccessReturn::SettledOutputReplay(Box::new(
        CasReconcileReplayReport {
            stage_key: exec_stage_key,
            cas_identifier: params.cas_identifier,
            store_identifier: params.store_identifier,
            settled_fencing_token: record_token,
            settled_at_unix_millis: record.settled_at_unix_millis(),
            retention_expires_at_unix_millis: replay.retention_expires_at_unix_millis,
            cas_output,
        },
    )))
}

pub(super) fn validate_reclaimed_in_flight(
    params: &CasReconcileParams,
    payload: &CasReconcilePayload,
    resumed: ResumedInFlightStage,
) -> Result<ValidatedReclaimedLease, CasReconcileError> {
    if resumed.stage_key != payload.stage_key {
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::StageKeyMismatch {
                expected_key: Box::new(payload.stage_key),
                actual_key: Box::new(resumed.stage_key),
            },
        )));
    }
    if !resumed
        .previous_lapsed_token
        .is_superseded_by(resumed.active_fencing_token)
    {
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::NonMonotonicFencingGrant {
                previous_lapsed_token: resumed.previous_lapsed_token,
                active_fencing_token: resumed.active_fencing_token,
            },
        )));
    }
    let recorded_root =
        if params.cas_plan_params.operation == CasOperationKind::EnforceQuotaEviction {
            if resumed.recorded_deduplication.is_some() {
                return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                    CasReconcileRecordViolation::UnexpectedDeduplicationOnRootlessOperation,
                )));
            }
            None
        } else if let Some(dedup) = &resumed.recorded_deduplication {
            match dedup {
                ServiceDeduplicationIdentity::MerkleArtifact { artifact_root } => {
                    match artifact_root.into_narrowing() {
                        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => {
                            if let Some(expected) = payload.expected_target_root
                                && ct_root != expected
                            {
                                return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                                CasReconcileRecordViolation::DeduplicationSchemeOrRootMismatch {
                                    expected_root: Some(Box::new(expected)),
                                },
                            )));
                            }
                            Some(ct_root)
                        }
                        MerkleRootNarrowing::Blake3Bao1k(_) => {
                            return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                                CasReconcileRecordViolation::DeduplicationSchemeOrRootMismatch {
                                    expected_root: payload.expected_target_root.map(Box::new),
                                },
                            )));
                        }
                    }
                }
                ServiceDeduplicationIdentity::ChainIntent { .. }
                | ServiceDeduplicationIdentity::ClaimVoucher { .. }
                | ServiceDeduplicationIdentity::KeyRotation { .. }
                | ServiceDeduplicationIdentity::RegistryDeployment { .. }
                | ServiceDeduplicationIdentity::HostResource { .. } => {
                    return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                        CasReconcileRecordViolation::DeduplicationSchemeOrRootMismatch {
                            expected_root: payload.expected_target_root.map(Box::new),
                        },
                    )));
                }
            }
        } else {
            None
        };

    let expected_count = usize::from(payload.input_forms.single_use_ticket_form.is_some());
    let actual_count = resumed.in_flight_custody_slots.len();
    if actual_count != expected_count {
        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::CustodySlotCountMismatch {
                expected_count,
                actual_count,
            },
        )));
    }
    let reconstructed_ticket =
        if let Some(expected_form) = payload.input_forms.single_use_ticket_form {
            let mut iter = resumed.in_flight_custody_slots.into_iter();
            let Some(slot) = iter.next() else {
                return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                    CasReconcileRecordViolation::CustodySlotCountMismatch {
                        expected_count: 1,
                        actual_count: 0,
                    },
                )));
            };
            let slot_form = slot.slot_form();
            match slot.into_value() {
                SingleUseCustodyValue::RawWrapper(wrapper) => {
                    let actual_form = wrapper.form_descriptor();
                    if actual_form.payload_kind() == SingleUsePayloadKind::Secret
                        && let Some(secret_form) = actual_form.secret_form()
                    {
                        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                            CasReconcileRecordViolation::SecretCustodyForbiddenInPlaintextCas {
                                secret_form,
                            },
                        )));
                    }
                    if actual_form != expected_form {
                        return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                            CasReconcileRecordViolation::CustodyTicketFormMismatch {
                                expected_form: Box::new(expected_form),
                                actual_form: Box::new(actual_form),
                            },
                        )));
                    }
                    let _ = wrapper
                        .inspect_for_receipt(ReceiptInspectionParams {
                            accepted_form: expected_form,
                        })
                        .map_err(|err| {
                            CasReconcileError::ReclaimedRecordViolation(Box::new(
                                CasReconcileRecordViolation::CustodyTicketInspection(err),
                            ))
                        })?;
                    Some(wrapper)
                }
                SingleUseCustodyValue::DeploymentAllocation(_)
                | SingleUseCustodyValue::IssuanceSecret(_)
                | SingleUseCustodyValue::SignedIntent(_)
                | SingleUseCustodyValue::ClaimVoucher(_) => {
                    return Err(CasReconcileError::ReclaimedRecordViolation(Box::new(
                        CasReconcileRecordViolation::NonRawWrapperCustodyProduct {
                            actual_form: Box::new(slot_form),
                        },
                    )));
                }
            }
        } else {
            None
        };

    Ok(ValidatedReclaimedLease {
        active_fencing_token: resumed.active_fencing_token,
        previous_lapsed_token: resumed.previous_lapsed_token,
        granted_at_unix_millis: resumed.granted_at_unix_millis,
        recorded_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
        recorded_deduplication: resumed.recorded_deduplication,
        recorded_root,
        reconstructed_ticket,
    })
}
