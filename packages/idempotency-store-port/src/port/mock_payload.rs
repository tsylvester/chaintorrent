//! Reusable `test-support` builders for top-level port call parameter and payload types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreInputForm, IdempotencyStorePlanParams, InputFingerprintRecordOverrides,
    InputFingerprintSlotOverrides, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationOverrides, SagaRunProgressRecordOverrides,
    SagaStageProgressEntryOverrides, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityOverrides, SingleUseCustodySlot, SingleUseCustodySlotOverrides,
    build_idempotency_outcome_record, build_idempotency_outcome_record_form,
    build_idempotency_store_plan_params, build_input_fingerprint_record,
    build_input_fingerprint_slot, build_outcome_output_slot_declaration,
    build_saga_run_progress_record, build_saga_stage_progress_entry,
    build_service_deduplication_identity, build_single_use_custody_slot,
};

use super::interface::{
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePortParams,
    SagaCheckpointTransition,
};
use super::mock_envelopes::build_idempotency_store_input;
use super::mock_saga_and_envelopes::{
    CheckpointSagaRunRequestOverrides, ListLapsedRecordsRequestOverrides,
    PurgeExpiredRecordsRequestOverrides, build_checkpoint_saga_run_request,
    build_list_lapsed_records_request, build_purge_expired_records_request,
};
use super::mock_stage::{
    AcquireStageLeaseRequestOverrides, ResumeStageByKeyRequestOverrides,
    build_acquire_stage_lease_request, build_resume_stage_by_key_request,
    default_custody_slot_form, outcome_form_for_record,
};
use super::mock_stage_settle_and_claim::{
    ClaimSingleUseOutputsRequestOverrides, RenewStageLeaseRequestOverrides,
    SettleStageOutcomeRequestOverrides, build_claim_single_use_outputs_request,
    build_renew_stage_lease_request, build_settle_stage_outcome_request,
};

/// Optional field overrides for [`build_idempotency_store_port_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePortParamsOverrides {
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds a valid [`IdempotencyStorePortParams`].
#[must_use]
pub fn build_idempotency_store_port_params(
    overrides: IdempotencyStorePortParamsOverrides,
) -> IdempotencyStorePortParams {
    IdempotencyStorePortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_idempotency_store_plan_params(Default::default())),
    }
}

fn input_form_for_input(input: &IdempotencyStoreInput) -> IdempotencyStoreInputForm {
    match input {
        IdempotencyStoreInput::AcquireStageLease(req) => {
            IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind: req.stage_key.scope_kind(),
                fingerprint_slots: req.input_fingerprint.slot_forms(),
                custody_slots: req
                    .single_use_custody_inputs
                    .iter()
                    .map(SingleUseCustodySlot::slot_form)
                    .collect(),
                deduplication_form: req
                    .deduplication_identity
                    .as_ref()
                    .map(ServiceDeduplicationIdentity::form_descriptor),
                expected_outcome_form: req.expected_outcome_form.clone(),
            }
        }
        IdempotencyStoreInput::ResumeStageByKey(req) => {
            IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: req.stage_key.scope_kind(),
                custodied_input_slots: Vec::new(),
                expected_outcome_form: req
                    .expected_outcome_form
                    .clone()
                    .unwrap_or_else(|| build_idempotency_outcome_record_form(Default::default())),
            }
        }
        IdempotencyStoreInput::RenewStageLease(req) => IdempotencyStoreInputForm::RenewStageLease {
            scope_kind: req.stage_key.scope_kind(),
        },
        IdempotencyStoreInput::SettleStageOutcome(req) => {
            let observed_fact_kind = match req.outcome_record.envelope().payload() {
                SettlementOutcomePayload::OutputProducts { .. } => None,
                SettlementOutcomePayload::ObservedSettlement(observed) => {
                    Some(observed.fact_kind())
                }
            };
            IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: req.outcome_record.stage_key().scope_kind(),
                record_version: req.outcome_record.record_version(),
                outcome_form: outcome_form_for_record(&req.outcome_record),
                observed_fact_kind,
            }
        }
        IdempotencyStoreInput::ClaimSingleUseOutputs(req) => {
            let claimed_output_slots: Vec<_> = req
                .requested_slots
                .iter()
                .filter_map(OutcomeOutputSlotDeclaration::single_use_custody_form)
                .collect();
            IdempotencyStoreInputForm::ClaimSingleUseOutputs {
                scope_kind: req.stage_key.scope_kind(),
                claimed_output_slots: if claimed_output_slots.is_empty() {
                    vec![default_custody_slot_form(true)]
                } else {
                    claimed_output_slots
                },
            }
        }
        IdempotencyStoreInput::CheckpointSagaRun(req) => match &req.transition {
            SagaCheckpointTransition::InitialGrant(rec)
            | SagaCheckpointTransition::FencedUpdate(rec) => {
                let compensable_stage_count = u16::try_from(rec.compensable_stages().len())
                    .expect("compensable stages bounded to 64 fit in u16");
                IdempotencyStoreInputForm::CheckpointSagaRun {
                    scope_kind: rec.run_key().scope_kind(),
                    record_version: rec.record_version(),
                    compensable_stage_count,
                }
            }
            SagaCheckpointTransition::ReclaimLapsed { run_key } => {
                IdempotencyStoreInputForm::CheckpointSagaRun {
                    scope_kind: run_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    compensable_stage_count: 1_u16,
                }
            }
        },
        IdempotencyStoreInput::ListLapsedRecords(req) => {
            IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: req.table_kind,
                max_records: req.batch_limit,
            }
        }
        IdempotencyStoreInput::PurgeExpiredRecords(req) => {
            IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind: req.table_kind,
                max_records: req.batch_limit,
            }
        }
    }
}

fn build_input_for_form(form: &IdempotencyStoreInputForm) -> IdempotencyStoreInput {
    match form {
        IdempotencyStoreInputForm::AcquireStageLease {
            scope_kind,
            fingerprint_slots,
            custody_slots,
            deduplication_form,
            expected_outcome_form,
        } => {
            let stage_key =
                build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(*scope_kind),
                    ..Default::default()
                });
            let input_fingerprint = if fingerprint_slots.is_empty() {
                None
            } else {
                let slots = fingerprint_slots
                    .iter()
                    .enumerate()
                    .map(|(idx, slot_form)| {
                        build_input_fingerprint_slot(InputFingerprintSlotOverrides {
                            slot_index: Some(
                                u16::try_from(idx).expect("fingerprint slot index fits in u16"),
                            ),
                            slot_form: Some(*slot_form),
                            slot_digest: None,
                        })
                    })
                    .collect();
                Some(build_input_fingerprint_record(
                    InputFingerprintRecordOverrides {
                        composite_fingerprint: None,
                        slots: Some(slots),
                    },
                ))
            };
            let single_use_custody_inputs = custody_slots
                .iter()
                .enumerate()
                .map(|(idx, slot_form)| {
                    build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                        slot_index: Some(
                            u16::try_from(idx).expect("custody slot index fits in u16"),
                        ),
                        slot_form: Some(*slot_form),
                        value: None,
                    })
                })
                .collect();
            IdempotencyStoreInput::AcquireStageLease(Box::new(build_acquire_stage_lease_request(
                AcquireStageLeaseRequestOverrides {
                    stage_key: Some(stage_key),
                    input_fingerprint,
                    single_use_custody_inputs: Some(single_use_custody_inputs),
                    deduplication_identity: Some(deduplication_form.map(|dedup_form| {
                        build_service_deduplication_identity(
                            ServiceDeduplicationIdentityOverrides {
                                form: Some(dedup_form),
                                candidate: None,
                            },
                        )
                    })),
                    expected_outcome_form: Some(expected_outcome_form.clone()),
                },
            )))
        }
        IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind,
            expected_outcome_form,
            ..
        } => IdempotencyStoreInput::ResumeStageByKey(Box::new(build_resume_stage_by_key_request(
            ResumeStageByKeyRequestOverrides {
                stage_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(*scope_kind),
                        ..Default::default()
                    },
                )),
                expected_fingerprint: None,
                expected_outcome_form: Some(Some(expected_outcome_form.clone())),
            },
        ))),
        IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
            IdempotencyStoreInput::RenewStageLease(build_renew_stage_lease_request(
                RenewStageLeaseRequestOverrides {
                    stage_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(*scope_kind),
                            ..Default::default()
                        },
                    )),
                    fencing_token: None,
                },
            ))
        }
        IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind,
            record_version,
            outcome_form,
            observed_fact_kind,
        } => {
            let effective_scope = if IdempotencyRecordTableKind::StageLeasesAndOutcomes
                .admits_scope_kind(*scope_kind)
            {
                *scope_kind
            } else {
                IdempotencyScopeKind::StageExecution
            };
            let stage_key =
                build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(effective_scope),
                    ..Default::default()
                });
            let settled_at = stage_key.issued_at_unix_millis().saturating_add(1_000);
            let (payload, declarations, output_custody) = match outcome_form.arm_form() {
                IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
                    let slots = output_slots
                        .iter()
                        .map(|decl| {
                            build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
                                slot_index: Some(decl.slot_index()),
                                custody_mode: Some(decl.custody_mode()),
                                encoded_bytes: Some(vec![
                                    0xAB_u8;
                                    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES
                                ]),
                            })
                        })
                        .collect();
                    let custody = output_slots
                        .iter()
                        .filter_map(|decl| {
                            decl.single_use_custody_form().map(|slot_form| {
                                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                    slot_index: Some(decl.slot_index()),
                                    slot_form: Some(slot_form),
                                    value: None,
                                })
                            })
                        })
                        .collect();
                    (
                        SettlementOutcomePayload::OutputProducts { slots },
                        output_slots.clone(),
                        custody,
                    )
                }
                IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind } => {
                    let fact_kind = observed_fact_kind
                        .or(*allowed_fact_kind)
                        .unwrap_or(ObservedSettlementFactKind::NoEffectObserved);
                    let observation = build_observed_service_settlement(
                        ObservedServiceSettlementConstructorParamsOverrides {
                            fact_kind: Some(fact_kind),
                            observed_at_unix_millis: Some(settled_at),
                            observed_fact_bytes: None,
                        },
                    );
                    (
                        SettlementOutcomePayload::ObservedSettlement(observation),
                        Vec::new(),
                        Vec::new(),
                    )
                }
            };
            let envelope = build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    record_version: Some(*record_version),
                    fencing_token: Some(FencingToken::initial()),
                    settled_at_unix_millis: Some(settled_at),
                    payload: Some(payload),
                },
            );
            let outcome_record =
                build_idempotency_outcome_record(IdempotencyOutcomeRecordOverrides {
                    namespace: None,
                    stage_key: Some(stage_key),
                    input_fingerprint: None,
                    deduplication_identity: None,
                    envelope: Some(envelope),
                    output_slot_declarations: Some(declarations),
                });
            IdempotencyStoreInput::SettleStageOutcome(Box::new(build_settle_stage_outcome_request(
                SettleStageOutcomeRequestOverrides {
                    fencing_token: Some(outcome_record.fencing_token()),
                    outcome_record: Some(outcome_record),
                    single_use_output_custody: Some(output_custody),
                },
            )))
        }
        IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            scope_kind,
            claimed_output_slots,
        } => {
            let requested_slots = claimed_output_slots
                .iter()
                .enumerate()
                .map(|(idx, slot_form)| {
                    let custody_mode = if slot_form.requires_at_rest_encryption() {
                        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
                    } else {
                        OutputSlotCustodyMode::PublicSingleUseClaimOnce
                    };
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(
                            u16::try_from(idx).expect("claimed output slot index fits in u16"),
                        ),
                        custody_mode: Some(custody_mode),
                        single_use_custody_form: Some(Some(*slot_form)),
                    })
                })
                .collect();
            IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                build_claim_single_use_outputs_request(ClaimSingleUseOutputsRequestOverrides {
                    stage_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(*scope_kind),
                            ..Default::default()
                        },
                    )),
                    requested_slots: Some(requested_slots),
                }),
            ))
        }
        IdempotencyStoreInputForm::CheckpointSagaRun {
            record_version,
            compensable_stage_count,
            ..
        } => {
            let run_key =
                build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::SagaRun),
                    correlation_id: Some([0x11_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    issued_at_unix_millis: None,
                });
            let bounded_count =
                usize::from(*compensable_stage_count).min(MAX_SAGA_STAGE_PROGRESS_ENTRIES);
            let compensable_stages = (0..bounded_count)
                .map(|idx| {
                    let stage_idx = u16::try_from(idx).expect("saga stage index fits in u16");
                    let fill_byte = u8::try_from(idx.saturating_add(1))
                        .expect("bounded saga stage index <= 64 fits in non-zero u8");
                    let stage_key = build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::StageExecution),
                            correlation_id: Some(*run_key.correlation_id()),
                            stage_identity_digest: Some(
                                [fill_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                            ),
                            issued_at_unix_millis: Some(run_key.issued_at_unix_millis()),
                        },
                    );
                    build_saga_stage_progress_entry(SagaStageProgressEntryOverrides {
                        topological_index: Some(stage_idx),
                        stage_key: Some(stage_key),
                        ..Default::default()
                    })
                })
                .collect();
            let progress_record = build_saga_run_progress_record(SagaRunProgressRecordOverrides {
                record_version: Some(*record_version),
                run_key: Some(run_key),
                compensable_stages: Some(compensable_stages),
                ..Default::default()
            });
            IdempotencyStoreInput::CheckpointSagaRun(Box::new(build_checkpoint_saga_run_request(
                CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::InitialGrant(Box::new(
                        progress_record,
                    ))),
                },
            )))
        }
        IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind,
            max_records,
        } => IdempotencyStoreInput::ListLapsedRecords(Box::new(build_list_lapsed_records_request(
            ListLapsedRecordsRequestOverrides {
                table_kind: Some(*table_kind),
                batch_limit: Some(*max_records),
                ..Default::default()
            },
        ))),
        IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind,
            max_records,
        } => IdempotencyStoreInput::PurgeExpiredRecords(build_purge_expired_records_request(
            PurgeExpiredRecordsRequestOverrides {
                table_kind: Some(*table_kind),
                batch_limit: Some(*max_records),
            },
        )),
    }
}

/// Optional field overrides for [`build_idempotency_store_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePayloadOverrides {
    /// Optional replacement [`IdempotencyStoreInputForm`].
    pub input_form: Option<IdempotencyStoreInputForm>,
    /// Optional replacement move-only [`IdempotencyStoreInput`].
    pub input: Option<IdempotencyStoreInput>,
}

/// Builds a valid move-only [`IdempotencyStorePayload`], aligning unspecified `input_form` or `input` when only one is overridden.
#[must_use]
pub fn build_idempotency_store_payload(
    overrides: IdempotencyStorePayloadOverrides,
) -> IdempotencyStorePayload {
    match (overrides.input_form, overrides.input) {
        (Some(input_form), Some(input)) => IdempotencyStorePayload { input_form, input },
        (Some(input_form), None) => {
            let input = build_input_for_form(&input_form);
            IdempotencyStorePayload { input_form, input }
        }
        (None, Some(input)) => {
            let input_form = input_form_for_input(&input);
            IdempotencyStorePayload { input_form, input }
        }
        (None, None) => {
            let input = build_idempotency_store_input(Default::default());
            let input_form = input_form_for_input(&input);
            IdempotencyStorePayload { input_form, input }
        }
    }
}
