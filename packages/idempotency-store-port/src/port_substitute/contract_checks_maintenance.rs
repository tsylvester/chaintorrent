//! Port-contract verification checks for bounded filtered lapsed-record scans and settled-only retention purge preserving `EscalatedUnresolvable` runs in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_settled_output_slot, build_settlement_outcome_envelope,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    FencedSagaEscalationParams, IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    InitialSagaRunProgressParams, MultiUseOutputCustodyMode, NamespacedSagaRunKeyOverrides,
    OutcomeOutputSlotDeclaration, SagaEscalationState, SagaOperatorAlertState,
    SagaRunProgressRecord, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, ValidSagaLifecycleAndEscalation,
    ValidatedDeduplicationIdentityParams, ValidatedDeduplicationProduct,
    build_idempotency_outcome_record, build_namespaced_saga_run_key,
};
use crate::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, LapsedRecordFilter, ListLapsedRecordsRequest,
    PurgeExpiredRecordsRequest, SagaCheckpointTransition, SettleStageOutcomeRequest,
};

use super::contract_helpers::{
    advance_clock, contract_default_fingerprint, contract_default_output_form, contract_namespace,
    contract_plan_params, contract_stage_key, invoke_port_ok, make_acquire_payload,
    prepare_subject,
};
use super::interface::{
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerParams, IdempotencyStorePortContractViolation,
};
use super::interface_contract::InternalPortCheckReturn;

pub(super) fn check_bounded_lapsed_record_scans_and_filtered_pagination(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check = IdempotencyStorePortContractCheck::BoundedLapsedRecordScansAndFilteredPagination;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let ns = contract_namespace("contract.scan");
    let plan = contract_plan_params(&subject.registered_member.declaration, ns);
    let lease_ms = plan.timing_policy().lease_duration_millis();
    let fp = contract_default_fingerprint();
    let form = contract_default_output_form();

    let merkle_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ..Default::default()
    });
    let merkle_dedup = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::MerkleArtifact {
                artifact_root: merkle_root,
            },
        },
    );
    let k1 = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x91,
        params.initial_unix_millis,
    );
    let k2 = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x92,
        params.initial_unix_millis,
    );
    let k3 = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x93,
        params.initial_unix_millis,
    );
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(k1, fp.clone(), Vec::new(), Some(merkle_dedup), form.clone()),
    )?;
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(k2, fp.clone(), Vec::new(), None, form.clone()),
    )?;
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(k3, fp, Vec::new(), None, form),
    )?;
    let _ = advance_clock(&subject, check, lease_ms)?;

    let p1_out = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 2,
            },
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: 2,
                resume_after_key: None,
                filter: None,
            })),
        },
    )?;
    let IdempotencyStoreOutput::LapsedRecordsListed(p1) = p1_out else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    };
    if p1.entries.len() != 2 || p1.next_cursor != Some(k2) {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    }

    let p2_out = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 2,
            },
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: 2,
                resume_after_key: p1.next_cursor,
                filter: None,
            })),
        },
    )?;
    let IdempotencyStoreOutput::LapsedRecordsListed(p2) = p2_out else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    };
    if p2.entries.len() != 1 || p2.next_cursor.is_some() {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    }

    let filtered_out = invoke_port_ok(
        &subject,
        check,
        plan,
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 10,
            },
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: 10,
                resume_after_key: None,
                filter: Some(LapsedRecordFilter {
                    deduplication_form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    }),
                    replay_keying_mode: None,
                    caip2_namespace: None,
                    principal_form: None,
                    minimum_settlement_tier: None,
                    pq_commitment_form: None,
                    rotation_signer_scheme: None,
                    commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    artifact_root: Some(merkle_root),
                    custody_scope: None,
                    custody_class: None,
                    issuance_secret_form: None,
                }),
            })),
        },
    )?;
    let IdempotencyStoreOutput::LapsedRecordsListed(filtered) = filtered_out else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    };
    if filtered.entries.len() != 1 {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    }
    Ok(3)
}

pub(super) fn check_settled_only_retention_purge_and_escalation_preservation(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check =
        IdempotencyStorePortContractCheck::SettledOnlyRetentionPurgeAndEscalationPreservation;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let ns = contract_namespace("contract.purge");
    let plan = contract_plan_params(&subject.registered_member.declaration, ns.clone());
    let retention_ms = plan.timing_policy().retention_duration_millis();
    let fp = contract_default_fingerprint();
    let form = contract_default_output_form();

    let unsettled_key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0xA1,
        params.initial_unix_millis,
    );
    let settled_key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0xA2,
        params.initial_unix_millis,
    );
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(unsettled_key, fp.clone(), Vec::new(), None, form.clone()),
    )?;
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(settled_key, fp.clone(), Vec::new(), None, form.clone()),
    )?;

    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(params.initial_unix_millis.saturating_add(50)),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                        encoded_bytes: Some(vec![0x77]),
                    },
                )],
            }),
            ..Default::default()
        });
    let record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns.clone()),
            stage_key: Some(settled_key),
            input_fingerprint: Some(fp.composite_fingerprint()),
            deduplication_identity: Some(None),
            envelope: Some(envelope),
            output_slot_declarations: Some(vec![slot_decl]),
        });
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: form,
                observed_fact_kind: None,
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: FencingToken::initial(),
                outcome_record: record,
                single_use_output_custody: Vec::new(),
            })),
        },
    )?;

    let completed_key = contract_stage_key(
        IdempotencyScopeKind::SagaRun,
        0xA3,
        params.initial_unix_millis,
    );
    let escalated_key = contract_stage_key(
        IdempotencyScopeKind::SagaRun,
        0xA4,
        params.initial_unix_millis,
    );
    let completed_rec = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(ns.clone()),
            run_key: Some(completed_key),
        }),
        fencing_token: FencingToken::initial(),
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::Completed {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    let escalated_base = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(ns),
            run_key: Some(escalated_key),
        }),
        fencing_token: FencingToken::initial(),
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    let escalated_rec = SagaRunProgressRecord::from_fenced_escalation(FencedSagaEscalationParams {
        previous_record: escalated_base,
        fencing_token: FencingToken::initial(),
        alert_state: SagaOperatorAlertState::PendingOperatorAlert,
    });
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::InitialGrant(Box::new(completed_rec)),
            })),
        },
    )?;
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::InitialGrant(Box::new(escalated_rec)),
            })),
        },
    )?;

    let _ = advance_clock(&subject, check, retention_ms.saturating_add(1_000))?;
    let stage_purge = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 10,
            },
            input: IdempotencyStoreInput::PurgeExpiredRecords(PurgeExpiredRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: 10,
            }),
        },
    )?;
    let saga_purge = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 10,
            },
            input: IdempotencyStoreInput::PurgeExpiredRecords(PurgeExpiredRecordsRequest {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                batch_limit: 10,
            }),
        },
    )?;
    let IdempotencyStoreOutput::ExpiredRecordsPurged(ps) = stage_purge else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
            },
        );
    };
    let IdempotencyStoreOutput::ExpiredRecordsPurged(pg) = saga_purge else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
            },
        );
    };
    if ps.purged_record_count != 1 || pg.purged_record_count != 1 {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
            },
        );
    }

    let listed_sagas = invoke_port_ok(
        &subject,
        check,
        plan,
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                max_records: 10,
            },
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                batch_limit: 10,
                resume_after_key: None,
                filter: None,
            })),
        },
    )?;
    let IdempotencyStoreOutput::LapsedRecordsListed(sagas) = listed_sagas else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    };
    if sagas.entries.len() != 1 {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
        );
    }
    Ok(2)
}
