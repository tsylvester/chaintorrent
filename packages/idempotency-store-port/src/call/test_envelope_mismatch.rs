//! Unit tests covering pre-dispatch request-to-descriptor alignment refusals (`BRANCH-PRE-DISPATCH-INPUT-ENVELOPE-MISMATCH`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    InputFingerprintSlotForm, SagaRunProgressRecordOverrides, SingleUseCustodySlot,
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, build_idempotency_namespace,
    build_idempotency_outcome_record, build_idempotency_outcome_record_form,
    build_input_fingerprint_record, build_saga_run_progress_record, build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams, ReceiptFormRefusalContext,
    ScopedReceiptFormRefusalParams,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, CheckpointSagaRunRequestOverrides, IIdempotencyStorePort,
    IdempotencyStoreCallFuture, IdempotencyStoreInput, IdempotencyStorePayload,
    IdempotencyStorePayloadOverrides, IdempotencyStorePortParams,
    ListLapsedRecordsRequestOverrides, PurgeExpiredRecordsRequestOverrides,
    SagaCheckpointTransition, SettleStageOutcomeRequestOverrides,
    build_acquire_stage_lease_request, build_checkpoint_saga_run_request,
    build_idempotency_store_payload, build_list_lapsed_records_request,
    build_purge_expired_records_request, build_settle_stage_outcome_request,
};

use super::call_idempotency_store;
use super::mock::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallPayloadOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_call_payload, build_idempotency_store_registered_member,
};
use super::mock_contract_types::block_on_future;

struct EnvelopeMismatchCase {
    name: &'static str,
    call_payload: super::interface::IdempotencyStoreCallPayload,
    expected_target: OperationScopedReceiptSlot,
    expected_error_slots: Vec<SingleUseCustodySlot>,
    expected_recovered_slots: Vec<SingleUseCustodySlot>,
}

struct EnvelopeNeverInvokedPort {
    calls: AtomicUsize,
}

impl IIdempotencyStorePort for EnvelopeNeverInvokedPort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let op = payload.input_form.operation_kind();
        Box::pin(std::future::ready(Err(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: crate::error::IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                    identifier: IdempotencyStoreIdentifier::Redb,
                },
                unconsumed_single_use_slots: Vec::new(),
            }),
        )))
    }
}

/// Covers: XA-03, BRANCH-PRE-DISPATCH-INPUT-ENVELOPE-MISMATCH
/// Contract: call_idempotency_store refuses request-to-descriptor drift ahead of port invocation with the exact OperationScopedReceiptSlot and recovers all unconsumed SingleUseCustodySlots intact by move.
/// Arrange: a registered EnvelopeNeverInvokedPort member and envelope-mismatch cases spanning OperationInputForm, TargetTable, HolderNamespace, InputFingerprintRecord, SingleUseCustodyBatch (non-ascending slot indices), OutcomeRecordEnvelope, and SagaProgressCheckpoint.
/// Act: invoke call_idempotency_store on each mismatched payload.
/// Assert: port.calls remains 0, every whole error equals ValueRefusal ReceiptFormRefusal on the exact expected slot, and unconsumed SingleUseCustodySlots are recovered intact by move.
#[test]
fn pre_dispatch_input_envelope_mismatches_refuse_and_recover_inputs() {
    // Arrange
    let port = Arc::new(EnvelopeNeverInvokedPort {
        calls: AtomicUsize::new(0),
    });
    let member = build_idempotency_store_registered_member(port.clone(), Default::default());
    let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    });
    let params = build_idempotency_store_call_params(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());
    let fp = build_input_fingerprint_record(Default::default());
    let dep_slot_form = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );

    let cases: Vec<EnvelopeMismatchCase> = vec![
        EnvelopeMismatchCase {
            name: "operation_arm_mismatch_with_custody_recovery",
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::RenewStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                    }),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(IdempotencyStoreInputForm::RenewStageLease {
                                scope_kind: IdempotencyScopeKind::StageExecution,
                            }),
                            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                                build_acquire_stage_lease_request(
                                    AcquireStageLeaseRequestOverrides {
                                        single_use_custody_inputs: Some(vec![
                                            build_single_use_custody_slot(
                                                SingleUseCustodySlotOverrides {
                                                    slot_index: Some(0),
                                                    slot_form: Some(dep_slot_form),
                                                    value: None,
                                                },
                                            ),
                                        ]),
                                        ..Default::default()
                                    },
                                ),
                            ))),
                        },
                    )),
                },
            ),
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
                rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
            },
            expected_error_slots: vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(dep_slot_form),
                    value: None,
                },
            )],
            expected_recovered_slots: vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(dep_slot_form),
                    value: None,
                },
            )],
        },
        EnvelopeMismatchCase {
            name: "purge_batch_limit_mismatch",
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(
                        IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                            max_records: 16,
                        },
                    ),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(IdempotencyStoreInputForm::PurgeExpiredRecords {
                                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                                max_records: 16,
                            }),
                            input: Some(IdempotencyStoreInput::PurgeExpiredRecords(
                                build_purge_expired_records_request(
                                    PurgeExpiredRecordsRequestOverrides {
                                        table_kind: Some(
                                            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                                        ),
                                        batch_limit: Some(8),
                                    },
                                ),
                            )),
                        },
                    )),
                },
            ),
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
                rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        EnvelopeMismatchCase {
            name: "list_lapsed_cursor_scope_mismatch",
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        max_records: 16,
                    }),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(IdempotencyStoreInputForm::ListLapsedRecords {
                                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                                max_records: 16,
                            }),
                            input: Some(IdempotencyStoreInput::ListLapsedRecords(Box::new(
                                build_list_lapsed_records_request(
                                    ListLapsedRecordsRequestOverrides {
                                        table_kind: Some(
                                            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                                        ),
                                        batch_limit: Some(16),
                                        resume_after_key: Some(Some(build_stage_idempotency_key(
                                            StageIdempotencyKeyConstructorParamsOverrides {
                                                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                                                ..Default::default()
                                            },
                                        ))),
                                        filter: None,
                                    },
                                ),
                            ))),
                        },
                    )),
                },
            ),
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        EnvelopeMismatchCase {
            name: "settle_foreign_holder_namespace",
            call_payload: {
                let foreign_record =
                    build_idempotency_outcome_record(IdempotencyOutcomeRecordOverrides {
                        namespace: Some(build_idempotency_namespace(
                            IdempotencyNamespaceOverrides {
                                namespace: Some("foreign.holder.ns".to_owned()),
                            },
                        )),
                        ..Default::default()
                    });
                let settle_req =
                    build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                        fencing_token: Some(foreign_record.fencing_token()),
                        outcome_record: Some(foreign_record),
                        single_use_output_custody: Some(Vec::new()),
                    });
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: None,
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: None,
                            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                                settle_req,
                            ))),
                        },
                    )),
                })
            },
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        EnvelopeMismatchCase {
            name: "acquire_fingerprint_slot_form_mismatch",
            call_payload: {
                let acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                        declared_max_encoded_bytes: 128,
                    }],
                    custody_slots: Vec::new(),
                    deduplication_form: None,
                    expected_outcome_form: outcome_form.clone(),
                    expected_issuance_scope: None,
                    expected_artifact_commitment_scheme: None,
                    expected_replay_keying_mode: None,
                    required_minimum_settlement_tier: None,
                };
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(acq_slots.clone()),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(acq_slots.to_input_form()),
                            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                                build_acquire_stage_lease_request(
                                    AcquireStageLeaseRequestOverrides {
                                        input_fingerprint: Some(fp.clone()),
                                        expected_outcome_form: Some(outcome_form.clone()),
                                        ..Default::default()
                                    },
                                ),
                            ))),
                        },
                    )),
                })
            },
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::InputFingerprintRecord,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        EnvelopeMismatchCase {
            name: "acquire_non_ascending_custody_slot_indices",
            call_payload: {
                let acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    fingerprint_slots: fp.slot_forms(),
                    custody_slots: vec![dep_slot_form, dep_slot_form],
                    deduplication_form: None,
                    expected_outcome_form: outcome_form.clone(),
                    expected_issuance_scope: None,
                    expected_artifact_commitment_scheme: None,
                    expected_replay_keying_mode: None,
                    required_minimum_settlement_tier: None,
                };
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(acq_slots.clone()),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(acq_slots.to_input_form()),
                            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                                build_acquire_stage_lease_request(
                                    AcquireStageLeaseRequestOverrides {
                                        input_fingerprint: Some(fp),
                                        single_use_custody_inputs: Some(vec![
                                            build_single_use_custody_slot(
                                                SingleUseCustodySlotOverrides {
                                                    slot_index: Some(2),
                                                    slot_form: Some(dep_slot_form),
                                                    value: None,
                                                },
                                            ),
                                            build_single_use_custody_slot(
                                                SingleUseCustodySlotOverrides {
                                                    slot_index: Some(1),
                                                    slot_form: Some(dep_slot_form),
                                                    value: None,
                                                },
                                            ),
                                        ]),
                                        expected_outcome_form: Some(outcome_form),
                                        ..Default::default()
                                    },
                                ),
                            ))),
                        },
                    )),
                })
            },
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
            },
            expected_error_slots: vec![
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(2),
                    slot_form: Some(dep_slot_form),
                    value: None,
                }),
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: Some(dep_slot_form),
                    value: None,
                }),
            ],
            expected_recovered_slots: vec![
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(2),
                    slot_form: Some(dep_slot_form),
                    value: None,
                }),
                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: Some(dep_slot_form),
                    value: None,
                }),
            ],
        },
        EnvelopeMismatchCase {
            name: "settle_fencing_token_mismatch",
            call_payload: {
                let advanced_token = FencingToken::initial()
                    .advance()
                    .expect("advance initial token");
                let settle_req =
                    build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                        fencing_token: Some(advanced_token),
                        outcome_record: None,
                        single_use_output_custody: Some(Vec::new()),
                    });
                let store_payload =
                    build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                        input_form: None,
                        input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                            settle_req,
                        ))),
                    });
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: None,
                    store_payload: Some(store_payload),
                })
            },
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        EnvelopeMismatchCase {
            name: "saga_checkpoint_stage_count_mismatch",
            call_payload: {
                let saga_slots = IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                    scope_kind: IdempotencyScopeKind::SagaRun,
                    record_version: SettlementOutcomeRecordVersion::V1,
                    compensable_stage_count: 2,
                };
                let zero_stage_record =
                    build_saga_run_progress_record(SagaRunProgressRecordOverrides {
                        compensable_stages: Some(Vec::new()),
                        ..Default::default()
                    });
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(saga_slots.clone()),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(saga_slots.to_input_form()),
                            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                                build_checkpoint_saga_run_request(
                                    CheckpointSagaRunRequestOverrides {
                                        transition: Some(SagaCheckpointTransition::InitialGrant(
                                            Box::new(zero_stage_record),
                                        )),
                                    },
                                ),
                            ))),
                        },
                    )),
                })
            },
            expected_target: OperationScopedReceiptSlot::SagaProgressCheckpoint,
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
    ];

    for case in cases {
        let expected_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
            PreCustodyReceiptRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                    ScopedReceiptFormRefusalParams {
                        target: case.expected_target,
                        declaration_error: None,
                    },
                ),
                unconsumed_single_use_slots: case.expected_error_slots,
            },
        );

        // Act
        let actual_err = block_on_future(call_idempotency_store(
            &deps,
            params.clone(),
            case.call_payload,
        ))
        .expect_err("envelope mismatch must refuse before port invocation");

        // Assert
        assert_eq!(
            actual_err, expected_err,
            "mismatch on envelope case {}",
            case.name
        );
        assert_eq!(
            actual_err.into_unconsumed_single_use_slots(),
            case.expected_recovered_slots,
            "recovered single-use slots mismatch on envelope case {}",
            case.name
        );
    }
    assert_eq!(port.calls.load(Ordering::SeqCst), 0);
} // pre_dispatch_input_envelope_mismatches_refuse_and_recover_inputs
