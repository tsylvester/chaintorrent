//! Unit tests covering pre-dispatch acceptance refusal mapping (`BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSAL`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, InputFingerprintSlotForm, LeaseDurationBoundsOverrides,
    ObservedSettlementOutcomeFormParams, RetentionAndLeasePolicyOverrides,
    ServiceDeduplicationForm, SingleUseCustodySlot, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, build_idempotency_namespace,
    build_idempotency_outcome_record_form, build_idempotency_store_declaration,
    build_lease_duration_bounds, build_retention_and_lease_policy, build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams, ReceiptFormRefusalContext,
    ScopedReceiptFormRefusalParams,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePayloadOverrides,
    IdempotencyStorePortParams, build_acquire_stage_lease_request, build_idempotency_store_payload,
};

use super::call_idempotency_store;
use super::mock::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    IdempotencyStoreCallPayloadOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_call_payload, build_idempotency_store_registered_member,
};
use super::mock_contract_types::block_on_future;

struct NeverInvokedPort {
    pub(super) calls: AtomicUsize,
}

impl IIdempotencyStorePort for NeverInvokedPort {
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

struct AcceptanceRefusalCase {
    name: &'static str,
    call_params: super::interface::IdempotencyStoreCallParams,
    call_payload: super::interface::IdempotencyStoreCallPayload,
    expected_target: OperationScopedReceiptSlot,
    expected_error_slots: Vec<SingleUseCustodySlot>,
    expected_recovered_slots: Vec<SingleUseCustodySlot>,
}

/// Covers: XA-03, BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSAL
/// Contract: call_idempotency_store maps every accept_idempotency_store_forms refusal onto its exact OperationScopedReceiptSlot under ValueRefusal without invoking the port and recovers all unconsumed SingleUseCustodySlots by move.
/// Arrange: a registered NeverInvokedPort member with narrowed lease bounds and table of pre-dispatch acceptance refusal cases spanning TargetTable, OperationInputForm, TimingWindow, HolderNamespace, InputFingerprintRecord, SingleUseCustodyBatch, ServiceDeduplicationSlot, OutcomeRecordEnvelope, and SagaProgressCheckpoint.
/// Act: invoke call_idempotency_store for each refusal case.
/// Assert: port.calls remains 0, each whole outer error matches ValueRefusal ReceiptFormRefusal on the exact mapped OperationScopedReceiptSlot with declaration_error: None, and unconsumed SingleUseCustodySlots are recovered intact.
#[test]
fn pre_dispatch_acceptance_refusals_map_exhaustively_to_scoped_slots_and_recover_inputs() {
    // Arrange
    let port = Arc::new(NeverInvokedPort {
        calls: AtomicUsize::new(0),
    });
    let declaration = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        lease_duration_bounds: Some(build_lease_duration_bounds(LeaseDurationBoundsOverrides {
            min_millis: Some(1_000),
            max_millis: Some(10_000),
        })),
        max_saga_compensable_stages: Some(2),
        max_scan_batch_records: Some(16),
        ..Default::default()
    });
    let member = build_idempotency_store_registered_member(
        port.clone(),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(declaration),
        },
    );
    let deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(IdempotencyStoreIdentifier::Redb, member)])),
    });
    let base_params = build_idempotency_store_call_params(Default::default());
    let outcome_form = build_idempotency_outcome_record_form(Default::default());

    let timing_bad_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
            lease_duration_millis: Some(500),
            retention_duration_millis: Some(60_000),
        }),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::new(),
    });
    let holder_bad_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: base_params.plan_params.timing_policy(),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
        additional_operations: BTreeSet::new(),
    });

    let dep_slot_form = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let cases: Vec<AcceptanceRefusalCase> = vec![
        AcceptanceRefusalCase {
            name: "target_table_scope_not_admitted",
            call_params: base_params.clone(),
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::RenewStageLease {
                        scope_kind: IdempotencyScopeKind::SagaRun,
                    }),
                    store_payload: None,
                },
            ),
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        AcceptanceRefusalCase {
            name: "operation_input_form_zero_scan_batch",
            call_params: base_params.clone(),
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(
                        IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                            max_records: 0,
                        },
                    ),
                    store_payload: None,
                },
            ),
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
                rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        AcceptanceRefusalCase {
            name: "timing_window_lease_duration_below_bounds",
            call_params: build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(timing_bad_plan),
            }),
            call_payload: {
                let req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_index: Some(0),
                            slot_form: Some(dep_slot_form),
                            value: None,
                        },
                    )]),
                    ..Default::default()
                });
                build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: None,
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: None,
                            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(req))),
                        },
                    )),
                })
            },
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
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
        AcceptanceRefusalCase {
            name: "holder_namespace_unadmitted_operation",
            call_params: build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(holder_bad_plan),
            }),
            call_payload: build_idempotency_store_call_payload(Default::default()),
            expected_target: OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        AcceptanceRefusalCase {
            name: "input_fingerprint_record_empty_slots",
            call_params: base_params.clone(),
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: Vec::new(),
                        custody_slots: Vec::new(),
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                    store_payload: None,
                },
            ),
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::InputFingerprintRecord,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        AcceptanceRefusalCase {
            name: "single_use_custody_batch_memory_only_secret",
            call_params: base_params.clone(),
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                            declared_max_encoded_bytes: 256,
                        }],
                        custody_slots: vec![SingleUseCustodySlotForm::RawWrapper(
                            SingleUseFormDescriptor::AssetScoped {
                                secret_form: SecretFormDescriptor::DecryptedCredential {
                                    declared_byte_length: 16,
                                },
                            },
                        )],
                        deduplication_form: None,
                        expected_outcome_form: outcome_form.clone(),
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(IdempotencyStoreInputForm::AcquireStageLease {
                                scope_kind: IdempotencyScopeKind::StageExecution,
                                fingerprint_slots: vec![
                                    InputFingerprintSlotForm::PublicProductEncoding {
                                        declared_max_encoded_bytes: 256,
                                    },
                                ],
                                custody_slots: vec![SingleUseCustodySlotForm::RawWrapper(
                                    SingleUseFormDescriptor::AssetScoped {
                                        secret_form: SecretFormDescriptor::DecryptedCredential {
                                            declared_byte_length: 16,
                                        },
                                    },
                                )],
                                deduplication_form: None,
                                expected_outcome_form: outcome_form.clone(),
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
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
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
        AcceptanceRefusalCase {
            name: "service_deduplication_slot_non_authoritative_rotation",
            call_params: base_params.clone(),
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::AcquireStageLease {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                            declared_max_encoded_bytes: 256,
                        }],
                        custody_slots: Vec::new(),
                        deduplication_form: Some(ServiceDeduplicationForm::KeyRotationCounter {
                            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                            pq_commitment_form:
                                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                            signer_scheme: SignatureSchemeId::Ed25519,
                        }),
                        expected_outcome_form: outcome_form,
                        expected_issuance_scope: None,
                        expected_artifact_commitment_scheme: None,
                        expected_replay_keying_mode: None,
                        required_minimum_settlement_tier: None,
                    }),
                    store_payload: Some(build_idempotency_store_payload(
                        IdempotencyStorePayloadOverrides {
                            input_form: Some(IdempotencyStoreInputForm::AcquireStageLease {
                                scope_kind: IdempotencyScopeKind::StageExecution,
                                fingerprint_slots: vec![
                                    InputFingerprintSlotForm::PublicProductEncoding {
                                        declared_max_encoded_bytes: 256,
                                    },
                                ],
                                custody_slots: Vec::new(),
                                deduplication_form: Some(
                                    ServiceDeduplicationForm::KeyRotationCounter {
                                        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                                        pq_commitment_form:
                                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                                        signer_scheme: SignatureSchemeId::Ed25519,
                                    },
                                ),
                                expected_outcome_form: build_idempotency_outcome_record_form(
                                    Default::default(),
                                ),
                            }),
                            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                                build_acquire_stage_lease_request(Default::default()),
                            ))),
                        },
                    )),
                },
            ),
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::ServiceDeduplicationSlot,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        AcceptanceRefusalCase {
            name: "outcome_record_envelope_disallowed_observed_fact",
            call_params: base_params.clone(),
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                        scope_kind: IdempotencyScopeKind::StageExecution,
                        record_version: SettlementOutcomeRecordVersion::V1,
                        outcome_form:
                            crate::declaration::IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                                ObservedSettlementOutcomeFormParams {
                                    minimum_record_version: SettlementOutcomeRecordVersion::V1,
                                    allowed_fact_kind: Some(
                                        ObservedSettlementFactKind::NoEffectObserved,
                                    ),
                                },
                            ),
                        observed_fact_kind: Some(
                            ObservedSettlementFactKind::RevertedOnServiceState,
                        ),
                    }),
                    store_payload: None,
                },
            ),
            expected_target: OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
            },
            expected_error_slots: Vec::new(),
            expected_recovered_slots: Vec::new(),
        },
        AcceptanceRefusalCase {
            name: "saga_progress_checkpoint_stage_count_exceeds_ceiling",
            call_params: base_params,
            call_payload: build_idempotency_store_call_payload(
                IdempotencyStoreCallPayloadOverrides {
                    execution_context: None,
                    operation_slots: Some(IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                        scope_kind: IdempotencyScopeKind::SagaRun,
                        record_version: SettlementOutcomeRecordVersion::V1,
                        compensable_stage_count: 5,
                    }),
                    store_payload: None,
                },
            ),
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
            case.call_params,
            case.call_payload,
        ))
        .expect_err("pre-dispatch acceptance refusal case must return Err");

        // Assert
        assert_eq!(
            actual_err, expected_err,
            "mismatch on acceptance refusal case {}",
            case.name
        );
        assert_eq!(
            actual_err.into_unconsumed_single_use_slots(),
            case.expected_recovered_slots,
            "recovered single-use slots mismatch on acceptance refusal case {}",
            case.name
        );
    }
    assert_eq!(port.calls.load(Ordering::SeqCst), 0);
} // pre_dispatch_acceptance_refusals_map_exhaustively_to_scoped_slots_and_recover_inputs
