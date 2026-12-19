//! Unaccepted closed descriptor variant and declared timing, slot, stage, scan, and byte bound-edge consumer contract checks for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, MIN_ISSUED_AT_UNIX_MILLIS,
    ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, InputFingerprintRecordOverrides,
    InputFingerprintSlotForm, InputFingerprintSlotOverrides, LeaseDurationBoundsOverrides,
    ObservedSettlementOutcomeFormParams, RetentionAndLeasePolicyOverrides,
    RetentionBoundsOverrides, SingleUseCustodySlot, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, build_idempotency_namespace,
    build_idempotency_store_declaration, build_input_fingerprint_record,
    build_input_fingerprint_slot, build_lease_duration_bounds, build_retention_and_lease_policy,
    build_retention_bounds, build_single_use_custody_slot,
};
use crate::port::{
    AcquireStageLeaseRequest, CheckpointSagaRunRequest, ClaimSingleUseOutputsRequest,
    IdempotencyStoreInput, IdempotencyStorePayload, ListLapsedRecordsRequest,
    PurgeExpiredRecordsRequest, SagaCheckpointTransition, SettleStageOutcomeRequest,
    build_settle_stage_outcome_request,
};

use super::interface::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    IdempotencyStoreContractKind, IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreRegisteredMember,
};
use super::interface_contract::InternalContractCaseCountReturn;
use super::mock_consumer_bounds_cases::{
    build_acquire_slots, build_max_saga_progress_record, build_refused_acquire_slot_cases,
};
use super::mock_consumer_contract::{
    default_outcome_form, expect_call_ok, expect_port_value_refusal_with_valid_recovery,
    expect_value_refusal_with_valid_recovery, valid_recovery_probe_slot,
};
use super::mock_contract_types::prepare_fresh_member;
use super::mock_producer_contract::{
    execution_context_for_seed, plan_params_for_member, single_slot_fingerprint, stage_key_for_seed,
};

pub(super) fn run_unaccepted_descriptors_and_bound_edges(
    deps: &IdempotencyStoreContractRunnerDeps,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Consumer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.consumer.bounds".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace.clone());
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    };
    let call_params = IdempotencyStoreCallParams {
        identifier: member.declaration.identifier(),
        plan_params: plan_params.clone(),
    };
    let outcome_form = default_outcome_form();
    let fp = single_slot_fingerprint(31_u8);
    let exec_ctx = execution_context_for_seed(31_u8);
    let default_dep = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let baseline_slots = build_acquire_slots(
        IdempotencyScopeKind::StageExecution,
        fp.slot_forms(),
        vec![default_dep],
        None,
        outcome_form.clone(),
    );
    let mut cases: u32 = 0;

    let empty_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::new(),
    };
    expect_value_refusal_with_valid_recovery(
        &empty_deps,
        call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots: baseline_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: baseline_slots.to_input_form(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: stage_key_for_seed(31_u8),
                        input_fingerprint: fp.clone(),
                        single_use_custody_inputs: vec![valid_recovery_probe_slot()],
                        deduplication_identity: None,
                        expected_outcome_form: outcome_form.clone(),
                    },
                )),
            },
        },
        1,
    )?;
    cases = cases.saturating_add(1);

    let mut zero_ts_ctx = exec_ctx;
    zero_ts_ctx.call_started_at_unix_millis = 0_u64;
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: zero_ts_ctx,
            operation_slots: baseline_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: baseline_slots.to_input_form(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: stage_key_for_seed(32_u8),
                        input_fingerprint: fp.clone(),
                        single_use_custody_inputs: vec![valid_recovery_probe_slot()],
                        deduplication_identity: None,
                        expected_outcome_form: outcome_form.clone(),
                    },
                )),
            },
        },
        1,
    )?;
    cases = cases.saturating_add(1);

    let mut min_ts_ctx = exec_ctx;
    min_ts_ctx.call_started_at_unix_millis = MIN_ISSUED_AT_UNIX_MILLIS;
    expect_call_ok(
        &member,
        &plan_params,
        min_ts_ctx,
        baseline_slots.clone(),
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: stage_key_for_seed(33_u8),
            input_fingerprint: fp.clone(),
            single_use_custody_inputs: vec![valid_recovery_probe_slot()],
            deduplication_identity: None,
            expected_outcome_form: outcome_form.clone(),
        })),
    )?;
    cases = cases.saturating_add(1);

    let max_ret = member.declaration.retention_bounds().max_millis();
    let max_lease = member
        .declaration
        .lease_duration_bounds()
        .max_millis()
        .min(max_ret);
    let max_timing_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: namespace.clone(),
        timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
            lease_duration_millis: Some(max_lease),
            retention_duration_millis: Some(max_ret),
        }),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::new(),
    });
    expect_call_ok(
        &member,
        &max_timing_plan,
        execution_context_for_seed(34_u8),
        baseline_slots.clone(),
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: stage_key_for_seed(34_u8),
            input_fingerprint: fp.clone(),
            single_use_custody_inputs: vec![valid_recovery_probe_slot()],
            deduplication_identity: None,
            expected_outcome_form: outcome_form.clone(),
        })),
    )?;
    cases = cases.saturating_add(1);

    for bad_slots in build_refused_acquire_slot_cases(
        &fp.slot_forms(),
        &outcome_form,
        member.declaration.max_fingerprint_slots(),
        member.declaration.max_single_use_custody_slots(),
    ) {
        expect_value_refusal_with_valid_recovery(
            &call_deps,
            call_params.clone(),
            IdempotencyStoreCallPayload {
                execution_context: exec_ctx,
                operation_slots: bad_slots.clone(),
                store_payload: IdempotencyStorePayload {
                    input_form: bad_slots.to_input_form(),
                    input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                        AcquireStageLeaseRequest {
                            stage_key: stage_key_for_seed(35_u8),
                            input_fingerprint: fp.clone(),
                            single_use_custody_inputs: vec![valid_recovery_probe_slot()],
                            deduplication_identity: None,
                            expected_outcome_form: outcome_form.clone(),
                        },
                    )),
                },
            },
            1,
        )?;
        cases = cases.saturating_add(1);
    }

    let disallowed_fact_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: IdempotencyScopeKind::StageExecution,
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            },
        ),
        observed_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
    };
    let mut settle_req: SettleStageOutcomeRequest =
        build_settle_stage_outcome_request(Default::default());
    settle_req.single_use_output_custody = vec![valid_recovery_probe_slot()];
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots: disallowed_fact_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: disallowed_fact_slots.to_input_form(),
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(settle_req)),
            },
        },
        1,
    )?;
    cases = cases.saturating_add(1);

    let restricted_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: namespace.clone(),
        timing_policy: plan_params.timing_policy(),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
        additional_operations: BTreeSet::new(),
    });
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: restricted_plan.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots: baseline_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: baseline_slots.to_input_form(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: stage_key_for_seed(36_u8),
                        input_fingerprint: fp.clone(),
                        single_use_custody_inputs: vec![valid_recovery_probe_slot()],
                        deduplication_identity: None,
                        expected_outcome_form: outcome_form.clone(),
                    },
                )),
            },
        },
        1,
    )?;
    expect_port_value_refusal_with_valid_recovery(
        &member,
        restricted_plan,
        IdempotencyStorePayload {
            input_form: baseline_slots.to_input_form(),
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: stage_key_for_seed(36_u8),
                input_fingerprint: fp.clone(),
                single_use_custody_inputs: vec![valid_recovery_probe_slot()],
                deduplication_identity: None,
                expected_outcome_form: outcome_form.clone(),
            })),
        },
        1,
    )?;
    cases = cases.saturating_add(2);

    let restricted_table_plan =
        IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: namespace.clone(),
            timing_policy: plan_params.timing_policy(),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
            additional_operations: BTreeSet::new(),
        });
    let unadmitted_table_slots = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::SagaRuns,
        max_records: 1_u16,
    };
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: restricted_table_plan.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots: unadmitted_table_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: unadmitted_table_slots.to_input_form(),
                input: IdempotencyStoreInput::ListLapsedRecords(Box::new(
                    ListLapsedRecordsRequest {
                        table_kind: IdempotencyRecordTableKind::SagaRuns,
                        batch_limit: 1_u16,
                        resume_after_key: None,
                        filter: None,
                    },
                )),
            },
        },
        0,
    )?;
    expect_port_value_refusal_with_valid_recovery(
        &member,
        restricted_table_plan,
        IdempotencyStorePayload {
            input_form: unadmitted_table_slots.to_input_form(),
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                batch_limit: 1_u16,
                resume_after_key: None,
                filter: None,
            })),
        },
        0,
    )?;
    cases = cases.saturating_add(2);

    let max_fp_slots: Vec<_> = (0..member.declaration.max_fingerprint_slots())
        .map(|idx| {
            build_input_fingerprint_slot(InputFingerprintSlotOverrides {
                slot_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                slot_form: Some(InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
                }),
                slot_digest: None,
            })
        })
        .collect();
    let max_fp_record = build_input_fingerprint_record(InputFingerprintRecordOverrides {
        composite_fingerprint: None,
        slots: Some(max_fp_slots),
    });
    let max_custody_inputs: Vec<_> = (0..member.declaration.max_single_use_custody_slots())
        .map(|idx| {
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                slot_form: Some(default_dep),
                value: None,
            })
        })
        .collect();
    let max_custody_forms: Vec<_> = max_custody_inputs
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    expect_call_ok(
        &member,
        &plan_params,
        execution_context_for_seed(38_u8),
        build_acquire_slots(
            IdempotencyScopeKind::StageExecution,
            max_fp_record.slot_forms(),
            max_custody_forms,
            None,
            outcome_form.clone(),
        ),
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: stage_key_for_seed(38_u8),
            input_fingerprint: max_fp_record,
            single_use_custody_inputs: max_custody_inputs,
            deduplication_identity: None,
            expected_outcome_form: outcome_form,
        })),
    )?;
    cases = cases.saturating_add(1);

    let max_scan = member.declaration.max_scan_batch_records();
    for valid_scan in [1_u16, max_scan] {
        expect_call_ok(
            &member,
            &plan_params,
            exec_ctx,
            IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: valid_scan,
            },
            IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: valid_scan,
                resume_after_key: None,
                filter: None,
            })),
        )?;
        cases = cases.saturating_add(1);
    }
    for bad_scan in [0_u16, max_scan.saturating_add(1)] {
        if bad_scan == 0 || bad_scan > max_scan {
            let bad_scan_slots = IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: bad_scan,
            };
            expect_value_refusal_with_valid_recovery(
                &call_deps,
                call_params.clone(),
                IdempotencyStoreCallPayload {
                    execution_context: exec_ctx,
                    operation_slots: bad_scan_slots.clone(),
                    store_payload: IdempotencyStorePayload {
                        input_form: bad_scan_slots.to_input_form(),
                        input: IdempotencyStoreInput::PurgeExpiredRecords(
                            PurgeExpiredRecordsRequest {
                                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                                batch_limit: bad_scan,
                            },
                        ),
                    },
                },
                0,
            )?;
            cases = cases.saturating_add(1);
        }
    }

    let empty_claim_slots = IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
        scope_kind: IdempotencyScopeKind::StageExecution,
        claimed_output_slots: Vec::new(),
    };
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots: empty_claim_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: empty_claim_slots.to_input_form(),
                input: IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                    ClaimSingleUseOutputsRequest {
                        stage_key: stage_key_for_seed(39_u8),
                        requested_slots: Vec::new(),
                    },
                )),
            },
        },
        0,
    )?;
    cases = cases.saturating_add(1);

    if member
        .declaration
        .supported_tables()
        .contains(&IdempotencyRecordTableKind::SagaRuns)
        && member
            .declaration
            .supported_operations()
            .contains(&IdempotencyStoreOperationKind::CheckpointSagaRun)
    {
        let max_stages = member.declaration.max_saga_compensable_stages();
        let max_saga_record = build_max_saga_progress_record(namespace.clone(), max_stages);
        expect_call_ok(
            &member,
            &plan_params,
            exec_ctx,
            IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: max_stages,
            },
            IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::InitialGrant(Box::new(max_saga_record)),
            })),
        )?;
        cases = cases.saturating_add(1);
    }

    let over_saga_slots = IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
        scope_kind: IdempotencyScopeKind::SagaRun,
        record_version: SettlementOutcomeRecordVersion::V1,
        compensable_stage_count: member
            .declaration
            .max_saga_compensable_stages()
            .saturating_add(1),
    };
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        call_params,
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots: over_saga_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: over_saga_slots.to_input_form(),
                input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                    CheckpointSagaRunRequest {
                        transition: SagaCheckpointTransition::ReclaimLapsed {
                            run_key: exec_ctx.run_key,
                        },
                    },
                )),
            },
        },
        0,
    )?;
    cases = cases.saturating_add(1);

    let narrowed_decl = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        identifier: Some(member.declaration.identifier()),
        lease_duration_bounds: Some(build_lease_duration_bounds(LeaseDurationBoundsOverrides {
            min_millis: Some(1_000_u64),
            max_millis: Some(10_000_u64),
        })),
        retention_bounds: Some(build_retention_bounds(RetentionBoundsOverrides {
            min_millis: Some(10_000_u64),
            max_millis: Some(120_000_u64),
        })),
        ..Default::default()
    });
    let narrowed_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            narrowed_decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: narrowed_decl,
                port: member.port.clone(),
            },
        )]),
    };
    for (bad_lease, bad_ret) in [
        (999_u64, 60_000_u64),
        (10_001_u64, 60_000_u64),
        (5_000_u64, 9_999_u64),
        (5_000_u64, 120_001_u64),
    ] {
        let bad_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: namespace.clone(),
            timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
                lease_duration_millis: Some(bad_lease),
                retention_duration_millis: Some(bad_ret),
            }),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::new(),
        });
        expect_value_refusal_with_valid_recovery(
            &narrowed_deps,
            IdempotencyStoreCallParams {
                identifier: member.declaration.identifier(),
                plan_params: bad_plan,
            },
            IdempotencyStoreCallPayload {
                execution_context: exec_ctx,
                operation_slots: baseline_slots.clone(),
                store_payload: IdempotencyStorePayload {
                    input_form: baseline_slots.to_input_form(),
                    input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                        AcquireStageLeaseRequest {
                            stage_key: stage_key_for_seed(40_u8),
                            input_fingerprint: fp.clone(),
                            single_use_custody_inputs: vec![valid_recovery_probe_slot()],
                            deduplication_identity: None,
                            expected_outcome_form: default_outcome_form(),
                        },
                    )),
                },
            },
            1,
        )?;
        cases = cases.saturating_add(1);
    }

    expect_port_value_refusal_with_valid_recovery(
        &member,
        plan_params,
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: stage_key_for_seed(41_u8),
                input_fingerprint: fp,
                single_use_custody_inputs: vec![valid_recovery_probe_slot()],
                deduplication_identity: None,
                expected_outcome_form: default_outcome_form(),
            })),
        },
        1,
    )?;
    Ok(cases.saturating_add(1))
}
