//! Unit tests proving store operation form projections, holder plan parameters, member declarations, error diagnostics/source downcasting, and seeded `proptest` strategies in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, MAX_SETTLED_OUTPUT_SLOTS,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    IdempotencyOutcomeArmForm, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, MAX_INPUT_FINGERPRINT_SLOTS, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS,
};
use super::mock::{
    IdempotencyNamespaceOverrides, LeaseDurationBoundsOverrides, RetentionBoundsOverrides,
    build_idempotency_namespace, build_lease_duration_bounds, build_retention_bounds,
};
use super::mock_infallible_saga_and_plan::{
    DerivedTablePlanParamsOverrides, build_derived_table_plan_params,
};
use super::mock_proptest::{
    arb_encrypted_custody_slot_record, arb_idempotency_namespace, arb_input_fingerprint_record,
    arb_input_fingerprint_slot_form, arb_lease_duration_bounds, arb_retention_and_lease_policy,
    arb_retention_bounds, arb_service_deduplication_form, arb_single_use_custody_slot_form,
};
use super::mock_proptest_keys_and_leases::{
    arb_in_flight_saga_lease, arb_in_flight_stage_lease, arb_lapsed_saga_lease,
    arb_lapsed_stage_lease, arb_namespaced_record_key, arb_namespaced_saga_run_key,
    arb_namespaced_stage_key, arb_non_current_fencing_witness, arb_stage_payload_mismatch_witness,
};
use super::mock_proptest_records::{
    arb_idempotency_outcome_record, arb_idempotency_outcome_record_form,
    arb_observed_settlement_outcome_record, arb_outcome_output_slot_declaration,
    arb_service_deduplication_identity,
};
use super::mock_proptest_saga_and_forms::{
    arb_idempotency_store_declaration, arb_idempotency_store_input_form,
    arb_idempotency_store_output_form, arb_idempotency_store_plan_params,
    arb_saga_run_progress_record, arb_saga_stage_progress_entry,
};
use super::mock_saga_and_forms::{
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreInputFormOverrides,
    IdempotencyStoreOutputFormOverrides, IdempotencyStorePlanParamsConstructorParamsOverrides,
    build_idempotency_store_declaration_constructor_params, build_idempotency_store_input_form,
    build_idempotency_store_output_form, build_idempotency_store_plan_params_constructor_params,
};

/// Covers: XA-03@v2, BRANCH-INPUT-AND-OUTPUT-FORM-PROJECTIONS, BRANCH-PLAN-PARAMS-FROM-OPERATIONS, BRANCH-PLAN-PARAMS-EMPTY-ADMITTED-SET, BRANCH-PLAN-PARAMS-OPERATION-TABLE-UNADMITTED, BRANCH-PLAN-PARAMS-VALID
/// Contract: IdempotencyStoreInputForm and IdempotencyStoreOutputForm project exact operation_kind, target_table_kind, and namespace across all eight operations, IdempotencyStorePlanParams::from_operations unions fixed operation tables infallibly, and try_new enforces non-empty table-consistent capability BTreeSets.
/// Arrange: all eight input and output form variants across both tables, empty table/operation plan params, table-inconsistent CheckpointSagaRun plan params, and valid holder plan params.
/// Act: evaluate operation_kind, target_table_kind, namespace, and IdempotencyStorePlanParams::try_new.
/// Assert: every form variant projects its exact operation/table/namespace and plan params reject empty or table-inconsistent sets while admitting consistent capability sets.
#[test]
fn input_output_form_projections_and_holder_plan_params_enforce_table_consistency() {
    // Arrange
    let holder_ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("orchestrator.holder.stage".to_owned()),
    });
    let empty_tables_params = build_idempotency_store_plan_params_constructor_params(
        IdempotencyStorePlanParamsConstructorParamsOverrides {
            admitted_tables: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_ops_params = build_idempotency_store_plan_params_constructor_params(
        IdempotencyStorePlanParamsConstructorParamsOverrides {
            admitted_operations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let stage_only_tables = BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]);
    let ops_with_saga = BTreeSet::from([
        IdempotencyStoreOperationKind::AcquireStageLease,
        IdempotencyStoreOperationKind::CheckpointSagaRun,
    ]);
    let unadmitted_table_params = build_idempotency_store_plan_params_constructor_params(
        IdempotencyStorePlanParamsConstructorParamsOverrides {
            admitted_tables: Some(stage_only_tables.clone()),
            admitted_operations: Some(ops_with_saga),
            ..Default::default()
        },
    );
    let valid_ops = BTreeSet::from([
        IdempotencyStoreOperationKind::AcquireStageLease,
        IdempotencyStoreOperationKind::ListLapsedRecords,
    ]);
    let valid_plan_params = build_idempotency_store_plan_params_constructor_params(
        IdempotencyStorePlanParamsConstructorParamsOverrides {
            namespace: Some(holder_ns.clone()),
            admitted_tables: Some(stage_only_tables.clone()),
            admitted_operations: Some(valid_ops.clone()),
            ..Default::default()
        },
    );

    for op in IdempotencyStoreOperationKind::ALL {
        for table_override in IdempotencyRecordTableKind::ALL {
            let input_form =
                build_idempotency_store_input_form(IdempotencyStoreInputFormOverrides {
                    operation_kind: Some(op),
                    table_kind: Some(table_override),
                    form: None,
                });
            let output_form =
                build_idempotency_store_output_form(IdempotencyStoreOutputFormOverrides {
                    namespace: Some(holder_ns.clone()),
                    operation_kind: Some(op),
                    table_kind: Some(table_override),
                    form: None,
                });
            let expected_table = match op {
                IdempotencyStoreOperationKind::AcquireStageLease
                | IdempotencyStoreOperationKind::ResumeStageByKey
                | IdempotencyStoreOperationKind::RenewStageLease
                | IdempotencyStoreOperationKind::SettleStageOutcome
                | IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
                    IdempotencyRecordTableKind::StageLeasesAndOutcomes
                }
                IdempotencyStoreOperationKind::CheckpointSagaRun => {
                    IdempotencyRecordTableKind::SagaRuns
                }
                IdempotencyStoreOperationKind::ListLapsedRecords
                | IdempotencyStoreOperationKind::PurgeExpiredRecords => table_override,
            };

            // Act
            let in_op = input_form.operation_kind();
            let in_table = input_form.target_table_kind();
            let out_op = output_form.operation_kind();
            let out_ns = output_form.namespace();

            // Assert
            assert_eq!(in_op, op);
            assert_eq!(in_table, expected_table);
            assert_eq!(out_op, op);
            assert_eq!(out_ns, &holder_ns);
        }
    }

    // Act
    let empty_tables_outcome = IdempotencyStorePlanParams::try_new(empty_tables_params);
    let empty_ops_outcome = IdempotencyStorePlanParams::try_new(empty_ops_params);
    let unadmitted_table_outcome = IdempotencyStorePlanParams::try_new(unadmitted_table_params);
    let plan_params = IdempotencyStorePlanParams::try_new(valid_plan_params)
        .expect("consistent least-authority plan params admit");
    let derived_plan = IdempotencyStorePlanParams::from_operations(
        build_derived_table_plan_params(DerivedTablePlanParamsOverrides {
            namespace: Some(holder_ns.clone()),
            primary_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            primary_operation: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            additional_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::CheckpointSagaRun,
            ])),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        empty_tables_outcome,
        Err(IdempotencyStoreDeclarationError::EmptyAdmittedSet)
    );
    assert_eq!(
        empty_ops_outcome,
        Err(IdempotencyStoreDeclarationError::EmptyAdmittedSet)
    );
    assert_eq!(
        unadmitted_table_outcome,
        Err(
            IdempotencyStoreDeclarationError::OperationTableNotAdmitted {
                operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
                required_table: IdempotencyRecordTableKind::SagaRuns,
            }
        )
    );
    assert_eq!(plan_params.namespace(), &holder_ns);
    assert_eq!(plan_params.admitted_tables(), &stage_only_tables);
    assert_eq!(plan_params.admitted_operations(), &valid_ops);
    assert_eq!(
        derived_plan.admitted_tables(),
        &BTreeSet::from(IdempotencyRecordTableKind::ALL)
    );
    assert_eq!(
        derived_plan.admitted_operations(),
        &BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::CheckpointSagaRun,
        ])
    );
} // input_output_form_projections_and_holder_plan_params_enforce_table_consistency

/// Covers: XA-03@v2, BRANCH-DECLARATION-EMPTY-OR-INCONSISTENT-CAPABILITY-SETS, BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID, BRANCH-DECLARATION-AT-REST-ENCRYPTION-DISABLED, BRANCH-DECLARATION-VALID
/// Contract: IdempotencyStoreDeclaration::try_new refuses empty or table-inconsistent capability sets, retention.max < lease.min, zero or out-of-bounds slot/stage/scan ceilings, and disabled at-rest encryption, while admitting compliant member declarations and delegating Error::source solely on IdempotencyPrimitive.
/// Arrange: invalid member declaration overrides across every refusal branch, one valid Redb declaration, and IdempotencyStoreDeclarationError::IdempotencyPrimitive vs local error variants.
/// Act: invoke IdempotencyStoreDeclaration::try_new, format Display, and downcast std::error::Error::source.
/// Assert: every invalid declaration returns its exact typed error, valid Redb declaration exposes all twelve fields, IdempotencyPrimitive downcasts cleanly via Error::source, and local errors return None for Error::source.
#[test]
fn idempotency_store_declaration_enforces_capabilities_ceilings_and_mandatory_encryption() {
    // Arrange
    let high_lease = build_lease_duration_bounds(LeaseDurationBoundsOverrides {
        min_millis: Some(60_000),
        max_millis: Some(120_000),
    });
    let low_retention = build_retention_bounds(RetentionBoundsOverrides {
        min_millis: Some(1_000),
        max_millis: Some(30_000),
    });

    let invalid_declarations = [
        (
            "BRANCH-DECLARATION-EMPTY-OR-INCONSISTENT-CAPABILITY-SETS: empty supported_tables",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                supported_tables: Some(BTreeSet::new()),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::EmptyAdmittedSet,
        ),
        (
            "BRANCH-DECLARATION-EMPTY-OR-INCONSISTENT-CAPABILITY-SETS: empty supported_operations",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                supported_operations: Some(BTreeSet::new()),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::EmptyAdmittedSet,
        ),
        (
            "BRANCH-DECLARATION-EMPTY-OR-INCONSISTENT-CAPABILITY-SETS: empty supported_record_versions",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                supported_record_versions: Some(BTreeSet::new()),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::EmptyAdmittedSet,
        ),
        (
            "BRANCH-DECLARATION-EMPTY-OR-INCONSISTENT-CAPABILITY-SETS: CheckpointSagaRun without SagaRuns table",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                supported_tables: Some(BTreeSet::from([
                    IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                ])),
                supported_operations: Some(BTreeSet::from([
                    IdempotencyStoreOperationKind::CheckpointSagaRun,
                ])),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::OperationTableNotAdmitted {
                operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
                required_table: IdempotencyRecordTableKind::SagaRuns,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: retention.max < lease.min",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                lease_duration_bounds: Some(high_lease),
                retention_bounds: Some(low_retention),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::RetentionShorterThanLease {
                lease_duration_millis: 60_000,
                retention_duration_millis: 30_000,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: zero max_fingerprint_slots",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_fingerprint_slots: Some(0),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::FingerprintSlotCountExceedsMaximum {
                actual_count: 0,
                max_count: MAX_INPUT_FINGERPRINT_SLOTS,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: oversized max_fingerprint_slots",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_fingerprint_slots: Some(17),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::FingerprintSlotCountExceedsMaximum {
                actual_count: 17,
                max_count: MAX_INPUT_FINGERPRINT_SLOTS,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: zero max_single_use_custody_slots",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_single_use_custody_slots: Some(0),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::OutcomeOutputSlotCountExceedsMaximum {
                actual_count: 0,
                max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: oversized max_single_use_custody_slots",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_single_use_custody_slots: Some(17),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::OutcomeOutputSlotCountExceedsMaximum {
                actual_count: 17,
                max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: zero max_saga_compensable_stages",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_saga_compensable_stages: Some(0),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SagaStageCountExceedsMaximum {
                actual_count: 0,
                max_count: MAX_SAGA_STAGE_PROGRESS_ENTRIES,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: oversized max_saga_compensable_stages",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_saga_compensable_stages: Some(65),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SagaStageCountExceedsMaximum {
                actual_count: 65,
                max_count: MAX_SAGA_STAGE_PROGRESS_ENTRIES,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: zero max_scan_batch_records",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_scan_batch_records: Some(0),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::ScanBatchExceedsMaximum {
                actual_records: 0,
                max_records: MAX_SCAN_BATCH_RECORDS,
            },
        ),
        (
            "BRANCH-DECLARATION-BOUNDS-OR-CEILINGS-INVALID: oversized max_scan_batch_records",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                max_scan_batch_records: Some(MAX_SCAN_BATCH_RECORDS.saturating_add(1)),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::ScanBatchExceedsMaximum {
                actual_records: MAX_SCAN_BATCH_RECORDS.saturating_add(1),
                max_records: MAX_SCAN_BATCH_RECORDS,
            },
        ),
        (
            "BRANCH-DECLARATION-AT-REST-ENCRYPTION-DISABLED: enforces_at_rest_secret_encryption false",
            IdempotencyStoreDeclarationConstructorParamsOverrides {
                enforces_at_rest_secret_encryption: Some(false),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::AtRestSecretEncryptionMandatory,
        ),
    ];

    let valid_decl_params = build_idempotency_store_declaration_constructor_params(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let wrapped_primitive = IdempotencyStoreDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::ZeroFencingToken,
    );

    for (case_name, overrides, expected_err) in invalid_declarations {
        let params = build_idempotency_store_declaration_constructor_params(overrides);

        // Act
        let outcome = IdempotencyStoreDeclaration::try_new(params);
        let rendered = expected_err.to_string();
        let source_err = expected_err.source();

        // Assert
        assert_eq!(outcome, Err(expected_err.clone()), "{case_name}");
        assert!(!rendered.is_empty(), "{case_name}");
        assert!(source_err.is_none(), "{case_name}");
    }

    // Act
    let valid_decl = IdempotencyStoreDeclaration::try_new(valid_decl_params)
        .expect("valid Redb declaration admits");
    let wrapped_display = wrapped_primitive.to_string();
    let downcast_primitive = wrapped_primitive
        .source()
        .and_then(|cause| cause.downcast_ref::<IdempotencyPrimitiveError>());

    // Assert
    assert_eq!(valid_decl.identifier(), IdempotencyStoreIdentifier::Redb);
    assert!(!valid_decl.supported_tables().is_empty());
    assert!(!valid_decl.supported_operations().is_empty());
    assert!(!valid_decl.supported_record_versions().is_empty());
    assert!(
        valid_decl.retention_bounds().max_millis()
            >= valid_decl.lease_duration_bounds().min_millis()
    );
    assert_eq!(
        valid_decl.max_fingerprint_slots(),
        MAX_INPUT_FINGERPRINT_SLOTS
    );
    assert_eq!(
        valid_decl.max_single_use_custody_slots(),
        MAX_SINGLE_USE_CUSTODY_SLOTS
    );
    assert_eq!(valid_decl.max_saga_compensable_stages(), 64);
    assert_eq!(valid_decl.max_scan_batch_records(), MAX_SCAN_BATCH_RECORDS);
    assert!(valid_decl.enforces_at_rest_secret_encryption());
    assert!(valid_decl.can_raise_post_admission_failure());
    assert!(!wrapped_display.is_empty());
    assert_eq!(
        downcast_primitive,
        Some(&IdempotencyPrimitiveError::ZeroFencingToken)
    );
} // idempotency_store_declaration_enforces_capabilities_ceilings_and_mandatory_encryption

fn draw_strategy_sample<S: Strategy>(runner: &mut TestRunner, strategy: &S) -> S::Value {
    strategy
        .new_tree(runner)
        .expect("seeded proptest strategy produces a valid value tree")
        .current()
}

/// Covers: XA-03@v2, BRANCH-NAMESPACE-VALID, BRANCH-TIMING-POLICY-VALID, BRANCH-FINGERPRINT-FORM-VALID, BRANCH-FINGERPRINT-RECORD-VALID, BRANCH-CUSTODY-FORM-ADMITTED-AND-PROJECTIONS, BRANCH-ENCRYPTED-CUSTODY-RECORD-VALID, BRANCH-DEDUP-VALID-AND-PROJECTIONS, BRANCH-OUTCOME-FORM-VALID, BRANCH-OUTCOME-RECORD-VALID-AND-FORM-MATCH@v2, BRANCH-SAGA-RECORD-VALID, BRANCH-INPUT-AND-OUTPUT-FORM-PROJECTIONS, BRANCH-PLAN-PARAMS-VALID, BRANCH-DECLARATION-VALID
/// Contract: all twenty-nine test-support proptest strategies generate deterministic multi-sample form, witness, and record instances satisfying every domain invariant.
/// Arrange: deterministic ChaCha TestRunner seeded with fixed 32-byte seed across all twenty-nine arb_* strategies.
/// Act: draw 8 samples from each of the twenty-nine arb_* strategies and validate their projected invariants.
/// Assert: every generated sample passes form/bound/authority/causality validation and preserves non-empty capability sets and mandatory at-rest encryption.
#[test]
fn seeded_proptest_strategies_emit_valid_multi_sample_forms_and_records() {
    // Arrange
    let config = Config {
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5C_u8; 32]);
    let mut runner = TestRunner::new_with_rng(config, rng);

    let ns_strat = arb_idempotency_namespace();
    let lease_bounds_strat = arb_lease_duration_bounds();
    let ret_bounds_strat = arb_retention_bounds();
    let policy_strat = arb_retention_and_lease_policy();
    let rec_key_strat = arb_namespaced_record_key();
    let stage_key_strat = arb_namespaced_stage_key();
    let saga_key_strat = arb_namespaced_saga_run_key();
    let in_stage_strat = arb_in_flight_stage_lease();
    let lapsed_stage_strat = arb_lapsed_stage_lease();
    let in_saga_strat = arb_in_flight_saga_lease();
    let lapsed_saga_strat = arb_lapsed_saga_lease();
    let non_current_strat = arb_non_current_fencing_witness();
    let fp_form_strat = arb_input_fingerprint_slot_form();
    let fp_rec_strat = arb_input_fingerprint_record();
    let mismatch_strat = arb_stage_payload_mismatch_witness();
    let custody_form_strat = arb_single_use_custody_slot_form();
    let custody_rec_strat = arb_encrypted_custody_slot_record();
    let dedup_form_strat = arb_service_deduplication_form();
    let dedup_id_strat = arb_service_deduplication_identity();
    let out_slot_strat = arb_outcome_output_slot_declaration();
    let out_form_strat = arb_idempotency_outcome_record_form();
    let out_rec_strat = arb_idempotency_outcome_record();
    let obs_rec_strat = arb_observed_settlement_outcome_record();
    let saga_entry_strat = arb_saga_stage_progress_entry();
    let saga_rec_strat = arb_saga_run_progress_record();
    let in_form_strat = arb_idempotency_store_input_form();
    let out_op_form_strat = arb_idempotency_store_output_form();
    let plan_strat = arb_idempotency_store_plan_params();
    let decl_strat = arb_idempotency_store_declaration();

    for _ in 0..8 {
        // Act
        let ns = draw_strategy_sample(&mut runner, &ns_strat);
        let lease_b = draw_strategy_sample(&mut runner, &lease_bounds_strat);
        let ret_b = draw_strategy_sample(&mut runner, &ret_bounds_strat);
        let policy = draw_strategy_sample(&mut runner, &policy_strat);
        let rec_key = draw_strategy_sample(&mut runner, &rec_key_strat);
        let stg_key = draw_strategy_sample(&mut runner, &stage_key_strat);
        let run_key = draw_strategy_sample(&mut runner, &saga_key_strat);
        let in_stg = draw_strategy_sample(&mut runner, &in_stage_strat);
        let lap_stg = draw_strategy_sample(&mut runner, &lapsed_stage_strat);
        let in_sga = draw_strategy_sample(&mut runner, &in_saga_strat);
        let lap_sga = draw_strategy_sample(&mut runner, &lapsed_saga_strat);
        let non_cur = draw_strategy_sample(&mut runner, &non_current_strat);
        let fp_form = draw_strategy_sample(&mut runner, &fp_form_strat);
        let fp_rec = draw_strategy_sample(&mut runner, &fp_rec_strat);
        let mismatch = draw_strategy_sample(&mut runner, &mismatch_strat);
        let custody_form = draw_strategy_sample(&mut runner, &custody_form_strat);
        let custody_rec = draw_strategy_sample(&mut runner, &custody_rec_strat);
        let dedup_form = draw_strategy_sample(&mut runner, &dedup_form_strat);
        let dedup_id = draw_strategy_sample(&mut runner, &dedup_id_strat);
        let out_slot = draw_strategy_sample(&mut runner, &out_slot_strat);
        let out_form = draw_strategy_sample(&mut runner, &out_form_strat);
        let out_rec = draw_strategy_sample(&mut runner, &out_rec_strat);
        let obs_rec = draw_strategy_sample(&mut runner, &obs_rec_strat);
        let saga_entry = draw_strategy_sample(&mut runner, &saga_entry_strat);
        let saga_rec = draw_strategy_sample(&mut runner, &saga_rec_strat);
        let in_form = draw_strategy_sample(&mut runner, &in_form_strat);
        let out_op_form = draw_strategy_sample(&mut runner, &out_op_form_strat);
        let plan = draw_strategy_sample(&mut runner, &plan_strat);
        let decl = draw_strategy_sample(&mut runner, &decl_strat);

        // Assert
        assert!(!ns.as_str().is_empty());
        assert!(lease_b.min_millis() <= lease_b.max_millis());
        assert!(ret_b.min_millis() <= ret_b.max_millis());
        assert!(policy.retention_duration_millis() >= policy.lease_duration_millis());
        assert!(
            rec_key
                .table_kind()
                .admits_scope_kind(rec_key.key().scope_kind())
        );
        assert_eq!(
            stg_key.table_kind(),
            IdempotencyRecordTableKind::StageLeasesAndOutcomes
        );
        assert_eq!(run_key.table_kind(), IdempotencyRecordTableKind::SagaRuns);
        assert!(in_stg.lease_expires_at_unix_millis() > in_stg.stage_key().issued_at_unix_millis());
        assert!(lap_stg.observed_at_unix_millis() >= lap_stg.lease_expires_at_unix_millis());
        assert!(in_sga.lease_expires_at_unix_millis() > in_sga.run_key().issued_at_unix_millis());
        assert!(lap_sga.observed_at_unix_millis() >= lap_sga.lease_expires_at_unix_millis());
        assert_ne!(non_cur.presented_token(), non_cur.current_grant());
        assert_eq!(fp_form.validate_bounds(), Ok(fp_form));
        assert!(!fp_rec.slots().is_empty());
        assert!(mismatch.fingerprints_differ() || mismatch.deduplication_identities_differ());
        assert_eq!(
            custody_form.validate_custody_eligibility(),
            Ok(custody_form)
        );
        assert_eq!(
            custody_rec.slot_form().validate_custody_eligibility(),
            Ok(custody_rec.slot_form())
        );
        assert_eq!(dedup_form.validate_authority(), Ok(dedup_form));
        assert_eq!(
            dedup_id.form_descriptor().validate_authority(),
            Ok(dedup_id.form_descriptor())
        );
        assert_eq!(
            out_slot.custody_mode().is_single_use(),
            out_slot.single_use_custody_form().is_some()
        );
        if let IdempotencyOutcomeArmForm::OutputProducts { output_slots } = out_form.arm_form() {
            assert!(!output_slots.is_empty());
            assert!(output_slots.len() <= MAX_SETTLED_OUTPUT_SLOTS);
        }
        assert!(
            IdempotencyRecordTableKind::StageLeasesAndOutcomes
                .admits_scope_kind(out_rec.stage_key().scope_kind())
        );
        assert!(obs_rec.settled_at_unix_millis() >= obs_rec.stage_key().issued_at_unix_millis());
        assert_eq!(
            saga_entry.stage_key().scope_kind(),
            boundary_wrappers::idempotency_primitives::IdempotencyScopeKind::StageExecution
        );
        assert!(
            IdempotencyRecordTableKind::SagaRuns.admits_scope_kind(saga_rec.run_key().scope_kind())
        );
        if let Some(fixed) = in_form.operation_kind().fixed_table_kind() {
            assert_eq!(in_form.target_table_kind(), fixed);
        }
        assert!(!out_op_form.namespace().as_str().is_empty());
        assert!(!plan.admitted_tables().is_empty());
        assert!(decl.enforces_at_rest_secret_encryption());
    }
} // seeded_proptest_strategies_emit_valid_multi_sample_forms_and_records
