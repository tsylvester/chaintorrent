//! Unit tests proving `RedbOperationErrorContext` construction, validation, and secret-free display for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceConstructorParamsOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, NamespacedSagaRunKeyOverrides, NamespacedStageKeyOverrides,
    build_idempotency_namespace, build_namespaced_saga_run_key, build_namespaced_stage_key,
};
use idempotency_store_port::error::IdempotencyStoreStageOperationKind;

use super::interface::{
    RedbErrorBuildReason, RedbOperationErrorContext, RedbSagaRunTargetContext,
    RedbScanOperationKind, RedbStageTargetContext, RedbTypedOperationContext,
};
use super::mock::{
    RedbOperationErrorContextConstructorParamsOverrides,
    RedbOperationErrorContextNewParamsOverrides,
    build_redb_operation_error_context_constructor_params,
    build_redb_operation_error_context_new_params,
};

/// Covers: XA-03@v2, BRANCH-OPERATION-CONTEXT-NEW-VALID, BRANCH-OPERATION-CONTEXT-TRY-NEW-VALID, BRANCH-OPERATION-CONTEXT-DISPLAY-SECRET-FREE
/// Contract: RedbOperationErrorContext::new covers StageScope, SagaRunScope, and TableScan in exact bijection with try_new and formats secret-free diagnostics naming operation, table, namespace, scope_kind, and fencing token without correlation digests.
/// Arrange: typed targets covering StageScope (Unscoped, NamespaceOnly, Keyed), SagaRunScope (Unscoped, NamespaceOnly, Keyed), and TableScan (ListLapsed and PurgeExpired) paired with independent expected field values.
/// Act: build each context via new(), rebuild via try_new() from its accessors, and format Display output.
/// Assert: every new() context matches its independent expected operation_kind, table_kind, namespace, stage_key, and fencing_token, equals its try_new() counterpart, and renders canonical names while omitting raw correlation digest bytes.
#[test]
fn operation_error_context_new_matches_try_new_and_displays_secret_free() {
    // Arrange
    let namespace = build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides {
        namespace: Some("holder.redb.ctx".to_owned()),
    });
    let raw_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([0xDE_u8; 32]),
            ..Default::default()
        });
    let stage_key = build_namespaced_stage_key(NamespacedStageKeyOverrides {
        namespace: Some(namespace.clone()),
        stage_key: Some(raw_stage_key),
    });
    let run_key = build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
        namespace: Some(namespace.clone()),
        ..Default::default()
    });
    let raw_run_key = run_key.run_key();
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(42_u64),
    });

    let cases = vec![
        (
            "stage_unscoped",
            RedbTypedOperationContext::StageScope {
                operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                target: RedbStageTargetContext::Unscoped,
            },
            IdempotencyStoreOperationKind::AcquireStageLease,
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            None,
            None,
            None,
        ),
        (
            "stage_namespace_only",
            RedbTypedOperationContext::StageScope {
                operation: IdempotencyStoreStageOperationKind::RenewStageLease,
                target: RedbStageTargetContext::NamespaceOnly {
                    namespace: namespace.clone(),
                },
            },
            IdempotencyStoreOperationKind::RenewStageLease,
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(namespace.clone()),
            None,
            None,
        ),
        (
            "stage_keyed_with_token",
            RedbTypedOperationContext::StageScope {
                operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                target: RedbStageTargetContext::Keyed {
                    stage_key,
                    optional_fencing_token: Some(token),
                },
            },
            IdempotencyStoreOperationKind::SettleStageOutcome,
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(namespace.clone()),
            Some(raw_stage_key),
            Some(token),
        ),
        (
            "saga_unscoped",
            RedbTypedOperationContext::SagaRunScope {
                target: RedbSagaRunTargetContext::Unscoped,
            },
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            Some(IdempotencyRecordTableKind::SagaRuns),
            None,
            None,
            None,
        ),
        (
            "saga_namespace_only",
            RedbTypedOperationContext::SagaRunScope {
                target: RedbSagaRunTargetContext::NamespaceOnly {
                    namespace: namespace.clone(),
                },
            },
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            Some(IdempotencyRecordTableKind::SagaRuns),
            Some(namespace.clone()),
            None,
            None,
        ),
        (
            "saga_keyed_with_token",
            RedbTypedOperationContext::SagaRunScope {
                target: RedbSagaRunTargetContext::Keyed {
                    run_key,
                    optional_fencing_token: Some(token),
                },
            },
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            Some(IdempotencyRecordTableKind::SagaRuns),
            Some(namespace.clone()),
            Some(raw_run_key),
            Some(token),
        ),
        (
            "scan_list_lapsed_scoped",
            RedbTypedOperationContext::TableScan {
                operation: RedbScanOperationKind::ListLapsed,
                table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                namespace: Some(namespace.clone()),
            },
            IdempotencyStoreOperationKind::ListLapsedRecords,
            Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            Some(namespace),
            None,
            None,
        ),
        (
            "scan_purge_expired_unscoped",
            RedbTypedOperationContext::TableScan {
                operation: RedbScanOperationKind::PurgeExpired,
                table_kind: None,
                namespace: None,
            },
            IdempotencyStoreOperationKind::PurgeExpiredRecords,
            None,
            None,
            None,
            None,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(
                case_name,
                target,
                expected_op,
                expected_table,
                expected_ns,
                expected_key,
                expected_token,
            )| {
                let new_params = build_redb_operation_error_context_new_params(
                    RedbOperationErrorContextNewParamsOverrides {
                        target: Some(target),
                    },
                );
                let built = RedbOperationErrorContext::new(new_params);
                let rebuilt = RedbOperationErrorContext::try_new(
                    build_redb_operation_error_context_constructor_params(
                        RedbOperationErrorContextConstructorParamsOverrides {
                            operation_kind: Some(built.operation_kind()),
                            table_kind: Some(built.table_kind()),
                            namespace: Some(built.namespace().cloned()),
                            stage_key: Some(built.stage_key()),
                            fencing_token: Some(built.fencing_token()),
                        },
                    ),
                );
                let rendered = built.to_string();
                (
                    case_name,
                    built,
                    rebuilt,
                    rendered,
                    expected_op,
                    expected_table,
                    expected_ns,
                    expected_key,
                    expected_token,
                )
            },
        )
        .collect();

    // Assert
    for (
        case_name,
        built,
        rebuilt,
        rendered,
        expected_op,
        expected_table,
        expected_ns,
        expected_key,
        expected_token,
    ) in results
    {
        assert_eq!(built.operation_kind(), expected_op, "case={case_name}");
        assert_eq!(built.table_kind(), expected_table, "case={case_name}");
        assert_eq!(built.namespace(), expected_ns.as_ref(), "case={case_name}");
        assert_eq!(built.stage_key(), expected_key, "case={case_name}");
        assert_eq!(built.fencing_token(), expected_token, "case={case_name}");
        assert_eq!(rebuilt, Ok(built), "case={case_name}");
        assert!(
            rendered.contains(expected_op.name()),
            "case={case_name}: missing operation name"
        );
        if let Some(table) = expected_table {
            assert!(
                rendered.contains(table.name()),
                "case={case_name}: missing table name"
            );
        }
        if let Some(ns) = expected_ns {
            assert!(
                rendered.contains(ns.as_str()),
                "case={case_name}: missing namespace"
            );
        }
        if let Some(key) = expected_key {
            assert!(
                rendered.contains(key.scope_kind().name()),
                "case={case_name}: missing scope kind"
            );
        }
        if let Some(tok) = expected_token {
            assert!(
                rendered.contains(&tok.to_string()),
                "case={case_name}: missing fencing token"
            );
        }
        assert!(
            !rendered.contains("dedede"),
            "case={case_name}: leaked correlation digest bytes"
        );
    }
} // operation_error_context_new_matches_try_new_and_displays_secret_free

/// Covers: XA-03@v2, BRANCH-OPERATION-CONTEXT-TRY-NEW-TABLE-OR-SCAN-INVALID, BRANCH-OPERATION-CONTEXT-TRY-NEW-KEY-OR-TOKEN-INVALID
/// Contract: RedbOperationErrorContext::try_new fails closed on table mismatches, scan keys/tokens, orphan fencing tokens, unnamespaced stage keys, and cross-table key scopes.
/// Arrange: invalid parameter combinations for each of the five refusal conditions.
/// Act: invoke RedbOperationErrorContext::try_new on each invalid parameter bundle.
/// Assert: every call returns the exact expected RedbErrorBuildReason variant.
#[test]
fn operation_error_context_try_new_refuses_invalid_table_scan_key_and_token_combinations() {
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let token = build_fencing_token(Default::default());

    let wrong_table_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            table_kind: Some(Some(IdempotencyRecordTableKind::SagaRuns)),
            ..Default::default()
        },
    );
    let missing_fixed_table_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
            table_kind: Some(None),
            ..Default::default()
        },
    );
    let scan_with_key_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
            table_kind: Some(Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes)),
            stage_key: Some(Some(stage_key)),
            fencing_token: Some(None),
            ..Default::default()
        },
    );
    let scan_with_token_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::PurgeExpiredRecords),
            table_kind: Some(None),
            stage_key: Some(None),
            fencing_token: Some(Some(token)),
            ..Default::default()
        },
    );
    let orphan_token_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
            stage_key: Some(None),
            fencing_token: Some(Some(token)),
            ..Default::default()
        },
    );
    let unnamespaced_key_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            namespace: Some(None),
            stage_key: Some(Some(stage_key)),
            fencing_token: Some(None),
            ..Default::default()
        },
    );
    let wrong_scope_stage_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            stage_key: Some(Some(saga_key)),
            fencing_token: Some(None),
            ..Default::default()
        },
    );
    let wrong_scope_saga_params = build_redb_operation_error_context_constructor_params(
        RedbOperationErrorContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
            stage_key: Some(Some(stage_key)),
            fencing_token: Some(None),
            ..Default::default()
        },
    );

    // Act
    let wrong_table_res = RedbOperationErrorContext::try_new(wrong_table_params);
    let missing_fixed_table_res = RedbOperationErrorContext::try_new(missing_fixed_table_params);
    let scan_with_key_res = RedbOperationErrorContext::try_new(scan_with_key_params);
    let scan_with_token_res = RedbOperationErrorContext::try_new(scan_with_token_params);
    let orphan_token_res = RedbOperationErrorContext::try_new(orphan_token_params);
    let unnamespaced_key_res = RedbOperationErrorContext::try_new(unnamespaced_key_params);
    let wrong_scope_stage_res = RedbOperationErrorContext::try_new(wrong_scope_stage_params);
    let wrong_scope_saga_res = RedbOperationErrorContext::try_new(wrong_scope_saga_params);

    // Assert
    assert_eq!(
        wrong_table_res,
        Err(RedbErrorBuildReason::OperationTableMismatch {
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            actual_table: Some(IdempotencyRecordTableKind::SagaRuns),
        })
    );
    assert_eq!(
        missing_fixed_table_res,
        Err(RedbErrorBuildReason::OperationTableMismatch {
            operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
            expected_table: IdempotencyRecordTableKind::SagaRuns,
            actual_table: None,
        })
    );
    assert_eq!(
        scan_with_key_res,
        Err(RedbErrorBuildReason::ScanOperationForbidsKeyOrToken {
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
        })
    );
    assert_eq!(
        scan_with_token_res,
        Err(RedbErrorBuildReason::ScanOperationForbidsKeyOrToken {
            operation_kind: IdempotencyStoreOperationKind::PurgeExpiredRecords,
        })
    );
    assert_eq!(
        orphan_token_res,
        Err(RedbErrorBuildReason::FencingTokenWithoutStageKey)
    );
    assert_eq!(
        unnamespaced_key_res,
        Err(RedbErrorBuildReason::StageKeyWithoutNamespace)
    );
    assert_eq!(
        wrong_scope_stage_res,
        Err(RedbErrorBuildReason::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        wrong_scope_saga_res,
        Err(RedbErrorBuildReason::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            scope_kind: IdempotencyScopeKind::StageExecution,
        })
    );
} // operation_error_context_try_new_refuses_invalid_table_scan_key_and_token_combinations
