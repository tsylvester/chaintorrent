//! Unit tests proving table-partitioned namespaced keys and in-flight/observed/lapsed lease protocol witnesses in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use super::interface::{
    ClassifiedNamespacedKey, ClassifiedSagaLease, ClassifiedStageLease, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationError, InFlightRecordLease, InFlightSagaLease, InFlightStageLease,
    LapsedRecordLease, LapsedSagaLease, LapsedStageLease, NamespacedRecordKey,
    NamespacedSagaRunKey, NamespacedStageKey, ObservedSagaLease, ObservedStageLease,
};
use super::mock::build_retention_and_lease_policy;
use super::mock_keys_and_leases::{
    NamespacedRecordKeyConstructorParamsOverrides, NamespacedRecordKeyPartsParamsOverrides,
    NamespacedSagaRunKeyConstructorParamsOverrides, NamespacedStageKeyConstructorParamsOverrides,
    build_namespaced_execution_stage_key_params, build_namespaced_record_key_constructor_params,
    build_namespaced_record_key_parts_params, build_namespaced_saga_run_key,
    build_namespaced_saga_run_key_constructor_params, build_namespaced_stage_key,
    build_namespaced_stage_key_constructor_params,
};
use super::mock_lapsed_and_fencing::{
    LapsedRecordLeaseConstructorParamsOverrides, LapsedSagaLeaseConstructorParamsOverrides,
    LapsedStageLeaseConstructorParamsOverrides, build_lapsed_record_lease_constructor_params,
    build_lapsed_saga_lease_constructor_params, build_lapsed_stage_lease_constructor_params,
};
use super::mock_leases_and_fencing::{
    InFlightRecordLeaseConstructorParamsOverrides, InFlightSagaLeaseConstructorParamsOverrides,
    InFlightStageLeaseConstructorParamsOverrides, ObserveSagaLeaseParamsOverrides,
    ObserveStageLeaseParamsOverrides, ObservedSagaLeaseConstructorParamsOverrides,
    ObservedStageLeaseConstructorParamsOverrides, SagaLeaseGrantParamsOverrides,
    StageLeaseGrantParamsOverrides, build_in_flight_record_lease_constructor_params,
    build_in_flight_saga_lease, build_in_flight_saga_lease_constructor_params,
    build_in_flight_stage_lease, build_in_flight_stage_lease_constructor_params,
    build_observe_saga_lease_params, build_observe_stage_lease_params,
    build_observed_saga_lease_constructor_params, build_observed_stage_lease_constructor_params,
    build_saga_lease_grant_params, build_stage_lease_grant_params,
};
use super::mock_saga_and_forms::build_saga_run_progress_record;

/// Covers: XA-03@v2, BRANCH-NAMESPACED-KEY-FROM-PARTS-AND-CLASSIFY, BRANCH-NAMESPACED-TABLE-KEY-TRY-NEW
/// Contract: NamespacedRecordKey::from_parts, classify_table, NamespacedStageKey::from_execution_key, and into_record_key partition and widen table keys infallibly, while try_new refuses cross-table scopes with ScopeNotAdmittedByTable.
/// Arrange: StageExecution and SagaRun keys, ExecutionStageIdempotencyKey params, and mismatched (table_kind, key) constructor params.
/// Act: invoke from_parts, into_parts, classify_table, from_execution_key, into_record_key, and try_new across valid and cross-table inputs.
/// Assert: infallible constructors and classify_table preserve exact namespaces, table kinds, and keys, while cross-table try_new calls return ScopeNotAdmittedByTable.
#[test]
fn namespaced_keys_partition_tables_infallibly_and_reject_disjoint_scopes() {
    // Arrange
    let stage_raw = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let saga_raw = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let exec_params = build_namespaced_execution_stage_key_params(Default::default());
    let expected_exec_stage = exec_params.execution_key.into_stage_idempotency_key();

    // Act
    let stage_record_key = NamespacedRecordKey::from_parts(
        build_namespaced_record_key_parts_params(NamespacedRecordKeyPartsParamsOverrides {
            key: Some(stage_raw),
            ..Default::default()
        }),
    );
    let saga_record_key = NamespacedRecordKey::from_parts(
        build_namespaced_record_key_parts_params(NamespacedRecordKeyPartsParamsOverrides {
            key: Some(saga_raw),
            ..Default::default()
        }),
    );
    let stage_parts = stage_record_key.clone().into_parts();
    let classified_stage = stage_record_key.classify_table();
    let classified_saga = saga_record_key.classify_table();
    let from_exec = NamespacedStageKey::from_execution_key(exec_params);
    let bad_record = NamespacedRecordKey::try_new(build_namespaced_record_key_constructor_params(
        NamespacedRecordKeyConstructorParamsOverrides {
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            key: Some(saga_raw),
            ..Default::default()
        },
    ));
    let bad_stage = NamespacedStageKey::try_new(build_namespaced_stage_key_constructor_params(
        NamespacedStageKeyConstructorParamsOverrides {
            stage_key: Some(saga_raw),
            ..Default::default()
        },
    ));
    let bad_saga = NamespacedSagaRunKey::try_new(build_namespaced_saga_run_key_constructor_params(
        NamespacedSagaRunKeyConstructorParamsOverrides {
            run_key: Some(stage_raw),
            ..Default::default()
        },
    ));

    // Assert
    assert_eq!(
        stage_parts.table_kind,
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(stage_parts.key, stage_raw);
    assert_eq!(from_exec.stage_key(), expected_exec_stage);
    assert_eq!(
        from_exec.table_kind(),
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(from_exec.into_record_key().key(), expected_exec_stage);
    match classified_stage {
        ClassifiedNamespacedKey::Stage(narrowed) => {
            assert_eq!(narrowed.stage_key(), stage_raw);
            assert_eq!(narrowed.into_record_key().key(), stage_raw);
        }
        ClassifiedNamespacedKey::SagaRun(unexpected) => {
            panic!("expected Stage classification, got {unexpected:?}");
        }
    }
    match classified_saga {
        ClassifiedNamespacedKey::SagaRun(narrowed) => {
            assert_eq!(narrowed.run_key(), saga_raw);
            assert_eq!(narrowed.table_kind(), IdempotencyRecordTableKind::SagaRuns);
            assert_eq!(narrowed.into_record_key().key(), saga_raw);
        }
        ClassifiedNamespacedKey::Stage(unexpected) => {
            panic!("expected SagaRun classification, got {unexpected:?}");
        }
    }
    assert_eq!(
        bad_record,
        Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        bad_stage,
        Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        bad_saga,
        Err(IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
            table_kind: IdempotencyRecordTableKind::SagaRuns,
            scope_kind: IdempotencyScopeKind::StageExecution,
        })
    );
} // namespaced_keys_partition_tables_infallibly_and_reject_disjoint_scopes

/// Covers: XA-03@v2, BRANCH-IN-FLIGHT-LEASE-GRANT-AND-TRY-NEW
/// Contract: RetentionAndLeasePolicy::grant_stage_lease / grant_saga_lease and InFlight*Lease::try_new enforce nonzero non-overflowing grant timestamps and lease_expires_at_unix_millis > issued_at_unix_millis.
/// Arrange: default timing policy, stage and saga keys/records at issued_at 1_700_000_000_000, zero/overflow/pre-issue grant timestamps, and equal-to-issue expiry deadlines.
/// Act: invoke grant_stage_lease, grant_saga_lease, InFlightStageLease::try_new, InFlightSagaLease::try_new, and InFlightRecordLease::try_new.
/// Assert: zero/overflow/non-after deadlines return ZeroGrantOrSettlementTimestamp, TimestampDeadlineOverflow, or LeaseExpiryNotAfterKeyIssue while causal grants construct exact stage, saga, and record lease witnesses.
#[test]
fn in_flight_leases_grant_checked_deadlines_and_enforce_causal_expiry() {
    // Arrange
    let policy = build_retention_and_lease_policy(Default::default());
    let stage_key = build_namespaced_stage_key(Default::default());
    let issued_at = stage_key.stage_key().issued_at_unix_millis();
    let saga_record = build_saga_run_progress_record(Default::default());
    let saga_issued = saga_record.run_key().issued_at_unix_millis();
    let saga_rec_key = build_namespaced_saga_run_key(Default::default()).into_record_key();

    // Act
    let zero_grant = policy.grant_stage_lease(build_stage_lease_grant_params(
        StageLeaseGrantParamsOverrides {
            stage_key: Some(stage_key.clone()),
            granted_at_unix_millis: Some(0),
            ..Default::default()
        },
    ));
    let overflow_grant = policy.grant_saga_lease(build_saga_lease_grant_params(
        SagaLeaseGrantParamsOverrides {
            progress_record: Some(saga_record.clone()),
            granted_at_unix_millis: Some(u64::MAX),
            ..Default::default()
        },
    ));
    let non_after_stage =
        InFlightStageLease::try_new(build_in_flight_stage_lease_constructor_params(
            InFlightStageLeaseConstructorParamsOverrides {
                stage_key: Some(stage_key.clone()),
                lease_expires_at_unix_millis: Some(issued_at),
                ..Default::default()
            },
        ));
    let non_after_saga = InFlightSagaLease::try_new(build_in_flight_saga_lease_constructor_params(
        InFlightSagaLeaseConstructorParamsOverrides {
            progress_record: Some(saga_record.clone()),
            lease_expires_at_unix_millis: Some(saga_issued),
            ..Default::default()
        },
    ));
    let granted_stage = policy
        .grant_stage_lease(build_stage_lease_grant_params(
            StageLeaseGrantParamsOverrides {
                stage_key: Some(stage_key.clone()),
                granted_at_unix_millis: Some(issued_at),
                ..Default::default()
            },
        ))
        .expect("causal stage lease grant succeeds");
    let granted_saga = policy
        .grant_saga_lease(build_saga_lease_grant_params(
            SagaLeaseGrantParamsOverrides {
                progress_record: Some(saga_record.clone()),
                granted_at_unix_millis: Some(saga_issued),
                ..Default::default()
            },
        ))
        .expect("causal saga lease grant succeeds");
    let record_stage = InFlightRecordLease::try_new(
        build_in_flight_record_lease_constructor_params(Default::default()),
    )
    .expect("stage record lease admits");
    let record_saga =
        InFlightRecordLease::try_new(build_in_flight_record_lease_constructor_params(
            InFlightRecordLeaseConstructorParamsOverrides {
                record_key: Some(saga_rec_key.clone()),
                ..Default::default()
            },
        ))
        .expect("saga record lease admits");

    // Assert
    assert_eq!(
        zero_grant,
        Err(IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp)
    );
    assert_eq!(
        overflow_grant,
        Err(
            IdempotencyStoreDeclarationError::TimestampDeadlineOverflow {
                base_unix_millis: u64::MAX,
                duration_millis: policy.lease_duration_millis(),
            }
        )
    );
    assert_eq!(
        non_after_stage,
        Err(
            IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                issued_at_unix_millis: issued_at,
                lease_expires_at_unix_millis: issued_at,
            }
        )
    );
    assert_eq!(
        non_after_saga,
        Err(
            IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                issued_at_unix_millis: saga_issued,
                lease_expires_at_unix_millis: saga_issued,
            }
        )
    );
    assert_eq!(granted_stage.namespaced_stage_key(), &stage_key);
    assert_eq!(
        granted_stage.lease_expires_at_unix_millis(),
        issued_at.saturating_add(policy.lease_duration_millis())
    );
    assert_eq!(granted_saga.into_progress_record(), saga_record);
    assert_eq!(
        record_stage.table_kind(),
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(
        record_saga.table_kind(),
        IdempotencyRecordTableKind::SagaRuns
    );
    assert_eq!(record_saga.key(), saga_rec_key.key());
} // in_flight_leases_grant_checked_deadlines_and_enforce_causal_expiry

/// Covers: XA-03@v2, BRANCH-OBSERVED-LEASE-CLASSIFY-AND-LAPSED-TRY-NEW
/// Contract: ObservedStageLease / ObservedSagaLease and LapsedStageLease::classify / LapsedSagaLease::classify partition Live (< expiry) from Lapsed (>= expiry), while Lapsed*Lease::try_new refuses non-after expiry and live observation timestamps.
/// Arrange: in-flight stage and saga leases, before-expiry and at-expiry observation timestamps, and non-causal/still-live Lapsed*Lease candidates.
/// Act: invoke from_lease, try_new, classify, LapsedStageLease::try_new, LapsedSagaLease::try_new, and LapsedRecordLease::try_new.
/// Assert: observations < expiry classify Live, observations >= expiry classify Lapsed, and non-after expiry or live observations return LeaseExpiryNotAfterKeyIssue or LeaseStillLiveAtObservation.
#[test]
fn observed_and_lapsed_leases_classify_boundaries_and_reject_live_or_non_causal_timestamps() {
    // Arrange
    let stage_lease = build_in_flight_stage_lease(Default::default());
    let stage_issued = stage_lease.stage_key().issued_at_unix_millis();
    let stage_expiry = stage_lease.lease_expires_at_unix_millis();
    let saga_lease = build_in_flight_saga_lease(Default::default());
    let saga_issued = saga_lease.run_key().issued_at_unix_millis();
    let saga_expiry = saga_lease.lease_expires_at_unix_millis();
    let saga_rec_key = build_namespaced_saga_run_key(Default::default()).into_record_key();

    // Act
    let live_stage = LapsedStageLease::classify(ObservedStageLease::from_lease(
        build_observe_stage_lease_params(ObserveStageLeaseParamsOverrides {
            lease: Some(stage_lease.clone()),
            observed_at_unix_millis: Some(stage_expiry.saturating_sub(1)),
        }),
    ));
    let lapsed_stage_cls = LapsedStageLease::classify(
        ObservedStageLease::try_new(build_observed_stage_lease_constructor_params(
            ObservedStageLeaseConstructorParamsOverrides {
                stage_key: Some(stage_lease.namespaced_stage_key().clone()),
                active_fencing_token: Some(stage_lease.active_fencing_token()),
                lease_expires_at_unix_millis: Some(stage_expiry),
                observed_at_unix_millis: Some(stage_expiry),
            },
        ))
        .expect("causal observed stage lease admits"),
    );
    let live_saga = LapsedSagaLease::classify(ObservedSagaLease::from_lease(
        build_observe_saga_lease_params(ObserveSagaLeaseParamsOverrides {
            lease: Some(saga_lease.clone()),
            observed_at_unix_millis: Some(saga_expiry.saturating_sub(1)),
        }),
    ));
    let lapsed_saga_cls = LapsedSagaLease::classify(
        ObservedSagaLease::try_new(build_observed_saga_lease_constructor_params(
            ObservedSagaLeaseConstructorParamsOverrides {
                progress_record: Some(saga_lease.progress_record().clone()),
                active_fencing_token: Some(saga_lease.active_fencing_token()),
                lease_expires_at_unix_millis: Some(saga_expiry),
                observed_at_unix_millis: Some(saga_expiry),
            },
        ))
        .expect("causal observed saga lease admits"),
    );
    let non_after_lapsed_stage = LapsedStageLease::try_new(
        build_lapsed_stage_lease_constructor_params(LapsedStageLeaseConstructorParamsOverrides {
            stage_key: Some(stage_lease.namespaced_stage_key().clone()),
            lease_expires_at_unix_millis: Some(stage_issued),
            observed_at_unix_millis: Some(stage_expiry),
            ..Default::default()
        }),
    );
    let non_after_lapsed_saga = LapsedSagaLease::try_new(
        build_lapsed_saga_lease_constructor_params(LapsedSagaLeaseConstructorParamsOverrides {
            progress_record: Some(saga_lease.progress_record().clone()),
            lease_expires_at_unix_millis: Some(saga_issued),
            observed_at_unix_millis: Some(saga_expiry),
            ..Default::default()
        }),
    );
    let still_live_stage = LapsedStageLease::try_new(build_lapsed_stage_lease_constructor_params(
        LapsedStageLeaseConstructorParamsOverrides {
            lease_expires_at_unix_millis: Some(stage_expiry),
            observed_at_unix_millis: Some(stage_expiry.saturating_sub(1)),
            ..Default::default()
        },
    ));
    let still_live_saga = LapsedSagaLease::try_new(build_lapsed_saga_lease_constructor_params(
        LapsedSagaLeaseConstructorParamsOverrides {
            lease_expires_at_unix_millis: Some(saga_expiry),
            observed_at_unix_millis: Some(saga_expiry.saturating_sub(1)),
            ..Default::default()
        },
    ));
    let lapsed_record_saga = LapsedRecordLease::try_new(
        build_lapsed_record_lease_constructor_params(LapsedRecordLeaseConstructorParamsOverrides {
            record_key: Some(saga_rec_key.clone()),
            ..Default::default()
        }),
    )
    .expect("valid lapsed saga record lease admits");

    // Assert
    assert_eq!(live_stage, ClassifiedStageLease::Live(stage_lease));
    assert!(matches!(lapsed_stage_cls, ClassifiedStageLease::Lapsed(_)));
    assert_eq!(live_saga, ClassifiedSagaLease::Live(saga_lease));
    assert!(matches!(lapsed_saga_cls, ClassifiedSagaLease::Lapsed(_)));
    assert_eq!(
        non_after_lapsed_stage,
        Err(
            IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                issued_at_unix_millis: stage_issued,
                lease_expires_at_unix_millis: stage_issued,
            }
        )
    );
    assert_eq!(
        non_after_lapsed_saga,
        Err(
            IdempotencyStoreDeclarationError::LeaseExpiryNotAfterKeyIssue {
                issued_at_unix_millis: saga_issued,
                lease_expires_at_unix_millis: saga_issued,
            }
        )
    );
    assert_eq!(
        still_live_stage,
        Err(
            IdempotencyStoreDeclarationError::LeaseStillLiveAtObservation {
                lease_expires_at_unix_millis: stage_expiry,
                observed_at_unix_millis: stage_expiry.saturating_sub(1),
            }
        )
    );
    assert_eq!(
        still_live_saga,
        Err(
            IdempotencyStoreDeclarationError::LeaseStillLiveAtObservation {
                lease_expires_at_unix_millis: saga_expiry,
                observed_at_unix_millis: saga_expiry.saturating_sub(1),
            }
        )
    );
    assert_eq!(
        lapsed_record_saga.table_kind(),
        IdempotencyRecordTableKind::SagaRuns
    );
    assert_eq!(lapsed_record_saga.key(), saga_rec_key.key());
} // observed_and_lapsed_leases_classify_boundaries_and_reject_live_or_non_causal_timestamps
