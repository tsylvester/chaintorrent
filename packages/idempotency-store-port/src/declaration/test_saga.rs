//! Unit tests proving per-stage and run-level saga progress checkpoint constructors in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};

use super::interface::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    SagaEscalationState, SagaOperatorAlertState, SagaRunLifecycleState, SagaRunProgressRecord,
    SagaStageProgressEntry, SagaStageProgressState, ValidSagaLifecycleAndEscalation,
};
use super::mock_infallible_saga_and_plan::{
    FencedSagaEscalationParamsOverrides, InitialSagaRunProgressParamsOverrides,
    ReclaimedSagaRunParamsOverrides, build_fenced_saga_escalation_params,
    build_initial_saga_run_progress_params, build_reclaimed_saga_run_params,
};
use super::mock_lapsed_and_fencing::{LapsedSagaLeaseOverrides, build_lapsed_saga_lease};
use super::mock_saga_and_forms::{
    SagaRunProgressRecordConstructorParamsOverrides,
    SagaStageProgressEntryConstructorParamsOverrides,
    build_saga_run_progress_record_constructor_params, build_saga_stage_progress_entry,
    build_saga_stage_progress_entry_constructor_params,
};

/// Covers: XA-03@v2, BRANCH-SAGA-ENTRY-INVALID-KEY-SCOPES-OR-CORRELATION, BRANCH-SAGA-ENTRY-MISSING-TRANSITION-CHILD-KEY, BRANCH-SAGA-ENTRY-VALID, BRANCH-SAGA-RECORD-INVALID-RUN-SCOPE-OR-TIMESTAMP, BRANCH-SAGA-RECORD-STAGE-COUNT-OR-ORDER-INVALID, BRANCH-SAGA-RECORD-CORRELATION-OR-ESCALATION-INVALID, BRANCH-SAGA-RECORD-VALID
/// Contract: SagaStageProgressEntry and SagaRunProgressRecord enforce StageExecution/SagaCompensation/SagaFinalizer/SagaRun scopes, run-wide correlation_id equality, transition child keys, causal timestamps, <= 64 strictly ascending stage indices, and mandatory non-Clear escalation on unresolvable failures.
/// Arrange: wrong-scope and mismatched-correlation stage/child keys, missing compensation/finalizer keys, non-SagaRun/pre-issue run checkpoints, >64 and non-ascending stage lists, unescalated unresolvable runs, and valid checkpoints.
/// Act: invoke SagaStageProgressEntry::try_new and SagaRunProgressRecord::try_new across every invalid and valid case.
/// Assert: every invalid entry or run checkpoint returns its exact typed error while valid checkpoints preserve all progress metadata.
#[test]
fn saga_stage_entries_and_run_progress_records_enforce_scopes_correlation_and_escalation() {
    // Arrange
    let run_corr = [0x11_u8; CORRELATION_ID_BYTE_LENGTH];
    let foreign_corr = [0x99_u8; CORRELATION_ID_BYTE_LENGTH];
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some(run_corr),
        ..Default::default()
    });
    let inner_call_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
            correlation_id: Some(run_corr),
            ..Default::default()
        });
    let foreign_comp_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
            correlation_id: Some(foreign_corr),
            ..Default::default()
        });
    let foreign_fin_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
            correlation_id: Some(foreign_corr),
            ..Default::default()
        });

    let invalid_entry_cases = [
        (
            "BRANCH-SAGA-ENTRY-INVALID-KEY-SCOPES-OR-CORRELATION: non-StageExecution stage_key",
            SagaStageProgressEntryConstructorParamsOverrides {
                stage_key: Some(inner_call_key),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            },
        ),
        (
            "BRANCH-SAGA-ENTRY-INVALID-KEY-SCOPES-OR-CORRELATION: wrong compensation_key scope",
            SagaStageProgressEntryConstructorParamsOverrides {
                stage_key: Some(stage_key),
                compensation_key: Some(Some(inner_call_key)),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            },
        ),
        (
            "BRANCH-SAGA-ENTRY-INVALID-KEY-SCOPES-OR-CORRELATION: wrong finalizer_key scope",
            SagaStageProgressEntryConstructorParamsOverrides {
                stage_key: Some(stage_key),
                finalizer_key: Some(Some(inner_call_key)),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            },
        ),
        (
            "BRANCH-SAGA-ENTRY-INVALID-KEY-SCOPES-OR-CORRELATION: mismatched compensation correlation_id",
            SagaStageProgressEntryConstructorParamsOverrides {
                stage_key: Some(stage_key),
                compensation_key: Some(Some(foreign_comp_key)),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SagaCorrelationMismatch,
        ),
        (
            "BRANCH-SAGA-ENTRY-INVALID-KEY-SCOPES-OR-CORRELATION: mismatched finalizer correlation_id",
            SagaStageProgressEntryConstructorParamsOverrides {
                stage_key: Some(stage_key),
                finalizer_key: Some(Some(foreign_fin_key)),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SagaCorrelationMismatch,
        ),
        (
            "BRANCH-SAGA-ENTRY-MISSING-TRANSITION-CHILD-KEY: CompensationInFlight without compensation_key",
            SagaStageProgressEntryConstructorParamsOverrides {
                stage_key: Some(stage_key),
                progress_state: Some(SagaStageProgressState::CompensationInFlight),
                compensation_key: Some(None),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::MissingSagaTransitionChildKey,
        ),
        (
            "BRANCH-SAGA-ENTRY-MISSING-TRANSITION-CHILD-KEY: Finalized without finalizer_key",
            SagaStageProgressEntryConstructorParamsOverrides {
                stage_key: Some(stage_key),
                progress_state: Some(SagaStageProgressState::Finalized),
                finalizer_key: Some(None),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::MissingSagaTransitionChildKey,
        ),
    ];

    let valid_entry =
        build_saga_stage_progress_entry(SagaStageProgressEntryConstructorParamsOverrides {
            topological_index: Some(0),
            stage_key: Some(stage_key),
            progress_state: Some(SagaStageProgressState::Compensated),
            ..Default::default()
        });
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some(run_corr),
        issued_at_unix_millis: Some(1_700_000_010_000),
        ..Default::default()
    });
    let too_many_stages: Vec<SagaStageProgressEntry> = (0_u16..65_u16)
        .map(|idx| {
            build_saga_stage_progress_entry(SagaStageProgressEntryConstructorParamsOverrides {
                topological_index: Some(idx),
                stage_key: Some(stage_key),
                ..Default::default()
            })
        })
        .collect();
    let entry_two =
        build_saga_stage_progress_entry(SagaStageProgressEntryConstructorParamsOverrides {
            topological_index: Some(2),
            stage_key: Some(stage_key),
            ..Default::default()
        });
    let foreign_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some(foreign_corr),
            stage_identity_digest: Some([0x77_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        });
    let foreign_entry =
        build_saga_stage_progress_entry(SagaStageProgressEntryConstructorParamsOverrides {
            topological_index: Some(0),
            stage_key: Some(foreign_stage_key),
            ..Default::default()
        });
    let unresolvable_entry =
        build_saga_stage_progress_entry(SagaStageProgressEntryConstructorParamsOverrides {
            topological_index: Some(1),
            stage_key: Some(stage_key),
            progress_state: Some(SagaStageProgressState::CompensationUnresolvable),
            ..Default::default()
        });
    let invalid_run_cases = [
        (
            "BRANCH-SAGA-RECORD-INVALID-RUN-SCOPE-OR-TIMESTAMP: non-SagaRun run_key",
            SagaRunProgressRecordConstructorParamsOverrides {
                run_key: Some(stage_key),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::SagaRuns,
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
        ),
        (
            "BRANCH-SAGA-RECORD-INVALID-RUN-SCOPE-OR-TIMESTAMP: updated_at precedes issued_at",
            SagaRunProgressRecordConstructorParamsOverrides {
                run_key: Some(run_key),
                updated_at_unix_millis: Some(1_700_000_009_999),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue {
                issued_at_unix_millis: 1_700_000_010_000,
                settled_at_unix_millis: 1_700_000_009_999,
            },
        ),
        (
            "BRANCH-SAGA-RECORD-STAGE-COUNT-OR-ORDER-INVALID: 65 compensable stages",
            SagaRunProgressRecordConstructorParamsOverrides {
                run_key: Some(run_key),
                compensable_stages: Some(too_many_stages),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SagaStageCountExceedsMaximum {
                actual_count: 65,
                max_count: MAX_SAGA_STAGE_PROGRESS_ENTRIES,
            },
        ),
        (
            "BRANCH-SAGA-RECORD-STAGE-COUNT-OR-ORDER-INVALID: non-ascending topological_index",
            SagaRunProgressRecordConstructorParamsOverrides {
                run_key: Some(run_key),
                compensable_stages: Some(vec![entry_two, valid_entry]),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::NonAscendingSlotIndex {
                previous_slot_index: 2,
                offending_slot_index: 0,
            },
        ),
        (
            "BRANCH-SAGA-RECORD-CORRELATION-OR-ESCALATION-INVALID: foreign stage correlation_id",
            SagaRunProgressRecordConstructorParamsOverrides {
                run_key: Some(run_key),
                compensable_stages: Some(vec![foreign_entry]),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::SagaCorrelationMismatch,
        ),
        (
            "BRANCH-SAGA-RECORD-CORRELATION-OR-ESCALATION-INVALID: EscalatedUnresolvable with Clear",
            SagaRunProgressRecordConstructorParamsOverrides {
                run_key: Some(run_key),
                lifecycle_state: Some(SagaRunLifecycleState::EscalatedUnresolvable),
                escalation_state: Some(SagaEscalationState::Clear),
                compensable_stages: Some(vec![valid_entry]),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::UnresolvableSagaRequiresEscalation,
        ),
        (
            "BRANCH-SAGA-RECORD-CORRELATION-OR-ESCALATION-INVALID: CompensationUnresolvable stage with Clear",
            SagaRunProgressRecordConstructorParamsOverrides {
                run_key: Some(run_key),
                lifecycle_state: Some(SagaRunLifecycleState::CompensatingReverse),
                escalation_state: Some(SagaEscalationState::Clear),
                compensable_stages: Some(vec![valid_entry, unresolvable_entry]),
                ..Default::default()
            },
            IdempotencyStoreDeclarationError::UnresolvableSagaRequiresEscalation,
        ),
    ];
    let valid_run_params = build_saga_run_progress_record_constructor_params(
        SagaRunProgressRecordConstructorParamsOverrides {
            run_key: Some(run_key),
            lifecycle_state: Some(SagaRunLifecycleState::EscalatedUnresolvable),
            escalation_state: Some(SagaEscalationState::PendingOperatorAlert),
            compensable_stages: Some(vec![valid_entry, unresolvable_entry]),
            ..Default::default()
        },
    );

    for (case_name, overrides, expected_err) in invalid_entry_cases {
        let params = build_saga_stage_progress_entry_constructor_params(overrides);

        // Act
        let outcome = SagaStageProgressEntry::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    for (case_name, overrides, expected_err) in invalid_run_cases {
        let params = build_saga_run_progress_record_constructor_params(overrides);

        // Act
        let outcome = SagaRunProgressRecord::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{case_name}");
    }

    // Act
    let valid_run = SagaRunProgressRecord::try_new(valid_run_params)
        .expect("valid escalated saga run progress record admits");

    // Assert
    assert_eq!(valid_entry.topological_index(), 0);
    assert_eq!(valid_entry.stage_key(), stage_key);
    assert!(valid_entry.compensation_key().is_some());
    assert!(valid_entry.finalizer_key().is_none());
    assert_eq!(
        valid_entry.progress_state(),
        SagaStageProgressState::Compensated
    );
    assert_eq!(valid_run.run_key(), run_key);
    assert_eq!(
        valid_run.lifecycle_state(),
        SagaRunLifecycleState::EscalatedUnresolvable
    );
    assert_eq!(
        valid_run.escalation_state(),
        SagaEscalationState::PendingOperatorAlert
    );
    assert_eq!(valid_run.compensable_stages().len(), 2);
} // saga_stage_entries_and_run_progress_records_enforce_scopes_correlation_and_escalation

/// Covers: XA-03@v2, BRANCH-SAGA-RECORD-INFALLIBLE-CONSTRUCTORS
/// Contract: SagaRunProgressRecord::from_initial_run, from_lapsed_reclamation, and from_fenced_escalation construct and transition run-level saga checkpoints infallibly while namespaced_run_key projects NamespacedSagaRunKey.
/// Arrange: initial saga run params, a LapsedSagaLease with advanced fencing token 3, and FencedSagaEscalationParams with AlertDispatched.
/// Act: invoke from_initial_run, from_lapsed_reclamation, from_fenced_escalation, and namespaced_run_key.
/// Assert: initial checkpoint starts at issued_at with empty stages, reclaimed checkpoint preserves stages at observed_at and token 3, and fenced escalation transitions to EscalatedUnresolvable and AlertDispatched.
#[test]
fn saga_run_progress_record_infallible_constructors_preserve_correlation_reclamation_and_escalation()
 {
    // Arrange
    let alert_names = SagaOperatorAlertState::ALL.map(SagaOperatorAlertState::name);
    let initial_params =
        build_initial_saga_run_progress_params(InitialSagaRunProgressParamsOverrides {
            lifecycle_and_escalation: Some(ValidSagaLifecycleAndEscalation::ExecutingForward {
                escalation_state: SagaEscalationState::Clear,
            }),
            ..Default::default()
        });
    let expected_ns_key = initial_params.run_key.clone();
    let lapsed = build_lapsed_saga_lease(LapsedSagaLeaseOverrides {
        observed_at_unix_millis: Some(1_800_000_050_000),
        ..Default::default()
    });
    let expected_stages_len = lapsed.progress_record().compensable_stages().len();
    let token_three =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let token_four =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });

    // Act
    let initial_rec = SagaRunProgressRecord::from_initial_run(initial_params);
    let reclaimed_rec = SagaRunProgressRecord::from_lapsed_reclamation(
        build_reclaimed_saga_run_params(ReclaimedSagaRunParamsOverrides {
            lapsed_lease: Some(lapsed),
            reclaimed_fencing_token: Some(token_three),
        }),
    );
    let escalated_rec = SagaRunProgressRecord::from_fenced_escalation(
        build_fenced_saga_escalation_params(FencedSagaEscalationParamsOverrides {
            previous_record: Some(reclaimed_rec.clone()),
            fencing_token: Some(token_four),
            alert_state: Some(SagaOperatorAlertState::AlertDispatched),
        }),
    );

    // Assert
    assert_eq!(alert_names, ["pending_operator_alert", "alert_dispatched"]);
    assert_eq!(initial_rec.namespaced_run_key(), expected_ns_key);
    assert_eq!(
        initial_rec.updated_at_unix_millis(),
        expected_ns_key.run_key().issued_at_unix_millis()
    );
    assert!(initial_rec.compensable_stages().is_empty());
    assert_eq!(reclaimed_rec.fencing_token(), token_three);
    assert_eq!(reclaimed_rec.updated_at_unix_millis(), 1_800_000_050_000);
    assert_eq!(
        reclaimed_rec.compensable_stages().len(),
        expected_stages_len
    );
    assert_eq!(escalated_rec.fencing_token(), token_four);
    assert_eq!(
        escalated_rec.lifecycle_state(),
        SagaRunLifecycleState::EscalatedUnresolvable
    );
    assert_eq!(
        escalated_rec.escalation_state(),
        SagaEscalationState::AlertDispatched
    );
} // saga_run_progress_record_infallible_constructors_preserve_correlation_reclamation_and_escalation
