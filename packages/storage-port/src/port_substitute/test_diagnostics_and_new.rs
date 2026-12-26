//! Unit tests covering secret-free `InMemoryStoragePort::fmt` diagnostics, local error `Display` and `Error::source`,
//! and `InMemoryStoragePort::new` across all nine closed initial service states.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};

use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointForm, StorageDeclarationConstructorParamsOverrides,
    StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
    StorageTransactionForm, build_storage_declaration,
};
use crate::error::{StorageFailedOperationForm, StoragePreCustodyDisposition};

use super::{
    InMemoryStoragePort, InMemoryStoragePortConstructorParamsOverrides,
    MAX_PORT_CONTRACT_CASES_PER_FORM, StorageOuterEdgePreCustodyFault, StoragePortContractCheck,
    StoragePortContractError, StoragePortContractRegressionCaseOverrides,
    StoragePortContractSubject, StorageSubstituteMemberError, StorageSubstituteServiceState,
    build_in_memory_storage_port, build_in_memory_storage_port_constructor_params,
    build_storage_port_contract_regression_case,
};

/// Covers: XA-03@v3, BRANCH-SUBSTITUTE-DIAGNOSTICS-AND-LOCAL-ERROR-SOURCE
/// Contract: InMemoryStoragePort::fmt renders secret-free summary counts while Display and Error::source on local StorageSubstituteMemberError variants and StoragePortContractError render canonical identifier spellings and return None.
/// Arrange: operational InMemoryStoragePort, all seventeen local StorageSubstituteMemberError variants, and all three StoragePortContractError variants.
/// Act: format Debug on InMemoryStoragePort and Display plus Error::source on every local member error and port-contract error variant.
/// Assert: InMemoryStoragePort Debug carries mode "operational" and zero-count summaries, every Display output is non-empty and carries canonical spellings with zero secret bytes, and every local Error::source() returns None.
#[test]
fn substitute_diagnostics_and_local_error_sources_render_secret_free_text() {
    // Arrange
    let tok2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let port = build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
        initial_state: Some(StorageSubstituteServiceState::Operational {
            initial_fencing_floor: Some(tok2),
        }),
        ..InMemoryStoragePortConstructorParamsOverrides::default()
    });
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_op_form = StorageFailedOperationForm::Transaction(StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    });
    let cp_form = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let cp_op_form = StorageFailedOperationForm::Checkpoint(cp_form);
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let local_member_errors = [
        StorageSubstituteMemberError::OuterEdgePreCustody {
            fault: StorageOuterEdgePreCustodyFault::ReadOnlyBackingStore,
        },
        StorageSubstituteMemberError::BudgetQuotaExhausted {
            budget_domain: StorageBudgetDomain::CiphertextStore,
        },
        StorageSubstituteMemberError::PayloadMetadataDisagreesWithRequest {
            operation_form: tx_op_form,
        },
        StorageSubstituteMemberError::BatchOperationsExceedPlanLimit {
            actual_count: 3,
            max_batch_operations: 1,
        },
        StorageSubstituteMemberError::UnexpectedSingleUseOnReadSnapshot { attached_count: 2 },
        StorageSubstituteMemberError::SecretBearingSingleUseAttachment {
            secret_form,
            custody_class: SecretCustodyClass::CustodyProtected,
        },
        StorageSubstituteMemberError::UnacceptedCheckpointTableSchema {
            checkpoint_form: cp_form,
            table_schema: jobs_schema,
        },
        StorageSubstituteMemberError::SupersededFencingToken {
            presented: FencingToken::initial(),
            authoritative_floor: tok2,
        },
        StorageSubstituteMemberError::UnknownResumeIdempotencyKey {
            operation_form: cp_op_form,
        },
        StorageSubstituteMemberError::CompareAndSwapConflict {
            table_schema: jobs_schema,
        },
        StorageSubstituteMemberError::DuplicateCheckpointIdentifier {
            store_root: StorageRootIdentifier::JobStore,
        },
        StorageSubstituteMemberError::CheckpointNotFound {
            store_root: StorageRootIdentifier::JobStore,
        },
        StorageSubstituteMemberError::CheckpointVersionMismatch {
            store_root: StorageRootIdentifier::JobStore,
            expected_version: StorageSchemaVersion::V1,
            actual_version: StorageSchemaVersion::V1,
        },
        StorageSubstituteMemberError::MigrationTargetOrNonceConflict {
            checkpoint_form: cp_form,
        },
        StorageSubstituteMemberError::SimulatedCrashBeforeCommit {
            operation_form: tx_op_form,
        },
        StorageSubstituteMemberError::SimulatedAmbiguousInFlightCrash {
            operation_form: cp_op_form,
        },
        StorageSubstituteMemberError::SimulatedPostCommitNotificationDrop {
            operation_form: tx_op_form,
        },
    ];
    let contract_errors = [
        StoragePortContractError::InvalidCasesPerForm {
            cases_per_form: 99,
            max_cases_per_form: MAX_PORT_CONTRACT_CASES_PER_FORM,
        },
        StoragePortContractError::UnselectedMember {
            identifier: StorageIdentifier::Redb,
        },
        StoragePortContractError::ContractViolation {
            check: StoragePortContractCheck::AtomicBatchRollbackAndSnapshotIsolation,
            subject: StoragePortContractSubject::TableSchema(jobs_schema),
            detail: String::from("uncommitted batch row leaked"),
            minimized_regression_case: build_storage_port_contract_regression_case(
                StoragePortContractRegressionCaseOverrides {
                    check: Some(StoragePortContractCheck::AtomicBatchRollbackAndSnapshotIsolation),
                    subject: Some(StoragePortContractSubject::TableSchema(jobs_schema)),
                    sample_seed: Some(77),
                    case_index: Some(0),
                },
            ),
        },
    ];

    // Act
    let port_debug = format!("{port:?}");
    let member_texts: Vec<String> = local_member_errors
        .iter()
        .map(ToString::to_string)
        .collect();
    let contract_texts: Vec<String> = contract_errors.iter().map(ToString::to_string).collect();

    // Assert
    let expected_member_tokens = [
        "read_only_backing_store",
        "ciphertext_store",
        "atomic_write",
        "max_batch_operations 1",
        "2 attached single-use",
        "wrapping_key:custody_protected:32B",
        "commit_migration",
        "superseded by authoritative floor",
        "ResumeByKey",
        "jobs",
        "job_store",
        "job_store",
        "expected `v1`, actual `v1`",
        "commit_migration",
        "atomic_write",
        "commit_migration",
        "atomic_write",
    ];
    assert!(port_debug.contains("InMemoryStoragePort"));
    assert!(port_debug.contains("operational"));
    assert!(port_debug.contains("table_count: 0"));
    assert!(port_debug.contains("checkpoint_count: 0"));
    assert!(port_debug.contains("idempotency_record_count: 0"));
    assert!(member_texts.iter().all(|text| !text.is_empty()));
    for (idx, expected_token) in expected_member_tokens.iter().enumerate() {
        assert!(
            member_texts[idx].contains(expected_token),
            "local member error index {idx} Display `{}` missing `{expected_token}`",
            member_texts[idx]
        );
    }
    assert!(local_member_errors.iter().all(|err| err.source().is_none()));
    assert!(contract_texts.iter().all(|text| !text.is_empty()));
    assert!(contract_texts[0].contains("99"));
    assert!(contract_texts[1].contains("redb"));
    assert!(contract_texts[2].contains("atomic_batch_rollback_and_snapshot_isolation"));
    assert!(contract_errors.iter().all(|err| err.source().is_none()));
} // substitute_diagnostics_and_local_error_sources_render_secret_free_text

/// Covers: XA-03@v3, BRANCH-SUBSTITUTE-NEW-INITIAL-STATE
/// Contract: InMemoryStoragePort::new exhaustively maps all nine closed StorageSubstituteServiceState arms into ready Send + Sync substitute instances with active V1 root schemas, initial fencing floors, and pre-seeded idempotency records.
/// Arrange: validated StorageDeclaration and all nine closed StorageSubstituteServiceState variants.
/// Act: construct InMemoryStoragePort::new for each state and format Debug metadata.
/// Assert: every constructed substitute formats its exact mode.name(), records 0 or 1 seeded idempotency entry as configured, and carries expected highest_fencing_token state.
#[test]
fn in_memory_storage_port_new_initializes_all_closed_service_states() {
    // Arrange
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(Default::default());
    let op_form = StorageFailedOperationForm::Transaction(StorageTransactionForm::AtomicWrite {
        table_schema: StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        },
    });
    let floor_tok =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });
    let states = [
        (
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: Some(floor_tok),
            },
            "operational",
            true,
            0_usize,
        ),
        (
            StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
                disposition: StoragePreCustodyDisposition::PreEffectFailure,
                fault: StorageOuterEdgePreCustodyFault::CorruptedStoreHeader,
            },
            "outer_edge_pre_custody_failure",
            false,
            0_usize,
        ),
        (
            StorageSubstituteServiceState::BudgetDomainQuotaExhausted {
                exhausted_domain: StorageBudgetDomain::PlaintextCas,
                initial_fencing_floor: None,
            },
            "budget_domain_quota_exhausted",
            false,
            0_usize,
        ),
        (
            StorageSubstituteServiceState::CrashBeforeCommit {
                remaining_crashes: 2,
                initial_fencing_floor: Some(floor_tok),
            },
            "crash_before_commit",
            true,
            0_usize,
        ),
        (
            StorageSubstituteServiceState::AmbiguousCrashInFlight {
                remaining_crashes: 1,
                initial_fencing_floor: None,
            },
            "ambiguous_crash_in_flight",
            false,
            0_usize,
        ),
        (
            StorageSubstituteServiceState::SettledFailureAfterCommit {
                remaining_failures: 1,
                initial_fencing_floor: None,
            },
            "settled_failure_after_commit",
            false,
            0_usize,
        ),
        (
            StorageSubstituteServiceState::SeededLiveLeaseKey {
                in_flight_key: key,
                input_fingerprint: fp,
                operation_form: op_form,
                active_lease_token: floor_tok,
            },
            "seeded_live_lease_key",
            true,
            1_usize,
        ),
        (
            StorageSubstituteServiceState::SeededReplayedFailureKey {
                settled_key: key,
                input_fingerprint: fp,
                operation_form: op_form,
                record_version: SettlementOutcomeRecordVersion::V1,
                authoritative_fencing_token: floor_tok,
                observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            },
            "seeded_replayed_failure_key",
            true,
            1_usize,
        ),
        (
            StorageSubstituteServiceState::ClaimedSingleUseOutputKey {
                claimed_key: key,
                input_fingerprint: fp,
                operation_form: op_form,
                authoritative_fencing_token: Some(floor_tok),
            },
            "claimed_single_use_output_key",
            true,
            1_usize,
        ),
    ];

    // Act
    let rendered_cases: Vec<(String, &'static str, bool, usize)> = states
        .into_iter()
        .map(
            |(initial_state, expected_mode, expects_some_token, expected_idempotency_count)| {
                let port =
                    InMemoryStoragePort::new(build_in_memory_storage_port_constructor_params(
                        InMemoryStoragePortConstructorParamsOverrides {
                            declaration: Some(declaration.clone()),
                            initial_state: Some(initial_state),
                        },
                    ));
                (
                    format!("{port:?}"),
                    expected_mode,
                    expects_some_token,
                    expected_idempotency_count,
                )
            },
        )
        .collect();

    // Assert
    for (rendered, expected_mode, expects_some_token, expected_idempotency_count) in rendered_cases
    {
        assert!(
            rendered.contains(expected_mode),
            "case `{expected_mode}` missing mode name in `{rendered}`"
        );
        assert_eq!(
            rendered.contains("highest_fencing_token: Some("),
            expects_some_token,
            "case `{expected_mode}` token presence mismatch in `{rendered}`"
        );
        assert!(
            rendered.contains(&format!(
                "idempotency_record_count: {expected_idempotency_count}"
            )),
            "case `{expected_mode}` idempotency count mismatch in `{rendered}`"
        );
    }
} // in_memory_storage_port_new_initializes_all_closed_service_states
