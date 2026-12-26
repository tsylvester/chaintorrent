//! Unit tests covering closed-set total ordering, identifier spellings, `StorageSubstituteServiceState::mode`,
//! and `StorageSubstituteMemberError` callee source delegation.

use std::collections::BTreeSet;
use std::error::Error;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyPrimitiveError,
    ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointForm, StorageDeclarationError, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};
use crate::error::{StorageFailedOperationForm, StoragePreCustodyDisposition};

use super::interface::BoxedSendTestFuture;
use super::interface_contract::PortExecutionLeg;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageOuterEdgePreCustodyFault,
    StoragePortContractCheck, StoragePortContractParamsOverrides,
    StoragePortContractRegressionCaseOverrides, StoragePortContractSubject,
    StoragePortContractSuccessReturnOverrides, StorageSubstituteMemberError, StorageSubstituteMode,
    StorageSubstituteServiceState, build_in_memory_storage_port_constructor_params,
    build_storage_port_contract_params, build_storage_port_contract_regression_case,
    build_storage_port_contract_success_return,
};

pub(super) fn poll_ready<T>(mut future: BoxedSendTestFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match std::future::Future::poll(future.as_mut(), &mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("in-memory synchronous storage-port future returned Poll::Pending"),
    }
}

/// Covers: XA-03@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set identifiers, parameterized sums, and ordered records in port_substitute order deterministically in declaration then field order across Ord and BTreeSet.
/// Arrange: StorageSubstituteMode::ALL, StorageOuterEdgePreCustodyFault::ALL, StoragePortContractCheck::ALL, PortExecutionLeg::ALL, parameterized StorageSubstituteServiceState, StoragePortContractSubject, and ordered structs differing by single fields.
/// Act: compare adjacent ALL slices, BTreeSet insertions, variant ordering, and single-field ordering under Ord.
/// Assert: every ALL slice and parameterized variant sequence is strictly ascending, BTreeSet preserves ALL order, and single-field variations order strictly by declared field values.
#[test]
fn closed_set_types_and_ordered_records_order_strictly_ascending() {
    // Arrange
    let modes = StorageSubstituteMode::ALL;
    let faults = StorageOuterEdgePreCustodyFault::ALL;
    let checks = StoragePortContractCheck::ALL;
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(Default::default());
    let op_form = StorageFailedOperationForm::Transaction(StorageTransactionForm::AtomicWrite {
        table_schema: StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        },
    });
    let tok1 = FencingToken::initial();
    let tok2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let states_in_order = [
        StorageSubstituteServiceState::Operational {
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            fault: StorageOuterEdgePreCustodyFault::StoreUnavailable,
        },
        StorageSubstituteServiceState::BudgetDomainQuotaExhausted {
            exhausted_domain: StorageBudgetDomain::TransactionalMetadata,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::CrashBeforeCommit {
            remaining_crashes: 1,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::AmbiguousCrashInFlight {
            remaining_crashes: 1,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::SettledFailureAfterCommit {
            remaining_failures: 1,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::SeededLiveLeaseKey {
            in_flight_key: key,
            input_fingerprint: fp,
            operation_form: op_form,
            active_lease_token: tok1,
        },
        StorageSubstituteServiceState::SeededReplayedFailureKey {
            settled_key: key,
            input_fingerprint: fp,
            operation_form: op_form,
            record_version: SettlementOutcomeRecordVersion::V1,
            authoritative_fencing_token: tok1,
            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        },
        StorageSubstituteServiceState::ClaimedSingleUseOutputKey {
            claimed_key: key,
            input_fingerprint: fp,
            operation_form: op_form,
            authoritative_fencing_token: None,
        },
    ];
    let subjects_in_order = [
        StoragePortContractSubject::TableSchema(StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        }),
        StoragePortContractSubject::Transaction(StorageTransactionForm::ReadSnapshot {
            table_schema: StorageTableSchemaForm::Jobs {
                schema_version: StorageSchemaVersion::V1,
            },
        }),
        StoragePortContractSubject::Checkpoint(StorageCheckpointForm::CreateCheckpoint {
            store_root: StorageRootIdentifier::JobStore,
            schema_version: StorageSchemaVersion::V1,
        }),
    ];
    let ctor_low = build_in_memory_storage_port_constructor_params(
        InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::Operational {
                initial_fencing_floor: Some(tok1),
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        },
    );
    let ctor_high = build_in_memory_storage_port_constructor_params(
        InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::Operational {
                initial_fencing_floor: Some(tok2),
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        },
    );
    let params_low = build_storage_port_contract_params(StoragePortContractParamsOverrides {
        seed: Some(10),
        ..StoragePortContractParamsOverrides::default()
    });
    let params_high = build_storage_port_contract_params(StoragePortContractParamsOverrides {
        seed: Some(20),
        ..StoragePortContractParamsOverrides::default()
    });
    let reg_low =
        build_storage_port_contract_regression_case(StoragePortContractRegressionCaseOverrides {
            case_index: Some(0),
            ..StoragePortContractRegressionCaseOverrides::default()
        });
    let reg_high =
        build_storage_port_contract_regression_case(StoragePortContractRegressionCaseOverrides {
            case_index: Some(1),
            ..StoragePortContractRegressionCaseOverrides::default()
        });
    let ret_low =
        build_storage_port_contract_success_return(StoragePortContractSuccessReturnOverrides {
            cases_verified: Some(3),
        });
    let ret_high =
        build_storage_port_contract_success_return(StoragePortContractSuccessReturnOverrides {
            cases_verified: Some(7),
        });

    let state_same_variant_low = StorageSubstituteServiceState::Operational {
        initial_fencing_floor: Some(tok1),
    };
    let state_same_variant_high = StorageSubstituteServiceState::Operational {
        initial_fencing_floor: Some(tok2),
    };
    let subject_same_variant_low =
        StoragePortContractSubject::TableSchema(StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        });
    let subject_same_variant_high =
        StoragePortContractSubject::TableSchema(StorageTableSchemaForm::Resolutions {
            schema_version: StorageSchemaVersion::V1,
        });
    let legs = PortExecutionLeg::ALL;

    // Act
    let mode_set: Vec<StorageSubstituteMode> = BTreeSet::from(modes).into_iter().collect();
    let fault_set: Vec<StorageOuterEdgePreCustodyFault> =
        BTreeSet::from(faults).into_iter().collect();
    let check_set: Vec<StoragePortContractCheck> = BTreeSet::from(checks).into_iter().collect();
    let leg_set: Vec<PortExecutionLeg> = BTreeSet::from(legs).into_iter().collect();

    // Assert
    assert!(modes.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(faults.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(checks.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(legs.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(mode_set, modes);
    assert_eq!(fault_set, faults);
    assert_eq!(check_set, checks);
    assert_eq!(leg_set, legs);
    assert!(states_in_order.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(state_same_variant_low < state_same_variant_high);
    assert!(subjects_in_order.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(subject_same_variant_low < subject_same_variant_high);
    assert!(ctor_low < ctor_high);
    assert!(params_low < params_high);
    assert!(reg_low < reg_high);
    assert!(ret_low < ret_high);
} // closed_set_types_and_ordered_records_order_strictly_ascending

/// Covers: XA-03@v3, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-MODE
/// Contract: StorageSubstituteMode, StorageOuterEdgePreCustodyFault, and StoragePortContractCheck project distinct canonical snake-case spellings and StorageSubstituteServiceState::mode maps every initial state arm to its matching StorageSubstituteMode.
/// Arrange: all nine StorageSubstituteServiceState variants, StorageOuterEdgePreCustodyFault::ALL, and StoragePortContractCheck::ALL.
/// Act: evaluate name() across all three identifier types and mode() across all nine StorageSubstituteServiceState arms.
/// Assert: every spelling matches its declared literal with zero duplicates and mode() returns StorageSubstituteMode::ALL in exact order.
#[test]
fn substitute_identifiers_and_service_state_mode_project_distinct_canonical_spellings() {
    // Arrange
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(Default::default());
    let op_form = StorageFailedOperationForm::Transaction(StorageTransactionForm::AtomicWrite {
        table_schema: StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        },
    });
    let states = [
        StorageSubstituteServiceState::Operational {
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            fault: StorageOuterEdgePreCustodyFault::StoreUnavailable,
        },
        StorageSubstituteServiceState::BudgetDomainQuotaExhausted {
            exhausted_domain: StorageBudgetDomain::CiphertextStore,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::CrashBeforeCommit {
            remaining_crashes: 2,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::AmbiguousCrashInFlight {
            remaining_crashes: 1,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::SettledFailureAfterCommit {
            remaining_failures: 1,
            initial_fencing_floor: None,
        },
        StorageSubstituteServiceState::SeededLiveLeaseKey {
            in_flight_key: key,
            input_fingerprint: fp,
            operation_form: op_form,
            active_lease_token: FencingToken::initial(),
        },
        StorageSubstituteServiceState::SeededReplayedFailureKey {
            settled_key: key,
            input_fingerprint: fp,
            operation_form: op_form,
            record_version: SettlementOutcomeRecordVersion::V1,
            authoritative_fencing_token: FencingToken::initial(),
            observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        },
        StorageSubstituteServiceState::ClaimedSingleUseOutputKey {
            claimed_key: key,
            input_fingerprint: fp,
            operation_form: op_form,
            authoritative_fencing_token: Some(FencingToken::initial()),
        },
    ];

    // Act
    let mode_names: Vec<&'static str> = StorageSubstituteMode::ALL
        .iter()
        .map(|mode| mode.name())
        .collect();
    let fault_names: Vec<&'static str> = StorageOuterEdgePreCustodyFault::ALL
        .iter()
        .map(|fault| fault.name())
        .collect();
    let check_names: Vec<&'static str> = StoragePortContractCheck::ALL
        .iter()
        .map(|check| check.name())
        .collect();
    let projected_modes: Vec<StorageSubstituteMode> =
        states.iter().map(|state| state.mode()).collect();

    // Assert
    assert_eq!(
        mode_names,
        vec![
            "operational",
            "outer_edge_pre_custody_failure",
            "budget_domain_quota_exhausted",
            "crash_before_commit",
            "ambiguous_crash_in_flight",
            "settled_failure_after_commit",
            "seeded_live_lease_key",
            "seeded_replayed_failure_key",
            "claimed_single_use_output_key",
        ]
    );
    assert_eq!(
        fault_names,
        vec![
            "store_unavailable",
            "read_only_backing_store",
            "corrupted_store_header",
        ]
    );
    assert_eq!(
        check_names,
        vec![
            "snapshot_read_write_and_canonical_ordering",
            "atomic_batch_rollback_and_snapshot_isolation",
            "fencing_token_monotonicity_and_idempotent_replay",
            "checkpoint_verify_restore_and_schema_migration_lifecycle",
            "receipt_acceptance_malformed_and_single_use_custody_refusals",
        ]
    );
    assert_eq!(projected_modes, StorageSubstituteMode::ALL);
} // substitute_identifiers_and_service_state_mode_project_distinct_canonical_spellings

/// Covers: XA-03@v3, BRANCH-SUBSTITUTE-ERROR-SOURCE-DELEGATE
/// Contract: StorageSubstituteMemberError::source delegates Declaration, SingleUseWrapper, DeploymentIdentity, and IdempotencyPrimitive variants directly to their carried inner error references.
/// Arrange: one StorageSubstituteMemberError instance for each of the four callee error variants.
/// Act: query std::error::Error::source() and downcast_ref on each returned source reference.
/// Assert: each source() returns Some(inner) matching the exact inner typed error by PartialEq.
#[test]
fn substitute_member_error_delegates_callee_sources_to_inner_errors() {
    // Arrange
    let decl_inner = StorageDeclarationError::EmptyCanonicalEncoding;
    let single_use_inner = SingleUseWrapperError::ZeroDeclaredByteLength;
    let deploy_inner = DeploymentIdentityError::ZeroDeploymentId;
    let idemp_inner = IdempotencyPrimitiveError::FencingTokenOverflow;
    let decl_err = StorageSubstituteMemberError::Declaration(decl_inner.clone());
    let single_use_err = StorageSubstituteMemberError::SingleUseWrapper(single_use_inner);
    let deploy_err = StorageSubstituteMemberError::DeploymentIdentity(deploy_inner.clone());
    let idemp_err = StorageSubstituteMemberError::IdempotencyPrimitive(idemp_inner);

    // Act
    let decl_src = decl_err
        .source()
        .and_then(|src| src.downcast_ref::<StorageDeclarationError>());
    let single_use_src = single_use_err
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>());
    let deploy_src = deploy_err
        .source()
        .and_then(|src| src.downcast_ref::<DeploymentIdentityError>());
    let idemp_src = idemp_err
        .source()
        .and_then(|src| src.downcast_ref::<IdempotencyPrimitiveError>());

    // Assert
    assert_eq!(decl_src, Some(&decl_inner));
    assert_eq!(single_use_src, Some(&single_use_inner));
    assert_eq!(deploy_src, Some(&deploy_inner));
    assert_eq!(idemp_src, Some(&idemp_inner));
} // substitute_member_error_delegates_callee_sources_to_inner_errors
