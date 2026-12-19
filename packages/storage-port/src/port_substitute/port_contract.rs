//! Reusable `test-support` [`run_storage_port_contract`] verification runner driving all five
//! [`StoragePortContractCheck`] invariants across [`crate::call::call_storage`] and direct
//! [`crate::port::IStoragePort::invoke`].

use super::interface_contract::{
    InternalPortContractStepReturn, InternalPortUnitReturn, MAX_PORT_CONTRACT_CASES_PER_FORM,
    PortCaseCoordinates, PortCaseTarget, PortContractCallCursor, PortContractStepFailure,
    PortSampleDrawCoordinates, StoragePortContractCheck, StoragePortContractDeps,
    StoragePortContractError, StoragePortContractFuture, StoragePortContractParams,
    StoragePortContractPayload, StoragePortContractRegressionCase, StoragePortContractSubject,
    StoragePortContractSuccessReturn,
};
use super::port_contract_checks::{
    verify_atomic_batch_rollback_and_isolation, verify_snapshot_read_write_and_ordering,
};
use super::port_contract_draws::{MAX_PORT_ASYNC_SHRINK_STEPS, derive_port_sample_seed};
use super::port_contract_fencing::verify_fencing_monotonicity_and_replay;
use super::port_contract_lifecycle::verify_checkpoint_restore_and_migration_lifecycle;
use super::port_contract_refusals::verify_receipt_malformed_and_custody_refusals;

async fn execute_port_case_at_path(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    coords: PortCaseCoordinates,
    decisions: &[bool],
) -> InternalPortContractStepReturn {
    let draw = PortSampleDrawCoordinates {
        sample_seed: coords.sample_seed,
        case_index: coords.case_index,
        decisions,
    };
    match coords.check {
        StoragePortContractCheck::SnapshotReadWriteAndCanonicalOrdering => {
            verify_snapshot_read_write_and_ordering(target, cursor, coords.subject, draw).await
        }
        StoragePortContractCheck::AtomicBatchRollbackAndSnapshotIsolation => {
            verify_atomic_batch_rollback_and_isolation(target, cursor, coords.subject, draw).await
        }
        StoragePortContractCheck::FencingTokenMonotonicityAndIdempotentReplay => {
            verify_fencing_monotonicity_and_replay(target, cursor, coords.subject, draw).await
        }
        StoragePortContractCheck::CheckpointVerifyRestoreAndSchemaMigrationLifecycle => {
            verify_checkpoint_restore_and_migration_lifecycle(target, cursor, coords.subject, draw)
                .await
        }
        StoragePortContractCheck::ReceiptAcceptanceMalformedAndSingleUseCustodyRefusals => {
            verify_receipt_malformed_and_custody_refusals(target, cursor, coords.subject, draw)
                .await
        }
    }
}

async fn run_and_shrink_port_case(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    coords: PortCaseCoordinates,
) -> InternalPortUnitReturn {
    let Err(initial_failure) = execute_port_case_at_path(target, cursor, coords, &[]).await else {
        return Ok(());
    };
    let mut best_detail = match initial_failure {
        PortContractStepFailure::Violation(detail) => detail,
        PortContractStepFailure::ShrinkExhausted => {
            String::from("initial case shrink path exhausted")
        }
    };

    let mut decisions = Vec::new();
    let mut last_failed = true;
    for _ in 0..MAX_PORT_ASYNC_SHRINK_STEPS {
        decisions.push(last_failed);
        match execute_port_case_at_path(target, cursor, coords, &decisions).await {
            Err(PortContractStepFailure::ShrinkExhausted) => break,
            Err(PortContractStepFailure::Violation(shrunk_detail)) => {
                best_detail = shrunk_detail;
                last_failed = true;
            }
            Ok(()) => {
                last_failed = false;
            }
        }
    }

    let mut minimized_index = coords.case_index;
    let zero_coords = PortCaseCoordinates {
        case_index: 0,
        ..coords
    };
    if coords.case_index > 0
        && execute_port_case_at_path(target, cursor, zero_coords, &[])
            .await
            .is_err()
    {
        minimized_index = 0;
    }

    Err(StoragePortContractError::ContractViolation {
        check: coords.check,
        subject: coords.subject,
        detail: best_detail,
        minimized_regression_case: StoragePortContractRegressionCase {
            check: coords.check,
            subject: coords.subject,
            sample_seed: coords.sample_seed,
            case_index: minimized_index,
        },
    })
}

/// Reusable `test-support` storage port-contract test runner verifying snapshot read/write canonical ordering, atomic
/// batch rollback and uncommitted isolation, fencing-token monotonicity and idempotent replay, store-root-isolated
/// checkpoint restore and ticket-gated schema migration, and receipt/malformed/custody refusals over any registered
/// [`crate::port::IStoragePort`] member.
#[must_use]
pub fn run_storage_port_contract<'a>(
    deps: &'a StoragePortContractDeps,
    params: StoragePortContractParams,
    payload: StoragePortContractPayload,
) -> StoragePortContractFuture<'a> {
    Box::pin(async move {
        if params.cases_per_form == 0 || params.cases_per_form > MAX_PORT_CONTRACT_CASES_PER_FORM {
            return Err(StoragePortContractError::InvalidCasesPerForm {
                cases_per_form: params.cases_per_form,
                max_cases_per_form: MAX_PORT_CONTRACT_CASES_PER_FORM,
            });
        }
        let Some(member) = deps.call_deps.member(params.identifier) else {
            return Err(StoragePortContractError::UnselectedMember {
                identifier: params.identifier,
            });
        };

        let target = PortCaseTarget {
            call_deps: &deps.call_deps,
            identifier: params.identifier,
            member,
        };
        let mut cursor = PortContractCallCursor::new(params.seed);
        let mut cases_verified = 0_usize;

        for reg in &payload.regression_cases {
            run_and_shrink_port_case(
                target,
                &mut cursor,
                PortCaseCoordinates {
                    check: reg.check,
                    subject: reg.subject,
                    sample_seed: reg.sample_seed,
                    case_index: reg.case_index,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for &schema in member.declaration.accepted_table_schemas() {
            for case_index in 0..params.cases_per_form {
                let sample_seed =
                    derive_port_sample_seed(params.seed, 1_u64, schema.wire_code(), case_index);
                run_and_shrink_port_case(
                    target,
                    &mut cursor,
                    PortCaseCoordinates {
                        check: StoragePortContractCheck::SnapshotReadWriteAndCanonicalOrdering,
                        subject: StoragePortContractSubject::TableSchema(schema),
                        sample_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for &tx_form in member.declaration.accepted_transaction_forms() {
            if !tx_form.mode().mutates_state() {
                continue;
            }
            for case_index in 0..params.cases_per_form {
                let rollback_seed =
                    derive_port_sample_seed(params.seed, 2_u64, tx_form.wire_code(), case_index);
                run_and_shrink_port_case(
                    target,
                    &mut cursor,
                    PortCaseCoordinates {
                        check: StoragePortContractCheck::AtomicBatchRollbackAndSnapshotIsolation,
                        subject: StoragePortContractSubject::Transaction(tx_form),
                        sample_seed: rollback_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);

                let fencing_seed =
                    derive_port_sample_seed(params.seed, 3_u64, tx_form.wire_code(), case_index);
                run_and_shrink_port_case(
                    target,
                    &mut cursor,
                    PortCaseCoordinates {
                        check:
                            StoragePortContractCheck::FencingTokenMonotonicityAndIdempotentReplay,
                        subject: StoragePortContractSubject::Transaction(tx_form),
                        sample_seed: fencing_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for &cp_form in member.declaration.accepted_checkpoint_forms() {
            for case_index in 0..params.cases_per_form {
                let cp_seed =
                    derive_port_sample_seed(params.seed, 4_u64, cp_form.wire_code(), case_index);
                run_and_shrink_port_case(
                    target,
                    &mut cursor,
                    PortCaseCoordinates {
                        check:
                            StoragePortContractCheck::CheckpointVerifyRestoreAndSchemaMigrationLifecycle,
                        subject: StoragePortContractSubject::Checkpoint(cp_form),
                        sample_seed: cp_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for &tx_form in member.declaration.accepted_transaction_forms() {
            for case_index in 0..params.cases_per_form {
                let refusal_seed =
                    derive_port_sample_seed(params.seed, 5_u64, tx_form.wire_code(), case_index);
                run_and_shrink_port_case(
                    target,
                    &mut cursor,
                    PortCaseCoordinates {
                        check:
                            StoragePortContractCheck::ReceiptAcceptanceMalformedAndSingleUseCustodyRefusals,
                        subject: StoragePortContractSubject::Transaction(tx_form),
                        sample_seed: refusal_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for &cp_form in member.declaration.accepted_checkpoint_forms() {
            for case_index in 0..params.cases_per_form {
                let refusal_seed =
                    derive_port_sample_seed(params.seed, 6_u64, cp_form.wire_code(), case_index);
                run_and_shrink_port_case(
                    target,
                    &mut cursor,
                    PortCaseCoordinates {
                        check:
                            StoragePortContractCheck::ReceiptAcceptanceMalformedAndSingleUseCustodyRefusals,
                        subject: StoragePortContractSubject::Checkpoint(cp_form),
                        sample_seed: refusal_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        Ok(StoragePortContractSuccessReturn { cases_verified })
    })
}
