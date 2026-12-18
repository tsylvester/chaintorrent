//! Implementations of [`StorageProducerContractCheck`], [`StorageProducerContractError`], and
//! [`run_storage_producer_contract`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::error::OptionalStdErrorSource;

use super::contract_draws::{MAX_ASYNC_SHRINK_STEPS, derive_sample_seed};
use super::contract_staging::mutating_prerequisite_for_checkpoint;
use super::interface_contract::{
    ContractCallCursor, InternalContractStepReturn, InternalProducerUnitReturn,
    MAX_CONTRACT_CASES_PER_FORM, ProducerCaseCoordinates, ProducerCaseTarget,
    SampleDrawCoordinates, StorageProducerContractCheck, StorageProducerContractDeps,
    StorageProducerContractError, StorageProducerContractFuture, StorageProducerContractParams,
    StorageProducerContractPayload, StorageProducerContractRegressionCase,
    StorageProducerContractSubject, StorageProducerContractSuccessReturn,
};
use super::producer_contract_checks::{
    verify_checkpoint_producer_sample, verify_transaction_producer_sample,
};

impl StorageProducerContractCheck {
    /// Complete ordered array of all three closed [`StorageProducerContractCheck`] variants.
    pub const ALL: [Self; 3] = [
        Self::AcceptedTransactionForm,
        Self::AcceptedCheckpointForm,
        Self::DeterministicIdempotentReplay,
    ];

    /// Total canonical lowercase snake-case spelling for this producer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedTransactionForm => "accepted_transaction_form",
            Self::AcceptedCheckpointForm => "accepted_checkpoint_form",
            Self::DeterministicIdempotentReplay => "deterministic_idempotent_replay",
        }
    }
}

impl StorageProducerContractSubject {
    const fn subject_name(self) -> &'static str {
        match self {
            Self::Transaction(form) => form.name(),
            Self::Checkpoint(form) => form.name(),
        }
    }
}

impl Display for StorageProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCasesPerForm {
                cases_per_form,
                max_cases_per_form,
            } => write!(
                f,
                "invalid producer-contract cases_per_form={cases_per_form} (expected 1..={max_cases_per_form})"
            ),
            Self::UnselectedMember { identifier } => write!(
                f,
                "unselected storage-port member `{}` in run_storage_producer_contract",
                identifier.name()
            ),
            Self::ContractViolation {
                check,
                subject,
                detail,
                minimized_regression_case,
            } => write!(
                f,
                "storage-port producer contract violation on check `{}` subject `{}` (seed={}, case_index={}): {detail}",
                check.name(),
                subject.subject_name(),
                minimized_regression_case.sample_seed,
                minimized_regression_case.case_index
            ),
        }
    }
}

impl Error for StorageProducerContractError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match self {
            Self::InvalidCasesPerForm { .. }
            | Self::UnselectedMember { .. }
            | Self::ContractViolation { .. } => None,
        }
    }
}

async fn execute_producer_case_at_path(
    target: ProducerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    coords: ProducerCaseCoordinates,
    decisions: &[bool],
) -> InternalContractStepReturn {
    let check_replay = coords.check == StorageProducerContractCheck::DeterministicIdempotentReplay;
    let draw = SampleDrawCoordinates {
        sample_seed: coords.sample_seed,
        case_index: coords.case_index,
        decisions,
    };
    match coords.subject {
        StorageProducerContractSubject::Transaction(tx_form) => {
            verify_transaction_producer_sample(target, cursor, tx_form, draw, check_replay).await
        }
        StorageProducerContractSubject::Checkpoint(cp_form) => {
            verify_checkpoint_producer_sample(target, cursor, cp_form, draw, check_replay).await
        }
    }
}

async fn run_and_shrink_producer_case(
    target: ProducerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    coords: ProducerCaseCoordinates,
) -> InternalProducerUnitReturn {
    let Err(mut best_detail) = execute_producer_case_at_path(target, cursor, coords, &[]).await
    else {
        return Ok(());
    };

    let mut decisions = Vec::new();
    let mut last_failed = true;
    for _ in 0..MAX_ASYNC_SHRINK_STEPS {
        decisions.push(last_failed);
        match execute_producer_case_at_path(target, cursor, coords, &decisions).await {
            Err(shrunk_detail) => {
                if shrunk_detail == "shrink path exhausted" {
                    break;
                }
                best_detail = shrunk_detail;
                last_failed = true;
            }
            Ok(()) => {
                last_failed = false;
            }
        }
    }

    let mut minimized_index = coords.case_index;
    let zero_coords = ProducerCaseCoordinates {
        case_index: 0,
        ..coords
    };
    if coords.case_index > 0
        && execute_producer_case_at_path(target, cursor, zero_coords, &[])
            .await
            .is_err()
    {
        minimized_index = 0;
    }

    Err(StorageProducerContractError::ContractViolation {
        check: coords.check,
        subject: coords.subject,
        detail: best_detail,
        minimized_regression_case: StorageProducerContractRegressionCase {
            check: coords.check,
            subject: coords.subject,
            sample_seed: coords.sample_seed,
            case_index: minimized_index,
        },
    })
}

/// Reusable `test-support` producer-contract test runner verifying every accepted transaction form, accepted checkpoint
/// form, and stageable mutating `Fresh` and `ResumeByKey` idempotent replay against `call_storage`.
#[must_use]
pub fn run_storage_producer_contract<'a>(
    deps: &'a StorageProducerContractDeps,
    params: StorageProducerContractParams,
    payload: StorageProducerContractPayload,
) -> StorageProducerContractFuture<'a> {
    Box::pin(async move {
        if params.cases_per_form == 0 || params.cases_per_form > MAX_CONTRACT_CASES_PER_FORM {
            return Err(StorageProducerContractError::InvalidCasesPerForm {
                cases_per_form: params.cases_per_form,
                max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
            });
        }
        let Some(member) = deps.call_deps.member(params.identifier) else {
            return Err(StorageProducerContractError::UnselectedMember {
                identifier: params.identifier,
            });
        };

        let target = ProducerCaseTarget {
            call_deps: &deps.call_deps,
            identifier: params.identifier,
            declaration: &member.declaration,
        };
        let mut cursor = ContractCallCursor::new(params.seed);
        let mut cases_verified = 0_usize;

        for reg in &payload.regression_cases {
            run_and_shrink_producer_case(
                target,
                &mut cursor,
                ProducerCaseCoordinates {
                    check: reg.check,
                    subject: reg.subject,
                    sample_seed: reg.sample_seed,
                    case_index: reg.case_index,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for &tx_form in member.declaration.accepted_transaction_forms() {
            for case_index in 0..params.cases_per_form {
                let sample_seed =
                    derive_sample_seed(params.seed, 1_u64, tx_form.wire_code(), case_index);
                run_and_shrink_producer_case(
                    target,
                    &mut cursor,
                    ProducerCaseCoordinates {
                        check: StorageProducerContractCheck::AcceptedTransactionForm,
                        subject: StorageProducerContractSubject::Transaction(tx_form),
                        sample_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for &cp_form in member.declaration.accepted_checkpoint_forms() {
            for case_index in 0..params.cases_per_form {
                let sample_seed =
                    derive_sample_seed(params.seed, 2_u64, cp_form.wire_code(), case_index);
                run_and_shrink_producer_case(
                    target,
                    &mut cursor,
                    ProducerCaseCoordinates {
                        check: StorageProducerContractCheck::AcceptedCheckpointForm,
                        subject: StorageProducerContractSubject::Checkpoint(cp_form),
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
                let sample_seed =
                    derive_sample_seed(params.seed, 3_u64, tx_form.wire_code(), case_index);
                run_and_shrink_producer_case(
                    target,
                    &mut cursor,
                    ProducerCaseCoordinates {
                        check: StorageProducerContractCheck::DeterministicIdempotentReplay,
                        subject: StorageProducerContractSubject::Transaction(tx_form),
                        sample_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for &cp_form in member.declaration.accepted_checkpoint_forms() {
            if !cp_form.mutates_state() {
                continue;
            }
            if let Some(prereq) = mutating_prerequisite_for_checkpoint(cp_form)
                && !member
                    .declaration
                    .accepted_checkpoint_forms()
                    .contains(&prereq)
            {
                continue;
            }
            for case_index in 0..params.cases_per_form {
                let sample_seed =
                    derive_sample_seed(params.seed, 4_u64, cp_form.wire_code(), case_index);
                run_and_shrink_producer_case(
                    target,
                    &mut cursor,
                    ProducerCaseCoordinates {
                        check: StorageProducerContractCheck::DeterministicIdempotentReplay,
                        subject: StorageProducerContractSubject::Checkpoint(cp_form),
                        sample_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        Ok(StorageProducerContractSuccessReturn { cases_verified })
    })
}
