//! Implementations of [`StorageConsumerContractCheck`], [`StorageConsumerContractError`], and
//! [`run_storage_consumer_contract`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{
    StorageCheckpointForm, StoragePlanParams, StorageTableSchemaForm, StorageTransactionForm,
};
use crate::error::OptionalStdErrorSource;
use crate::port::{StorageCallFuture, StoragePayload, StoragePortParams};

use super::consumer_contract_accepted::verify_accepted_forms_case;
use super::consumer_contract_bounds::verify_declared_bounds_case;
use super::consumer_contract_checks::verify_malformed_and_conflicts_case;
use super::consumer_contract_refusals::verify_unaccepted_variants_case;
use super::contract_draws::{MAX_ASYNC_SHRINK_STEPS, derive_sample_seed};
use super::deps_and_call::call_storage;
use super::interface::StorageCallParams;
use super::interface_contract::{
    ConsumerCaseCoordinates, ConsumerCaseTarget, ConsumerExecutionLeg, ContractCallCursor,
    InternalConsumerUnitReturn, InternalContractStepReturn, MAX_CONTRACT_CASES_PER_FORM,
    SampleDrawCoordinates, StorageConsumerContractCheck, StorageConsumerContractDeps,
    StorageConsumerContractError, StorageConsumerContractFuture, StorageConsumerContractParams,
    StorageConsumerContractPayload, StorageConsumerContractRegressionCase,
    StorageConsumerContractSubject, StorageConsumerContractSuccessReturn,
};

impl StorageConsumerContractCheck {
    /// Complete ordered array of all four closed [`StorageConsumerContractCheck`] variants.
    pub const ALL: [Self; 4] = [
        Self::AcceptedFormsAndMultiInputCombinationsSucceed,
        Self::UnacceptedClosedFormVariantsRefused,
        Self::DeclaredBoundsAdmittedAndOutOfBoundsRefused,
        Self::MalformedEncodingsRefusedWithSingleUseRecovery,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsAndMultiInputCombinationsSucceed => {
                "accepted_forms_and_multi_input_combinations_succeed"
            }
            Self::UnacceptedClosedFormVariantsRefused => "unaccepted_closed_form_variants_refused",
            Self::DeclaredBoundsAdmittedAndOutOfBoundsRefused => {
                "declared_bounds_admitted_and_out_of_bounds_refused"
            }
            Self::MalformedEncodingsRefusedWithSingleUseRecovery => {
                "malformed_encodings_refused_with_single_use_recovery"
            }
        }
    }
}

impl StorageConsumerContractSubject {
    pub(super) const fn subject_name(self) -> &'static str {
        match self {
            Self::TableSchema(form) => form.name(),
            Self::Transaction(form) => form.name(),
            Self::Checkpoint(form) => form.name(),
        }
    }
}

impl Display for StorageConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCasesPerForm {
                cases_per_form,
                max_cases_per_form,
            } => write!(
                f,
                "invalid consumer-contract cases_per_form={cases_per_form} (expected 1..={max_cases_per_form})"
            ),
            Self::UnselectedMember { identifier } => write!(
                f,
                "unselected storage-port member `{}` in run_storage_consumer_contract",
                identifier.name()
            ),
            Self::ContractViolation {
                check,
                subject,
                detail,
                minimized_regression_case,
            } => write!(
                f,
                "storage-port consumer contract violation on check `{}` subject `{}` (seed={}, case_index={}): {detail}",
                check.name(),
                subject.subject_name(),
                minimized_regression_case.sample_seed,
                minimized_regression_case.case_index
            ),
        }
    }
}

impl Error for StorageConsumerContractError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match self {
            Self::InvalidCasesPerForm { .. }
            | Self::UnselectedMember { .. }
            | Self::ContractViolation { .. } => None,
        }
    }
}

pub(super) fn invoke_consumer_leg<'a>(
    leg: ConsumerExecutionLeg,
    target: ConsumerCaseTarget<'a>,
    plan_params: StoragePlanParams,
    payload: StoragePayload,
) -> StorageCallFuture<'a> {
    match leg {
        ConsumerExecutionLeg::DirectPort => target
            .member
            .port
            .invoke(StoragePortParams { plan_params }, payload),
        ConsumerExecutionLeg::FamilyCall => call_storage(
            target.call_deps,
            StorageCallParams {
                identifier: target.identifier,
                plan_params,
            },
            payload,
        ),
    }
}

async fn execute_consumer_case_at_path(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    coords: ConsumerCaseCoordinates,
    decisions: &[bool],
) -> InternalContractStepReturn {
    let draw = SampleDrawCoordinates {
        sample_seed: coords.sample_seed,
        case_index: coords.case_index,
        decisions,
    };
    match coords.check {
        StorageConsumerContractCheck::AcceptedFormsAndMultiInputCombinationsSucceed => {
            verify_accepted_forms_case(target, cursor, coords.subject, draw).await
        }
        StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused => {
            verify_unaccepted_variants_case(target, cursor, coords.subject).await
        }
        StorageConsumerContractCheck::DeclaredBoundsAdmittedAndOutOfBoundsRefused => {
            verify_declared_bounds_case(target, cursor, coords.subject).await
        }
        StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery => {
            verify_malformed_and_conflicts_case(target, cursor, coords.subject, draw).await
        }
    }
}

async fn run_and_shrink_consumer_case(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    coords: ConsumerCaseCoordinates,
) -> InternalConsumerUnitReturn {
    let Err(mut best_detail) = execute_consumer_case_at_path(target, cursor, coords, &[]).await
    else {
        return Ok(());
    };

    let mut decisions = Vec::new();
    let mut last_failed = true;
    for _ in 0..MAX_ASYNC_SHRINK_STEPS {
        decisions.push(last_failed);
        match execute_consumer_case_at_path(target, cursor, coords, &decisions).await {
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
    let zero_coords = ConsumerCaseCoordinates {
        case_index: 0,
        ..coords
    };
    if coords.case_index > 0
        && execute_consumer_case_at_path(target, cursor, zero_coords, &[])
            .await
            .is_err()
    {
        minimized_index = 0;
    }

    Err(StorageConsumerContractError::ContractViolation {
        check: coords.check,
        subject: coords.subject,
        detail: best_detail,
        minimized_regression_case: StorageConsumerContractRegressionCase {
            check: coords.check,
            subject: coords.subject,
            sample_seed: coords.sample_seed,
            case_index: minimized_index,
        },
    })
}

/// Reusable `test-support` consumer-contract test runner exercising both direct [`crate::port::IStoragePort::invoke`]
/// and [`super::call_storage`] across accepted non-secret multi-input forms (and empty-attachment `ReadSnapshot` reads),
/// unaccepted descriptor refusals, declared bounds, and shrinking malformed encodings plus secret-bearing, non-empty
/// `ReadSnapshot`, `CompareAndSwapRecord`, and checkpoint precondition refusals with single-use recovery.
#[must_use]
pub fn run_storage_consumer_contract<'a>(
    deps: &'a StorageConsumerContractDeps,
    params: StorageConsumerContractParams,
    payload: StorageConsumerContractPayload,
) -> StorageConsumerContractFuture<'a> {
    Box::pin(async move {
        if params.cases_per_form == 0 || params.cases_per_form > MAX_CONTRACT_CASES_PER_FORM {
            return Err(StorageConsumerContractError::InvalidCasesPerForm {
                cases_per_form: params.cases_per_form,
                max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
            });
        }
        let Some(member) = deps.call_deps.member(params.identifier) else {
            return Err(StorageConsumerContractError::UnselectedMember {
                identifier: params.identifier,
            });
        };

        let target = ConsumerCaseTarget {
            call_deps: &deps.call_deps,
            identifier: params.identifier,
            member,
        };
        let mut cursor = ContractCallCursor::new(params.seed);
        let mut cases_verified = 0_usize;

        for reg in &payload.regression_cases {
            run_and_shrink_consumer_case(
                target,
                &mut cursor,
                ConsumerCaseCoordinates {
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
                    derive_sample_seed(params.seed, 11_u64, tx_form.wire_code(), case_index);
                run_and_shrink_consumer_case(
                    target,
                    &mut cursor,
                    ConsumerCaseCoordinates {
                        check:
                            StorageConsumerContractCheck::AcceptedFormsAndMultiInputCombinationsSucceed,
                        subject: StorageConsumerContractSubject::Transaction(tx_form),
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
                    derive_sample_seed(params.seed, 12_u64, cp_form.wire_code(), case_index);
                run_and_shrink_consumer_case(
                    target,
                    &mut cursor,
                    ConsumerCaseCoordinates {
                        check:
                            StorageConsumerContractCheck::AcceptedFormsAndMultiInputCombinationsSucceed,
                        subject: StorageConsumerContractSubject::Checkpoint(cp_form),
                        sample_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for schema in StorageTableSchemaForm::ALL {
            run_and_shrink_consumer_case(
                target,
                &mut cursor,
                ConsumerCaseCoordinates {
                    check: StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused,
                    subject: StorageConsumerContractSubject::TableSchema(schema),
                    sample_seed: params.seed,
                    case_index: 0,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for tx_form in StorageTransactionForm::ALL {
            run_and_shrink_consumer_case(
                target,
                &mut cursor,
                ConsumerCaseCoordinates {
                    check: StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused,
                    subject: StorageConsumerContractSubject::Transaction(tx_form),
                    sample_seed: params.seed,
                    case_index: 0,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for cp_form in StorageCheckpointForm::ALL {
            run_and_shrink_consumer_case(
                target,
                &mut cursor,
                ConsumerCaseCoordinates {
                    check: StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused,
                    subject: StorageConsumerContractSubject::Checkpoint(cp_form),
                    sample_seed: params.seed,
                    case_index: 0,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for &tx_form in member.declaration.accepted_transaction_forms() {
            run_and_shrink_consumer_case(
                target,
                &mut cursor,
                ConsumerCaseCoordinates {
                    check:
                        StorageConsumerContractCheck::DeclaredBoundsAdmittedAndOutOfBoundsRefused,
                    subject: StorageConsumerContractSubject::Transaction(tx_form),
                    sample_seed: params.seed,
                    case_index: 0,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for &cp_form in member.declaration.accepted_checkpoint_forms() {
            run_and_shrink_consumer_case(
                target,
                &mut cursor,
                ConsumerCaseCoordinates {
                    check:
                        StorageConsumerContractCheck::DeclaredBoundsAdmittedAndOutOfBoundsRefused,
                    subject: StorageConsumerContractSubject::Checkpoint(cp_form),
                    sample_seed: params.seed,
                    case_index: 0,
                },
            )
            .await?;
            cases_verified = cases_verified.saturating_add(1);
        }

        for &tx_form in member.declaration.accepted_transaction_forms() {
            for case_index in 0..params.cases_per_form {
                let sample_seed =
                    derive_sample_seed(params.seed, 13_u64, tx_form.wire_code(), case_index);
                run_and_shrink_consumer_case(
                    target,
                    &mut cursor,
                    ConsumerCaseCoordinates {
                        check:
                            StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
                        subject: StorageConsumerContractSubject::Transaction(tx_form),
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
                    derive_sample_seed(params.seed, 14_u64, cp_form.wire_code(), case_index);
                run_and_shrink_consumer_case(
                    target,
                    &mut cursor,
                    ConsumerCaseCoordinates {
                        check:
                            StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
                        subject: StorageConsumerContractSubject::Checkpoint(cp_form),
                        sample_seed,
                        case_index,
                    },
                )
                .await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        Ok(StorageConsumerContractSuccessReturn { cases_verified })
    })
}
