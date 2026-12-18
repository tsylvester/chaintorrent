//! Reusable four-slot consumer contract test runner [`run_envelope_consumer_contract`] proving accepted bounds, pre-dispatch and receipt-form refusals, shrinking malformed-encoding `ValueRefusal` handling, and `WrapCoinsProduct::keyed_digest`-verified single-use move recovery (`CR-04`, `IW-05`).

#![allow(clippy::expect_used)]

use std::cell::RefCell;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use proptest::strategy::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::credential_forms::CredentialSecretKeyedDigestParams;
use protocol_products::envelope_and_pop_forms::{WrapCoinsFormDescriptor, WrapCoinsProduct};
use subtle::ConstantTimeEq;

use crate::declaration::{EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams};
use crate::error::{EnvelopeCauseKind, EnvelopeDisposition, EnvelopeRefusalKind};
use crate::port::EnvelopeWrapInput;

use super::interface::{
    EnvelopeAcceptedStageFixture, EnvelopeCallDeps, EnvelopeCallInput, EnvelopeCallInvocation,
    EnvelopeCallParams, EnvelopeCallPayload, EnvelopeConsumerContractCheck,
    EnvelopeConsumerContractDeps, EnvelopeConsumerContractError, EnvelopeConsumerContractParams,
    EnvelopeConsumerContractPayload, EnvelopeConsumerContractReturn,
    EnvelopeConsumerContractSuccessReturn, EnvelopeConsumerRegressionCase,
    EnvelopeConsumerRegressionSample, MAX_CONTRACT_FUTURE_POLLS,
};
use super::mock_consumer_preconditions::{
    replay_consumer_regression, validate_consumer_preconditions,
};
use super::mock_proptest_accepted::{
    build_valid_call_input_for_plan, required_accepted_stage_plans,
};
use super::mock_proptest_malformed::per_slot_malformed_strategies;
use super::mock_proptest_unaccepted::deterministic_unaccepted_descriptor_cases;
use super::mock_proptest_unaccepted_bounds::{
    arb_out_of_bounds_call_case_for_declaration, arb_unaccepted_envelope_call_case,
    deterministic_out_of_bounds_cases,
};
use super::mock_runner_common::poll_call_future_bounded;

const CONSUMER_PROPTEST_SEED: [u8; 32] = [0x7E_u8; 32];
const WRAP_COINS_RECOVERY_DIGEST_KEY: &[u8] = b"envelope-port.consumer-contract.wrap-coins.key.v1";
const WRAP_COINS_RECOVERY_DIGEST_CONTEXT: &[u8] = b"envelope-port.consumer-contract.wrap-coins.ctx";

struct ExpectedWrapCoinsFingerprint {
    form: WrapCoinsFormDescriptor,
    digest: KeyedDigest,
}

fn fingerprint_wrap_coins(coins: &WrapCoinsProduct) -> ExpectedWrapCoinsFingerprint {
    let digest = coins
        .keyed_digest(CredentialSecretKeyedDigestParams {
            digest_key: WRAP_COINS_RECOVERY_DIGEST_KEY,
            context: WRAP_COINS_RECOVERY_DIGEST_CONTEXT,
        })
        .expect("bounded recovery digest key and context compute WrapCoinsProduct keyed_digest");
    ExpectedWrapCoinsFingerprint {
        form: coins.form_descriptor(),
        digest,
    }
}

fn extract_invocation_wrap_coins_fingerprint(
    invocation: &EnvelopeCallInvocation,
) -> Option<ExpectedWrapCoinsFingerprint> {
    match invocation {
        EnvelopeCallInvocation::Fresh(boxed_input) => match &**boxed_input {
            EnvelopeCallInput::Wrap(boxed_wrap) => match &**boxed_wrap {
                EnvelopeWrapInput::RecipientDelivery(rec) => {
                    Some(fingerprint_wrap_coins(&rec.wrap_coins))
                }
                EnvelopeWrapInput::PairwiseDevicePairing(pw) => {
                    Some(fingerprint_wrap_coins(&pw.wrap_coins))
                }
            },
            EnvelopeCallInput::GenerateKeys(_)
            | EnvelopeCallInput::VerifyPop(_)
            | EnvelopeCallInput::Unwrap(_) => None,
        },
        EnvelopeCallInvocation::ResumeByKey => None,
    }
}

#[derive(Clone, Copy)]
pub(super) enum RecordedNegativeTrialFailure {
    CallFutureDidNotResolve {
        operation: EnvelopeOperation,
    },
    UnexpectedlySucceeded,
    UnexpectedDispositionOrCause {
        actual_disposition: EnvelopeDisposition,
        actual_refusal_kind: Option<EnvelopeRefusalKind>,
    },
    MissingOrCorruptedWrapCoins {
        expected_form: WrapCoinsFormDescriptor,
        actual_form: Option<WrapCoinsFormDescriptor>,
    },
}

pub(super) fn evaluate_positive_consumer_fixture(
    call_deps: &EnvelopeCallDeps,
    member: EnvelopeIdentifier,
    check: EnvelopeConsumerContractCheck,
    fixture: EnvelopeAcceptedStageFixture,
) -> super::interface_contract::InternalConsumerCaseCountReturn {
    let operation = fixture.plan_params.operation();
    let call_future = super::call_envelope(
        call_deps,
        EnvelopeCallParams {
            identifier: member,
            plan_params: fixture.plan_params,
        },
        EnvelopeCallPayload {
            idempotency_key: fixture.idempotency_key,
            invocation: EnvelopeCallInvocation::Fresh(Box::new(fixture.input)),
        },
    );
    let Some(outcome) = poll_call_future_bounded(call_future) else {
        return Err(EnvelopeConsumerContractError::CallFutureDidNotResolve {
            check,
            operation,
            poll_limit: MAX_CONTRACT_FUTURE_POLLS,
        });
    };
    match outcome {
        Ok(_) => Ok(1),
        Err(error) => Err(EnvelopeConsumerContractError::AcceptedInputRefused {
            check,
            error: Box::new(error),
        }),
    }
}

pub(super) fn evaluate_negative_invocation_raw(
    call_deps: &EnvelopeCallDeps,
    identifier: EnvelopeIdentifier,
    plan_params: EnvelopeStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    invocation: EnvelopeCallInvocation,
    expected_refusal_kind: Option<EnvelopeRefusalKind>,
) -> Option<RecordedNegativeTrialFailure> {
    let expected_coins = extract_invocation_wrap_coins_fingerprint(&invocation);
    let call_future = super::call_envelope(
        call_deps,
        EnvelopeCallParams {
            identifier,
            plan_params,
        },
        EnvelopeCallPayload {
            idempotency_key,
            invocation,
        },
    );
    let Some(outcome) = poll_call_future_bounded(call_future) else {
        return Some(RecordedNegativeTrialFailure::CallFutureDidNotResolve {
            operation: plan_params.operation(),
        });
    };
    let Err(error) = outcome else {
        return Some(RecordedNegativeTrialFailure::UnexpectedlySucceeded);
    };
    let actual_disposition = error.disposition();
    let actual_refusal_kind = error.refusal_kind();
    let cause_matches = match expected_refusal_kind {
        Some(expected_kind) => actual_refusal_kind == Some(expected_kind),
        None => {
            error.cause_kind() == EnvelopeCauseKind::MemberSource && actual_refusal_kind.is_none()
        }
    };
    if actual_disposition != EnvelopeDisposition::ValueRefusal || !cause_matches {
        return Some(RecordedNegativeTrialFailure::UnexpectedDispositionOrCause {
            actual_disposition,
            actual_refusal_kind,
        });
    }
    if let Some(expected_fp) = expected_coins {
        let recovered = error.into_unconsumed_wrap_coins();
        let actual_form = recovered.as_ref().map(WrapCoinsProduct::form_descriptor);
        let Some(recovered_coins) = recovered else {
            return Some(RecordedNegativeTrialFailure::MissingOrCorruptedWrapCoins {
                expected_form: expected_fp.form,
                actual_form: None,
            });
        };
        if recovered_coins.form_descriptor() != expected_fp.form {
            return Some(RecordedNegativeTrialFailure::MissingOrCorruptedWrapCoins {
                expected_form: expected_fp.form,
                actual_form,
            });
        };
        let actual_fp = fingerprint_wrap_coins(&recovered_coins);
        let digests_match =
            bool::from(expected_fp.digest.bytes[..].ct_eq(&actual_fp.digest.bytes[..]));
        if !digests_match {
            return Some(RecordedNegativeTrialFailure::MissingOrCorruptedWrapCoins {
                expected_form: expected_fp.form,
                actual_form,
            });
        }
    }
    None
}

pub(super) fn into_consumer_negative_error(
    check: EnvelopeConsumerContractCheck,
    expected_refusal_kind: Option<EnvelopeRefusalKind>,
    minimized_regression: Option<Box<EnvelopeConsumerRegressionCase>>,
    failure: RecordedNegativeTrialFailure,
) -> EnvelopeConsumerContractError {
    match failure {
        RecordedNegativeTrialFailure::CallFutureDidNotResolve { operation } => {
            EnvelopeConsumerContractError::CallFutureDidNotResolve {
                check,
                operation,
                poll_limit: MAX_CONTRACT_FUTURE_POLLS,
            }
        }
        RecordedNegativeTrialFailure::UnexpectedlySucceeded => {
            EnvelopeConsumerContractError::NegativeCaseUnexpectedlySucceeded {
                check,
                minimized_regression,
            }
        }
        RecordedNegativeTrialFailure::UnexpectedDispositionOrCause {
            actual_disposition,
            actual_refusal_kind,
        } => EnvelopeConsumerContractError::UnexpectedFailureDispositionOrCause {
            check,
            expected_disposition: EnvelopeDisposition::ValueRefusal,
            actual_disposition,
            expected_refusal_kind,
            actual_refusal_kind,
            minimized_regression,
        },
        RecordedNegativeTrialFailure::MissingOrCorruptedWrapCoins {
            expected_form,
            actual_form,
        } => EnvelopeConsumerContractError::MissingOrCorruptedRecoveredWrapCoins {
            check,
            expected_form,
            actual_form,
            minimized_regression,
        },
    }
}

struct NegativeCaseParts {
    plan_params: EnvelopeStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    input: EnvelopeCallInput,
}

struct SeededNegativeRunSpec<'a> {
    call_deps: &'a EnvelopeCallDeps,
    member: EnvelopeIdentifier,
    cases_per_run: u32,
    check: EnvelopeConsumerContractCheck,
    expected_refusal_kind: Option<EnvelopeRefusalKind>,
}

fn run_seeded_negative_strategy<T: std::fmt::Debug + 'static>(
    spec: &SeededNegativeRunSpec<'_>,
    strategy: BoxedStrategy<T>,
    split_parts: fn(T) -> NegativeCaseParts,
    wrap_sample: fn(T) -> EnvelopeConsumerRegressionSample,
) -> super::interface_contract::InternalConsumerCaseCountReturn {
    let check = spec.check;
    let Ok(cases_usize) = usize::try_from(spec.cases_per_run) else {
        return Err(EnvelopeConsumerContractError::CounterOverflow { check });
    };
    let config = Config {
        cases: spec.cases_per_run,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONSUMER_PROPTEST_SEED),
    );
    let recorded_failure: RefCell<Option<RecordedNegativeTrialFailure>> = RefCell::new(None);

    let run_result = runner.run(&strategy, |item| {
        let parts = split_parts(item);
        if let Some(failure) = evaluate_negative_invocation_raw(
            spec.call_deps,
            spec.member,
            parts.plan_params,
            parts.idempotency_key,
            EnvelopeCallInvocation::Fresh(Box::new(parts.input)),
            spec.expected_refusal_kind,
        ) {
            *recorded_failure.borrow_mut() = Some(failure);
            return Err(TestCaseError::fail("consumer negative check violated"));
        }
        Ok(())
    });

    match run_result {
        Ok(()) => Ok(cases_usize),
        Err(TestError::Fail(_reason, minimal_item)) => {
            let minimized = Box::new(EnvelopeConsumerRegressionCase {
                check,
                sample: wrap_sample(minimal_item),
            });
            let failure = recorded_failure
                .into_inner()
                .unwrap_or(RecordedNegativeTrialFailure::UnexpectedlySucceeded);
            Err(into_consumer_negative_error(
                check,
                spec.expected_refusal_kind,
                Some(minimized),
                failure,
            ))
        }
        Err(TestError::Abort(_reason)) => {
            Err(EnvelopeConsumerContractError::CounterOverflow { check })
        }
    }
}

/// Executes persisted-regression replay, accepted form/bound checks, `UnselectedIdentifier`, `OperationMismatch`, and `ResumeByKey` refusals, unaccepted-descriptor and just-outside-bound refusals, and shrinking malformed-encoding `ValueRefusal` checks with `WrapCoinsProduct::keyed_digest` single-use move recovery (`CR-04`, `IW-05`).
pub fn run_envelope_consumer_contract(
    deps: &EnvelopeConsumerContractDeps,
    params: EnvelopeConsumerContractParams,
    payload: EnvelopeConsumerContractPayload,
) -> EnvelopeConsumerContractReturn {
    validate_consumer_preconditions(deps, &params, &payload)?;
    let member = params.declaration.identifier();
    let mut verified_cases_count: usize = 0;

    for reg in payload.persisted_regressions {
        let added = replay_consumer_regression(deps, member, reg)?;
        verified_cases_count = verified_cases_count.checked_add(added).ok_or(
            EnvelopeConsumerContractError::CounterOverflow {
                check: EnvelopeConsumerContractCheck::PersistedRegressionReplay,
            },
        )?;
    }

    for fixture in payload.accepted_stage_fixtures {
        let added = evaluate_positive_consumer_fixture(
            &deps.call_deps,
            member,
            EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            fixture,
        )?;
        verified_cases_count = verified_cases_count.checked_add(added).ok_or(
            EnvelopeConsumerContractError::CounterOverflow {
                check: EnvelopeConsumerContractCheck::AcceptedFormsAndBoundsSucceed,
            },
        )?;
    }

    let plans = required_accepted_stage_plans(&params.declaration);
    let gen_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::GenerateKeys)
        .expect("member admits GenerateKeys");
    let wrap_plan = plans
        .iter()
        .copied()
        .find(|p| p.operation() == EnvelopeOperation::Wrap)
        .expect("member admits Wrap");
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let unselected_id = EnvelopeIdentifier::ALL
        .into_iter()
        .find(|candidate| *candidate != member)
        .expect("EnvelopeIdentifier::ALL contains nine distinct members");
    let mut narrowed_deps = deps.call_deps.clone();
    narrowed_deps.members.remove(&unselected_id);
    for plan_for_unselected in [gen_plan, wrap_plan] {
        let input = build_valid_call_input_for_plan(&params.declaration, plan_for_unselected);
        if let Some(failure) = evaluate_negative_invocation_raw(
            &narrowed_deps,
            unselected_id,
            plan_for_unselected,
            idempotency_key,
            EnvelopeCallInvocation::Fresh(Box::new(input)),
            Some(EnvelopeRefusalKind::UnselectedIdentifier),
        ) {
            return Err(into_consumer_negative_error(
                EnvelopeConsumerContractCheck::UnselectedIdentifierRefused,
                Some(EnvelopeRefusalKind::UnselectedIdentifier),
                None,
                failure,
            ));
        }
        verified_cases_count = verified_cases_count.checked_add(1).ok_or(
            EnvelopeConsumerContractError::CounterOverflow {
                check: EnvelopeConsumerContractCheck::UnselectedIdentifierRefused,
            },
        )?;
    }

    for (mismatch_plan, input_source_plan) in [(gen_plan, wrap_plan), (wrap_plan, gen_plan)] {
        let mismatched_input =
            build_valid_call_input_for_plan(&params.declaration, input_source_plan);
        if let Some(failure) = evaluate_negative_invocation_raw(
            &deps.call_deps,
            member,
            mismatch_plan,
            idempotency_key,
            EnvelopeCallInvocation::Fresh(Box::new(mismatched_input)),
            Some(EnvelopeRefusalKind::ReceiptFormRefusal),
        ) {
            return Err(into_consumer_negative_error(
                EnvelopeConsumerContractCheck::OperationMismatchRefused,
                Some(EnvelopeRefusalKind::ReceiptFormRefusal),
                None,
                failure,
            ));
        }
        verified_cases_count = verified_cases_count.checked_add(1).ok_or(
            EnvelopeConsumerContractError::CounterOverflow {
                check: EnvelopeConsumerContractCheck::OperationMismatchRefused,
            },
        )?;
    }

    for &plan_params in &plans {
        if let Some(failure) = evaluate_negative_invocation_raw(
            &deps.call_deps,
            member,
            plan_params,
            idempotency_key,
            EnvelopeCallInvocation::ResumeByKey,
            Some(EnvelopeRefusalKind::ReceiptFormRefusal),
        ) {
            return Err(into_consumer_negative_error(
                EnvelopeConsumerContractCheck::KeyOnlyResumeRefused,
                Some(EnvelopeRefusalKind::ReceiptFormRefusal),
                None,
                failure,
            ));
        }
        verified_cases_count = verified_cases_count.checked_add(1).ok_or(
            EnvelopeConsumerContractError::CounterOverflow {
                check: EnvelopeConsumerContractCheck::KeyOnlyResumeRefused,
            },
        )?;
    }

    for case in deterministic_unaccepted_descriptor_cases(&params.declaration) {
        if let Some(failure) = evaluate_negative_invocation_raw(
            &deps.call_deps,
            member,
            case.plan_params,
            case.idempotency_key,
            EnvelopeCallInvocation::Fresh(Box::new(case.input)),
            Some(EnvelopeRefusalKind::ReceiptFormRefusal),
        ) {
            return Err(into_consumer_negative_error(
                EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
                Some(EnvelopeRefusalKind::ReceiptFormRefusal),
                None,
                failure,
            ));
        }
        verified_cases_count = verified_cases_count.checked_add(1).ok_or(
            EnvelopeConsumerContractError::CounterOverflow {
                check: EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
            },
        )?;
    }
    let added_unaccepted = run_seeded_negative_strategy(
        &SeededNegativeRunSpec {
            call_deps: &deps.call_deps,
            member,
            cases_per_run: params.generated_cases_per_slot,
            check: EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
            expected_refusal_kind: Some(EnvelopeRefusalKind::ReceiptFormRefusal),
        },
        arb_unaccepted_envelope_call_case(&params.declaration),
        |c| NegativeCaseParts {
            plan_params: c.plan_params,
            idempotency_key: c.idempotency_key,
            input: c.input,
        },
        EnvelopeConsumerRegressionSample::UnacceptedDescriptor,
    )?;
    verified_cases_count = verified_cases_count.checked_add(added_unaccepted).ok_or(
        EnvelopeConsumerContractError::CounterOverflow {
            check: EnvelopeConsumerContractCheck::UnacceptedDescriptorVariantsRefused,
        },
    )?;

    for case in deterministic_out_of_bounds_cases(&params.declaration) {
        if let Some(failure) = evaluate_negative_invocation_raw(
            &deps.call_deps,
            member,
            case.plan_params,
            case.idempotency_key,
            EnvelopeCallInvocation::Fresh(Box::new(case.input)),
            Some(EnvelopeRefusalKind::ReceiptFormRefusal),
        ) {
            return Err(into_consumer_negative_error(
                EnvelopeConsumerContractCheck::OutsideDeclaredBoundsRefused,
                Some(EnvelopeRefusalKind::ReceiptFormRefusal),
                None,
                failure,
            ));
        }
        verified_cases_count = verified_cases_count.checked_add(1).ok_or(
            EnvelopeConsumerContractError::CounterOverflow {
                check: EnvelopeConsumerContractCheck::OutsideDeclaredBoundsRefused,
            },
        )?;
    }
    let added_bounds = run_seeded_negative_strategy(
        &SeededNegativeRunSpec {
            call_deps: &deps.call_deps,
            member,
            cases_per_run: params.generated_cases_per_slot,
            check: EnvelopeConsumerContractCheck::OutsideDeclaredBoundsRefused,
            expected_refusal_kind: Some(EnvelopeRefusalKind::ReceiptFormRefusal),
        },
        arb_out_of_bounds_call_case_for_declaration(&params.declaration),
        |c| NegativeCaseParts {
            plan_params: c.plan_params,
            idempotency_key: c.idempotency_key,
            input: c.input,
        },
        EnvelopeConsumerRegressionSample::UnacceptedDescriptor,
    )?;
    verified_cases_count = verified_cases_count.checked_add(added_bounds).ok_or(
        EnvelopeConsumerContractError::CounterOverflow {
            check: EnvelopeConsumerContractCheck::OutsideDeclaredBoundsRefused,
        },
    )?;

    let malformed_spec = SeededNegativeRunSpec {
        call_deps: &deps.call_deps,
        member,
        cases_per_run: params.generated_cases_per_slot,
        check: EnvelopeConsumerContractCheck::MalformedEncodingValueRefusal,
        expected_refusal_kind: None,
    };
    for plan_params in plans {
        for slot_strategy in per_slot_malformed_strategies(&params.declaration, plan_params) {
            let added_malformed = run_seeded_negative_strategy(
                &malformed_spec,
                slot_strategy,
                |c| NegativeCaseParts {
                    plan_params: c.plan_params,
                    idempotency_key: c.idempotency_key,
                    input: c.input,
                },
                EnvelopeConsumerRegressionSample::MalformedInput,
            )?;
            verified_cases_count = verified_cases_count.checked_add(added_malformed).ok_or(
                EnvelopeConsumerContractError::CounterOverflow {
                    check: EnvelopeConsumerContractCheck::MalformedEncodingValueRefusal,
                },
            )?;
        }
    }

    Ok(EnvelopeConsumerContractSuccessReturn {
        member,
        verified_checks_count: EnvelopeConsumerContractCheck::ALL.len(),
        verified_cases_count,
    })
}
