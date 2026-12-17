//! Reusable four-slot consumer contract test runner `run_cipher_consumer_contract` (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::Strategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use crate::declaration::{
    CipherIdentifier, CipherInputSlot, CipherIvCustodyMode, CipherKeyCustodyMode, CipherOperation,
    CipherPlanParams,
};
use crate::error::{CipherRecoveredSingleUseInputs, CipherRefusalKind};
use crate::port::{CipherInvocationEnvelope, CipherPortParams, CipherPortPayload};

use super::interface::{
    CipherCallDeps, CipherCallParams, CipherConsumerContractCheck, CipherConsumerContractDeps,
    CipherConsumerContractError, CipherConsumerContractParams, CipherConsumerContractPayload,
    CipherConsumerContractReturn, CipherConsumerContractSuccessReturn,
    CipherContractRegressionCase, CipherMemberMap, CipherPortHandle, RelatedCipherCallSampleSpec,
};
use super::mock::{RelatedCipherCallSampleSpecOverrides, build_related_cipher_call_sample_spec};
use super::mock_consumer_bounds_cases::cross_slot_and_bounds_cases;
use super::mock_consumer_cases::{
    CorruptedCallAttempt, exact_bound_valid_specs, expected_recovered_from_spec,
    extract_expected_single_use, materialize_corrupted_slot_attempt, verify_refusal_and_recovery,
};
use super::mock_consumer_unaccepted::verify_unaccepted_descriptors_and_custody;
use super::mock_proptest::{
    arb_related_cipher_call_sample_spec, materialize_related_cipher_call_sample,
};

const CONSUMER_VALID_SEED: [u8; 32] = [0x71_u8; 32];
const CONSUMER_MALFORMED_SEED: [u8; 32] = [0x82_u8; 32];

fn single_member_call_deps(
    identifier: CipherIdentifier,
    member: &CipherPortHandle,
) -> CipherCallDeps {
    let mut members = CipherMemberMap::new();
    members.insert(identifier, member.clone());
    CipherCallDeps { members }
}

fn verify_accepted_spec(
    call_deps: &CipherCallDeps,
    member: &CipherPortHandle,
    spec: &RelatedCipherCallSampleSpec,
) -> Result<u64, CipherConsumerContractError> {
    let check = CipherConsumerContractCheck::AcceptedFormsAndExactBounds;
    let regression = CipherContractRegressionCase {
        spec: spec.clone(),
        corrupted_slot: None,
        corruption_seed: 0,
    };
    let sample_via_call = materialize_related_cipher_call_sample(spec);
    super::call_cipher(call_deps, sample_via_call.params, sample_via_call.payload).map_err(
        |error| CipherConsumerContractError::AcceptedSampleRefused {
            check,
            minimized_regression: Box::new(regression.clone()),
            error,
        },
    )?;

    let sample_direct = materialize_related_cipher_call_sample(spec);
    member
        .invoke(
            CipherPortParams {
                plan_params: spec.plan_params,
            },
            sample_direct.payload,
        )
        .map_err(|error| CipherConsumerContractError::AcceptedSampleRefused {
            check,
            minimized_regression: Box::new(regression),
            error,
        })?;
    Ok(2)
}

fn verify_unselected_and_resume_checks(
    call_deps: &CipherCallDeps,
    member: &CipherPortHandle,
    identifier: CipherIdentifier,
) -> Result<u64, CipherConsumerContractError> {
    let layout = identifier.declaration().counter_layout();
    let single_use_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: layout,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let spec = build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
        identifier: Some(identifier),
        plan_params: Some(single_use_plan),
        sample_seed: Some(201),
        ..RelatedCipherCallSampleSpecOverrides::default()
    });
    let regression = CipherContractRegressionCase {
        spec: spec.clone(),
        corrupted_slot: None,
        corruption_seed: 0,
    };
    let empty_deps = CipherCallDeps {
        members: CipherMemberMap::new(),
    };

    // Unselected member across Fresh (carrying both single-use IV and single-use key) and ResumeByKey.
    let fresh_sample = materialize_related_cipher_call_sample(&spec);
    let expected_su = expected_recovered_from_spec(&spec);
    let unselected_fresh =
        super::call_cipher(&empty_deps, fresh_sample.params, fresh_sample.payload);
    verify_refusal_and_recovery(
        CipherConsumerContractCheck::UnselectedMemberRefusal,
        &regression,
        identifier,
        Some(CipherRefusalKind::UnselectedIdentifier),
        &[CipherRefusalKind::UnselectedIdentifier],
        unselected_fresh,
        &expected_su,
    )?;

    let empty_recovered = CipherRecoveredSingleUseInputs {
        piece_group_key: None,
        initialization_vector: None,
    };
    let unselected_resume = super::call_cipher(
        &empty_deps,
        CipherCallParams {
            identifier,
            plan_params: single_use_plan,
        },
        CipherPortPayload {
            idempotency_key: spec.idempotency_key,
            envelope: CipherInvocationEnvelope::ResumeByKey,
        },
    );
    verify_refusal_and_recovery(
        CipherConsumerContractCheck::UnselectedMemberRefusal,
        &regression,
        identifier,
        Some(CipherRefusalKind::UnselectedIdentifier),
        &[CipherRefusalKind::UnselectedIdentifier],
        unselected_resume,
        &empty_recovered,
    )?;

    // ResumeByKey across call_cipher and direct ICipherPort::invoke.
    let resume_call = super::call_cipher(
        call_deps,
        CipherCallParams {
            identifier,
            plan_params: single_use_plan,
        },
        CipherPortPayload {
            idempotency_key: spec.idempotency_key,
            envelope: CipherInvocationEnvelope::ResumeByKey,
        },
    );
    verify_refusal_and_recovery(
        CipherConsumerContractCheck::ResumeByKeyEnvelopeRefusal,
        &regression,
        identifier,
        Some(CipherRefusalKind::KeyPayloadMismatch),
        &[CipherRefusalKind::KeyPayloadMismatch],
        resume_call,
        &empty_recovered,
    )?;

    let resume_direct = member.invoke(
        CipherPortParams {
            plan_params: single_use_plan,
        },
        CipherPortPayload {
            idempotency_key: spec.idempotency_key,
            envelope: CipherInvocationEnvelope::ResumeByKey,
        },
    );
    verify_refusal_and_recovery(
        CipherConsumerContractCheck::ResumeByKeyEnvelopeRefusal,
        &regression,
        identifier,
        None,
        &[CipherRefusalKind::KeyPayloadMismatch],
        resume_direct,
        &empty_recovered,
    )?;

    Ok(4)
}

#[derive(Clone, Copy)]
pub(super) struct DualRefusalTarget<'a> {
    pub(super) check: CipherConsumerContractCheck,
    pub(super) call_deps: &'a CipherCallDeps,
    pub(super) member: &'a CipherPortHandle,
    pub(super) params: CipherCallParams,
    pub(super) regression: &'a CipherContractRegressionCase,
    pub(super) exact_call_kind: Option<CipherRefusalKind>,
    pub(super) allowed_member_kinds: &'a [CipherRefusalKind],
}

pub(super) fn verify_both_call_and_direct_refusal(
    target: DualRefusalTarget<'_>,
    make_payload: impl Fn() -> CipherPortPayload,
) -> Result<u64, CipherConsumerContractError> {
    let expected_for_call = extract_expected_single_use(make_payload());
    let call_outcome = super::call_cipher(target.call_deps, target.params, make_payload());
    verify_refusal_and_recovery(
        target.check,
        target.regression,
        target.params.identifier,
        target.exact_call_kind,
        target.allowed_member_kinds,
        call_outcome,
        &expected_for_call,
    )?;

    let expected_for_direct = extract_expected_single_use(make_payload());
    let direct_outcome = target.member.invoke(
        CipherPortParams {
            plan_params: target.params.plan_params,
        },
        make_payload(),
    );
    verify_refusal_and_recovery(
        target.check,
        target.regression,
        target.params.identifier,
        None,
        target.allowed_member_kinds,
        direct_outcome,
        &expected_for_direct,
    )?;
    Ok(2)
}

fn verify_corrupted_regression_case(
    call_deps: &CipherCallDeps,
    member: &CipherPortHandle,
    regression: &CipherContractRegressionCase,
    slot: CipherInputSlot,
) -> Result<u64, CipherConsumerContractError> {
    let check = CipherConsumerContractCheck::MalformedProductValueRefusal;
    let allowed = &[
        CipherRefusalKind::ReceiptFormRefusal,
        CipherRefusalKind::AlignmentRefusal,
        CipherRefusalKind::CounterOverflow,
    ];
    let params = CipherCallParams {
        identifier: regression.spec.identifier,
        plan_params: regression.spec.plan_params,
    };

    let CorruptedCallAttempt {
        payload: call_payload,
        expected_recovered: call_expected,
    } = materialize_corrupted_slot_attempt(&regression.spec, slot, regression.corruption_seed);
    let call_outcome = super::call_cipher(call_deps, params, call_payload);
    verify_refusal_and_recovery(
        check,
        regression,
        params.identifier,
        None,
        allowed,
        call_outcome,
        &call_expected,
    )?;

    let CorruptedCallAttempt {
        payload: direct_payload,
        expected_recovered: direct_expected,
    } = materialize_corrupted_slot_attempt(&regression.spec, slot, regression.corruption_seed);
    let direct_outcome = member.invoke(
        CipherPortParams {
            plan_params: params.plan_params,
        },
        direct_payload,
    );
    verify_refusal_and_recovery(
        check,
        regression,
        params.identifier,
        None,
        allowed,
        direct_outcome,
        &direct_expected,
    )?;

    Ok(2)
}

/// Executes persisted regression replay, exact-bound acceptance, unselected-member and `ResumeByKey` refusals, unaccepted-descriptor and custody refusals, cross-slot identity/group mismatches, out-of-bounds alignment/counter-overflow refusals, and shrinking malformed-product refusals with constant-time single-use pre-effect move recovery across [`CipherConsumerContractCheck::ALL`] (`CR-01`).
pub fn run_cipher_consumer_contract(
    deps: &CipherConsumerContractDeps,
    params: CipherConsumerContractParams,
    payload: CipherConsumerContractPayload,
) -> CipherConsumerContractReturn {
    let call_deps = single_member_call_deps(params.identifier, &deps.member);
    let mut cases_verified: u64 = 0;

    // 1. Replay persisted regression fixtures in wire order.
    for regression in payload.regression_cases {
        match regression.corrupted_slot {
            None => {
                cases_verified += verify_accepted_spec(&call_deps, &deps.member, &regression.spec)?;
            }
            Some(slot) => {
                cases_verified +=
                    verify_corrupted_regression_case(&call_deps, &deps.member, &regression, slot)?;
            }
        }
    }

    // 2. Exact declared bounds acceptance.
    for valid_spec in exact_bound_valid_specs(params.identifier) {
        cases_verified += verify_accepted_spec(&call_deps, &deps.member, &valid_spec)?;
    }

    // 3. Unselected member and ResumeByKey envelope refusals.
    cases_verified +=
        verify_unselected_and_resume_checks(&call_deps, &deps.member, params.identifier)?;

    // 4. Unaccepted NinetySixIvThirtyTwo descriptors, operation conflicts, and custody mismatches.
    cases_verified +=
        verify_unaccepted_descriptors_and_custody(&call_deps, &deps.member, params.identifier)?;

    // 5. Cross-slot DeploymentId/GroupIndex mismatches and out-of-bounds alignment/counter-overflow refusals.
    let layout = params.identifier.declaration().counter_layout();
    let su_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: layout,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let base_su_spec =
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides {
            identifier: Some(params.identifier),
            plan_params: Some(su_plan),
            sample_seed: Some(401),
            ..RelatedCipherCallSampleSpecOverrides::default()
        });
    let base_regression = CipherContractRegressionCase {
        spec: base_su_spec.clone(),
        corrupted_slot: None,
        corruption_seed: 0,
    };
    for case in cross_slot_and_bounds_cases(&base_su_spec) {
        cases_verified += verify_both_call_and_direct_refusal(
            DualRefusalTarget {
                check: case.check,
                call_deps: &call_deps,
                member: &deps.member,
                params: CipherCallParams {
                    identifier: params.identifier,
                    plan_params: su_plan,
                },
                regression: &base_regression,
                exact_call_kind: None,
                allowed_member_kinds: case.allowed_kinds,
            },
            case.make_payload,
        )?;
    }

    // 6. Seeded proptest valid acceptance and shrinking malformed-product refusals across all 4 slots.
    if params.proptest_cases > 0 {
        let valid_strategy = arb_related_cipher_call_sample_spec(params.identifier);
        let valid_config = Config {
            cases: params.proptest_cases,
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            source_file: Some(file!()),
            ..Config::default()
        };
        let mut valid_runner = TestRunner::new_with_rng(
            valid_config,
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONSUMER_VALID_SEED),
        );
        match valid_runner.run(&valid_strategy, |spec| {
            verify_accepted_spec(&call_deps, &deps.member, &spec)
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            Ok(())
        }) {
            Ok(()) => {
                cases_verified += u64::from(params.proptest_cases) * 2;
            }
            Err(TestError::Fail(_reason, shrunk_spec)) => {
                verify_accepted_spec(&call_deps, &deps.member, &shrunk_spec)?;
            }
            Err(TestError::Abort(_reason)) => {
                verify_accepted_spec(&call_deps, &deps.member, &base_su_spec)?;
            }
        }

        for (slot_idx, slot) in CipherInputSlot::ALL.into_iter().enumerate() {
            let malformed_strategy = (
                arb_related_cipher_call_sample_spec(params.identifier),
                0_u64..=u64::MAX,
            )
                .prop_map(
                    move |(spec, corruption_seed)| CipherContractRegressionCase {
                        spec,
                        corrupted_slot: Some(slot),
                        corruption_seed,
                    },
                )
                .boxed();
            let malformed_config = Config {
                cases: params.proptest_cases,
                failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                    "proptest-regressions",
                ))),
                source_file: Some(file!()),
                ..Config::default()
            };
            let mut seed = CONSUMER_MALFORMED_SEED;
            seed[0] = seed[0].wrapping_add(u8::try_from(slot_idx).unwrap_or(0));
            let mut malformed_runner = TestRunner::new_with_rng(
                malformed_config,
                TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
            );
            match malformed_runner.run(&malformed_strategy, |regression| {
                verify_corrupted_regression_case(&call_deps, &deps.member, &regression, slot)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                Ok(())
            }) {
                Ok(()) => {
                    cases_verified += u64::from(params.proptest_cases) * 2;
                }
                Err(TestError::Fail(_reason, shrunk_case)) => {
                    verify_corrupted_regression_case(&call_deps, &deps.member, &shrunk_case, slot)?;
                }
                Err(TestError::Abort(_reason)) => {
                    let fallback = CipherContractRegressionCase {
                        spec: base_su_spec.clone(),
                        corrupted_slot: Some(slot),
                        corruption_seed: 1,
                    };
                    verify_corrupted_regression_case(&call_deps, &deps.member, &fallback, slot)?;
                }
            }
        }
    }

    Ok(CipherConsumerContractSuccessReturn { cases_verified })
}
