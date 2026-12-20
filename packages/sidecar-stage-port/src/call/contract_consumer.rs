//! Reusable four-slot `test-support` consumer contract test runner [`run_sidecar_stage_consumer_contract`] verifying accepted forms, exact declared bounds, 7 refusal categories, 4-phase pre-decapsulation order, and ordered single-use move recovery.

use std::collections::BTreeSet;
use std::future::ready;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{SidecarStageIdentifier, SidecarStageMemberDeclaration};
use crate::error::SidecarStageDisposition;

use super::call_methods::call_sidecar_stage;
use super::interface_contract::{
    MalformedSidecarCallCaseStrategyParams, SidecarConsumerContractCheck,
    SidecarConsumerRefusalCategory, SidecarContractRegressionRecord, SidecarNegativeCallCase,
    SidecarStageCallCase, SidecarStageConsumerContractDeps, SidecarStageConsumerContractError,
    SidecarStageConsumerContractFuture, SidecarStageConsumerContractParams,
    SidecarStageConsumerContractPayload, SidecarStageConsumerContractReport,
};
use super::mock_fixtures_bounds::build_exact_declared_bound_cases;
use super::mock_proptest_negative::arb_malformed_or_refused_sidecar_call_case_for_category;
use super::mock_proptest_regressions::malformed_sidecar_call_regression_fixtures;
use super::mock_proptest_valid::{
    admitted_plan_params_for_declaration, arb_valid_sidecar_stage_call_case_for_declaration,
};

const fn consumer_check_for_category(
    category: SidecarConsumerRefusalCategory,
) -> SidecarConsumerContractCheck {
    match category {
        SidecarConsumerRefusalCategory::UnacceptedFormDescriptor => {
            SidecarConsumerContractCheck::UnacceptedDescriptorRefused
        }
        SidecarConsumerRefusalCategory::BoundaryJustOutside => {
            SidecarConsumerContractCheck::OutsideDeclaredBoundsRejected
        }
        SidecarConsumerRefusalCategory::PreDecapsulationHashCardOrRelease
        | SidecarConsumerRefusalCategory::PreDecapsulationGeometryOrCounterBounds
        | SidecarConsumerRefusalCategory::PreDecapsulationLiveSetOrSidecarRoot
        | SidecarConsumerRefusalCategory::PreDecapsulationEntryOrCapsule => {
            SidecarConsumerContractCheck::PreDecapsulationPhaseOrder
        }
        SidecarConsumerRefusalCategory::MalformedCanonicalEncoding => {
            SidecarConsumerContractCheck::MalformedEncodingValueRefusal
        }
    }
}

struct PreparedValidConsumerCase {
    check: SidecarConsumerContractCheck,
    case: SidecarStageCallCase,
    regression: SidecarContractRegressionRecord,
}

struct PreparedNegativeConsumerCase {
    case: SidecarNegativeCallCase,
    regression: SidecarContractRegressionRecord,
}

fn derive_consumer_seed(base_seed: [u8; 32], tag: u8, case_index: u32) -> [u8; 32] {
    let mut seed = base_seed;
    let idx_bytes = case_index.to_le_bytes();
    seed[0] ^= tag;
    seed[1] ^= idx_bytes[0];
    seed[2] ^= idx_bytes[1];
    seed[3] ^= idx_bytes[2];
    seed[4] ^= idx_bytes[3];
    seed
}

fn materialize_consumer_cases_sync(
    declaration: &SidecarStageMemberDeclaration,
    target_member: SidecarStageIdentifier,
    cases_per_category: u32,
    deterministic_seed: [u8; 32],
    explicit_valid: Vec<SidecarStageCallCase>,
    explicit_negative: Vec<SidecarNegativeCallCase>,
) -> Result<
    (
        Vec<PreparedValidConsumerCase>,
        Vec<PreparedNegativeConsumerCase>,
    ),
    SidecarStageConsumerContractError,
> {
    let mut valid_cases = Vec::new();
    for (idx, case) in explicit_valid.into_iter().enumerate() {
        let case_index =
            u32::try_from(idx).map_err(|_| SidecarStageConsumerContractError::CaseCountOverflow)?;
        let op = case.params.operation_kind();
        valid_cases.push(PreparedValidConsumerCase {
            check: SidecarConsumerContractCheck::AcceptedFormsSucceed,
            case,
            regression: SidecarContractRegressionRecord {
                target_member,
                operation_kind: op,
                case_seed: deterministic_seed,
                case_index,
                refusal_category: None,
                validation_phase: None,
            },
        });
    }

    let admitted_plans = admitted_plan_params_for_declaration(declaration);
    let exact_bounds = build_exact_declared_bound_cases(declaration, &admitted_plans);
    for (idx, case) in exact_bounds.into_iter().enumerate() {
        let case_index =
            u32::try_from(idx).map_err(|_| SidecarStageConsumerContractError::CaseCountOverflow)?;
        let op = case.params.operation_kind();
        valid_cases.push(PreparedValidConsumerCase {
            check: SidecarConsumerContractCheck::ExactDeclaredBoundsAdmitted,
            case,
            regression: SidecarContractRegressionRecord {
                target_member,
                operation_kind: op,
                case_seed: deterministic_seed,
                case_index,
                refusal_category: None,
                validation_phase: None,
            },
        });
    }

    let valid_strategy = arb_valid_sidecar_stage_call_case_for_declaration(declaration);
    for case_index in 0..cases_per_category {
        let case_seed = derive_consumer_seed(deterministic_seed, 0xA1, case_index);
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed),
        );
        let tree = valid_strategy.new_tree(&mut runner).map_err(|_| {
            SidecarStageConsumerContractError::CaseGenerationFailed {
                check: SidecarConsumerContractCheck::AcceptedFormsSucceed,
                category: None,
            }
        })?;
        let case = tree.current();
        let op = case.params.operation_kind();
        valid_cases.push(PreparedValidConsumerCase {
            check: SidecarConsumerContractCheck::AcceptedFormsSucceed,
            case,
            regression: SidecarContractRegressionRecord {
                target_member,
                operation_kind: op,
                case_seed,
                case_index,
                refusal_category: None,
                validation_phase: None,
            },
        });
    }

    let mut negative_cases = Vec::new();
    for (idx, case) in malformed_sidecar_call_regression_fixtures(declaration)
        .into_iter()
        .enumerate()
    {
        let case_index =
            u32::try_from(idx).map_err(|_| SidecarStageConsumerContractError::CaseCountOverflow)?;
        let op = case.params.operation_kind();
        let cat = case.category;
        let phase = case.expected_phase;
        negative_cases.push(PreparedNegativeConsumerCase {
            case,
            regression: SidecarContractRegressionRecord {
                target_member,
                operation_kind: op,
                case_seed: deterministic_seed,
                case_index,
                refusal_category: Some(cat),
                validation_phase: phase,
            },
        });
    }
    for (idx, case) in explicit_negative.into_iter().enumerate() {
        let case_index =
            u32::try_from(idx).map_err(|_| SidecarStageConsumerContractError::CaseCountOverflow)?;
        let op = case.params.operation_kind();
        let cat = case.category;
        let phase = case.expected_phase;
        negative_cases.push(PreparedNegativeConsumerCase {
            case,
            regression: SidecarContractRegressionRecord {
                target_member,
                operation_kind: op,
                case_seed: deterministic_seed,
                case_index,
                refusal_category: Some(cat),
                validation_phase: phase,
            },
        });
    }

    for category in SidecarConsumerRefusalCategory::ALL {
        let check = consumer_check_for_category(category);
        let strategy = arb_malformed_or_refused_sidecar_call_case_for_category(
            MalformedSidecarCallCaseStrategyParams {
                declaration,
                category,
            },
        );
        for case_index in 0..cases_per_category {
            let case_seed =
                derive_consumer_seed(deterministic_seed, category.wire_code(), case_index);
            let mut runner = TestRunner::new_with_rng(
                Config::default(),
                TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed),
            );
            let tree = strategy.new_tree(&mut runner).map_err(|_| {
                SidecarStageConsumerContractError::CaseGenerationFailed {
                    check,
                    category: Some(category),
                }
            })?;
            let case = tree.current();
            let op = case.params.operation_kind();
            let phase = case.expected_phase;
            negative_cases.push(PreparedNegativeConsumerCase {
                case,
                regression: SidecarContractRegressionRecord {
                    target_member,
                    operation_kind: op,
                    case_seed,
                    case_index,
                    refusal_category: Some(category),
                    validation_phase: phase,
                },
            });
        }
    }

    Ok((valid_cases, negative_cases))
}

/// Reusable four-slot `test-support` consumer contract test runner verifying accepted forms, exact bounds, 7 negative refusal categories, 4-phase pre-decapsulation fail-closed order, and ordered single-use move recovery (`CR-06`, `CR-11`).
pub fn run_sidecar_stage_consumer_contract<'a>(
    deps: &'a SidecarStageConsumerContractDeps,
    params: SidecarStageConsumerContractParams,
    payload: SidecarStageConsumerContractPayload,
) -> SidecarStageConsumerContractFuture<'a> {
    let Some(registered) = deps.call_deps.members.get(&params.target_member) else {
        return Box::pin(ready(Err(
            SidecarStageConsumerContractError::TargetMemberNotRegistered {
                target_member: params.target_member,
            },
        )));
    };
    if registered.declaration.identifier() != params.target_member {
        return Box::pin(ready(Err(
            SidecarStageConsumerContractError::TargetMemberNotRegistered {
                target_member: params.target_member,
            },
        )));
    }
    if params.cases_per_category == 0 {
        return Box::pin(ready(Err(
            SidecarStageConsumerContractError::ZeroCasesPerCategory,
        )));
    }

    let declaration = registered.declaration.clone();
    let (valid_cases, negative_cases) = match materialize_consumer_cases_sync(
        &declaration,
        params.target_member,
        params.cases_per_category,
        params.deterministic_seed,
        payload.explicit_valid_cases,
        payload.explicit_negative_cases,
    ) {
        Ok(pair) => pair,
        Err(err) => return Box::pin(ready(Err(err))),
    };

    Box::pin(async move {
        let mut verified_checks = BTreeSet::new();
        let mut verified_categories = BTreeSet::new();
        let mut executed_case_count: u32 = 0;

        for prepared in valid_cases {
            let _output =
                call_sidecar_stage(&deps.call_deps, prepared.case.params, prepared.case.payload)
                    .await
                    .map_err(|error| {
                        SidecarStageConsumerContractError::AcceptedOrBoundaryCaseRefused {
                            check: prepared.check,
                            error: Box::new(error),
                            regression: Box::new(prepared.regression),
                        }
                    })?;
            verified_checks.insert(prepared.check);
            executed_case_count = executed_case_count
                .checked_add(1)
                .ok_or(SidecarStageConsumerContractError::CaseCountOverflow)?;
        }

        for prepared in negative_cases {
            let category = prepared.case.category;
            let check = consumer_check_for_category(category);
            let expected_phase = prepared.case.expected_phase;
            let expected_descriptors = prepared.case.expected_unconsumed_descriptors;

            let outcome =
                call_sidecar_stage(&deps.call_deps, prepared.case.params, prepared.case.payload)
                    .await;
            let error = match outcome {
                Ok(output) => {
                    return Err(SidecarStageConsumerContractError::NegativeCaseSucceeded {
                        check,
                        category,
                        emitted_form: output.emitted_output_form(),
                        regression: Box::new(prepared.regression),
                    });
                }
                Err(err) => err,
            };

            let actual_disposition = error.disposition();
            if actual_disposition != SidecarStageDisposition::ValueRefusal {
                return Err(
                    SidecarStageConsumerContractError::UnexpectedFailureDisposition {
                        check,
                        category,
                        actual_disposition,
                        error: Box::new(error),
                        regression: Box::new(prepared.regression),
                    },
                );
            }

            if let Some(exp_phase) = expected_phase {
                let actual_phase = error.validation_phase();
                if actual_phase != Some(exp_phase) {
                    return Err(
                        SidecarStageConsumerContractError::ValidationPhaseOrderMismatch {
                            check: SidecarConsumerContractCheck::PreDecapsulationPhaseOrder,
                            expected_phase: exp_phase,
                            actual_phase,
                            error: Box::new(error),
                            regression: Box::new(prepared.regression),
                        },
                    );
                }
            }

            let actual_descriptors = error.unconsumed_single_use_descriptors();
            if actual_descriptors != expected_descriptors {
                return Err(
                    SidecarStageConsumerContractError::SingleUseRecoveryMismatch {
                        check: SidecarConsumerContractCheck::PreEffectSingleUseRecovery,
                        expected_descriptors,
                        actual_descriptors,
                        regression: Box::new(prepared.regression),
                    },
                );
            }
            let recovered = error.into_recovered_keys();
            if recovered.total_count() != expected_descriptors.len() {
                return Err(
                    SidecarStageConsumerContractError::SingleUseRecoveryMismatch {
                        check: SidecarConsumerContractCheck::PreEffectSingleUseRecovery,
                        expected_descriptors,
                        actual_descriptors,
                        regression: Box::new(prepared.regression),
                    },
                );
            }
            if !expected_descriptors.is_empty() {
                verified_checks.insert(SidecarConsumerContractCheck::PreEffectSingleUseRecovery);
            }

            verified_checks.insert(check);
            verified_categories.insert(category);
            executed_case_count = executed_case_count
                .checked_add(1)
                .ok_or(SidecarStageConsumerContractError::CaseCountOverflow)?;
        }

        Ok(SidecarStageConsumerContractReport {
            target_member: params.target_member,
            verified_checks,
            verified_categories,
            executed_case_count,
        })
    })
}
