//! Reusable four-slot producer-contract runner `run_kdf_producer_contract` verifying target descriptor emission, receipt-decoder conformance, custody/single-use commit discipline, bound provenance inheritance, deterministic repeatability, and domain-customization separation.

use proptest::strategy::{Strategy, Union};
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use crate::acceptance::{KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf};
use crate::declaration::{
    KdfCustomizationPolicy, KdfMemberDeclaration, KdfPlanParams, KdfPlanParamsConstructorParams,
    KdfSlotForms,
};

use super::call_kdf;
use super::interface::{
    InternalUnitRunnerReturn, KdfCallDeps, KdfCallParams, KdfContractCheck,
    KdfContractEnvelopeSample, KdfContractInvocationSample, KdfContractRunnerError,
    KdfProducerContractCheck, KdfProducerContractDeps, KdfProducerContractParams,
    KdfProducerContractPayload, KdfProducerContractReturn, KdfProducerContractSuccessReturn,
};
use super::mock_producer_output::{
    OutputValidationContext, make_regression_box, validate_and_consume_emitted_output,
};
use super::mock_proptest_profiles::{accepted_strategies_for_profile, make_custom_label_of_length};
use super::mock_samples::{checked_increment_counter, reconstruct_producer_payload};

fn alternate_customization_plan(
    declaration: &KdfMemberDeclaration,
    plan_params: &KdfPlanParams,
    slot_forms: KdfSlotForms,
) -> Option<KdfPlanParams> {
    if let KdfCustomizationPolicy::Custom(current_label) = plan_params.customization_policy() {
        let len = current_label.as_bytes().len();
        let alt_char = if current_label.as_str().starts_with('q') {
            'r'
        } else {
            'q'
        };
        if let Some(alt_label) = make_custom_label_of_length(len, alt_char)
            && let Ok(alt_plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
                operation_mode: plan_params.operation_mode(),
                domain_profile: plan_params.domain_profile(),
                customization_policy: KdfCustomizationPolicy::Custom(alt_label),
                output_width: plan_params.output_width(),
                target_output_form: plan_params.target_output_form(),
            })
            && accept_kdf(
                &KdfAcceptanceDeps,
                KdfAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: alt_plan.clone(),
                    suite_posture: None,
                },
                KdfAcceptancePayload { slot_forms },
            )
            .is_ok()
        {
            return Some(alt_plan);
        }
    }

    for &candidate_profile in declaration.accepted_domain_profiles() {
        if candidate_profile == plan_params.domain_profile() {
            continue;
        }
        let policy = if candidate_profile.fixed_customization_label().is_some() {
            KdfCustomizationPolicy::ProtocolDefault
        } else {
            let Some(label) =
                make_custom_label_of_length(declaration.min_customization_bytes(), 'q')
            else {
                continue;
            };
            KdfCustomizationPolicy::Custom(label)
        };
        if let Ok(alt_plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
            operation_mode: plan_params.operation_mode(),
            domain_profile: candidate_profile,
            customization_policy: policy,
            output_width: plan_params.output_width(),
            target_output_form: plan_params.target_output_form(),
        }) && alt_plan.effective_customization_bytes()
            != plan_params.effective_customization_bytes()
            && accept_kdf(
                &KdfAcceptanceDeps,
                KdfAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: alt_plan.clone(),
                    suite_posture: None,
                },
                KdfAcceptancePayload { slot_forms },
            )
            .is_ok()
        {
            return Some(alt_plan);
        }
    }
    None
}

fn verify_producer_sample(
    call_deps: &KdfCallDeps,
    declaration: &KdfMemberDeclaration,
    case_label: &str,
    sample: &KdfContractInvocationSample,
) -> InternalUnitRunnerReturn {
    let KdfContractEnvelopeSample::Fresh(fresh) = &sample.envelope else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_regression_box(case_label, sample),
        });
    };
    let Some(payload_first) = reconstruct_producer_payload(sample) else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_regression_box(case_label, sample),
        });
    };
    let Some(payload_replay) = reconstruct_producer_payload(sample) else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_regression_box(case_label, sample),
        });
    };
    let Some(slot_forms) = payload_first.slot_forms() else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_regression_box(case_label, sample),
        });
    };
    let accepted = accept_kdf(
        &KdfAcceptanceDeps,
        KdfAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: sample.plan_params.clone(),
            suite_posture: None,
        },
        KdfAcceptancePayload { slot_forms },
    )
    .map_err(|refusal| KdfContractRunnerError::AcceptanceFoldMismatch { refusal })?;

    let member = declaration.member();
    let first_output = call_kdf(
        call_deps,
        KdfCallParams {
            identifier: member,
            plan_params: sample.plan_params.clone(),
        },
        payload_first,
    )
    .map_err(|call_error| KdfContractRunnerError::UnexpectedCallRefusal {
        check: KdfContractCheck::Producer(
            KdfProducerContractCheck::AcceptedFormsEmitTargetDescriptor,
        ),
        call_error: Box::new(call_error),
        minimized_regression: make_regression_box(case_label, sample),
    })?;

    let val_ctx = OutputValidationContext {
        accepted: &accepted,
        fresh,
        slot_forms,
        case_label,
        sample,
    };
    let first_key = validate_and_consume_emitted_output(&val_ctx, first_output)?;

    let replay_output = call_kdf(
        call_deps,
        KdfCallParams {
            identifier: member,
            plan_params: sample.plan_params.clone(),
        },
        payload_replay,
    )
    .map_err(|call_error| KdfContractRunnerError::UnexpectedCallRefusal {
        check: KdfContractCheck::Producer(
            KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
        ),
        call_error: Box::new(call_error),
        minimized_regression: make_regression_box(case_label, sample),
    })?;
    let replay_key = validate_and_consume_emitted_output(&val_ctx, replay_output)?;
    if first_key != replay_key {
        return Err(KdfContractRunnerError::NonDeterministicReplayOutput {
            check: KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
            output_form: accepted.output_form,
            minimized_regression: make_regression_box(case_label, sample),
        });
    }

    if let Some(alt_plan) =
        alternate_customization_plan(declaration, &sample.plan_params, slot_forms)
    {
        let Some(payload_alt) = reconstruct_producer_payload(sample) else {
            return Err(KdfContractRunnerError::InvalidRegressionSample {
                minimized_regression: make_regression_box(case_label, sample),
            });
        };
        let alt_accepted = accept_kdf(
            &KdfAcceptanceDeps,
            KdfAcceptanceParams {
                declaration: declaration.clone(),
                plan_params: alt_plan.clone(),
                suite_posture: None,
            },
            KdfAcceptancePayload { slot_forms },
        )
        .map_err(|refusal| KdfContractRunnerError::AcceptanceFoldMismatch { refusal })?;
        let alt_output = call_kdf(
            call_deps,
            KdfCallParams {
                identifier: member,
                plan_params: alt_plan,
            },
            payload_alt,
        )
        .map_err(|call_error| KdfContractRunnerError::UnexpectedCallRefusal {
            check: KdfContractCheck::Producer(
                KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
            ),
            call_error: Box::new(call_error),
            minimized_regression: make_regression_box(case_label, sample),
        })?;
        let alt_ctx = OutputValidationContext {
            accepted: &alt_accepted,
            fresh,
            slot_forms,
            case_label,
            sample,
        };
        let alt_key = validate_and_consume_emitted_output(&alt_ctx, alt_output)?;
        if first_key == alt_key {
            return Err(KdfContractRunnerError::UnseparatedCustomizationOutput {
                check: KdfProducerContractCheck::DeterministicRepeatabilityAndDomainSeparation,
                output_form: accepted.output_form,
                minimized_regression: make_regression_box(case_label, sample),
            });
        }
    }

    Ok(())
}

/// Executes persisted regression replay and multi-sample seeded `proptest` producer-contract verification across every accepted domain profile of `params.declaration`.
pub fn run_kdf_producer_contract(
    deps: &KdfProducerContractDeps,
    params: KdfProducerContractParams,
    payload: KdfProducerContractPayload,
) -> KdfProducerContractReturn {
    if !deps.call_deps.members.contains_key(&params.member) {
        return Err(KdfContractRunnerError::MissingTargetMemberInDeps {
            expected_member: params.member,
        });
    }
    if params.declaration.member() != params.member {
        return Err(KdfContractRunnerError::DeclarationMemberMismatch {
            expected_member: params.member,
            declared_member: params.declaration.member(),
        });
    }

    let mut profiles_verified = 0_usize;
    let mut samples_verified = 0_usize;

    for regression in &payload.persisted_regressions {
        verify_producer_sample(
            &deps.call_deps,
            &params.declaration,
            &regression.case_label,
            &regression.sample,
        )?;
        samples_verified = checked_increment_counter(samples_verified, 1_usize)?;
    }

    let cases_per_profile = usize::try_from(params.proptest_cases_per_profile)
        .map_err(|_| KdfContractRunnerError::SampleCounterOverflow)?;

    for &profile in params.declaration.accepted_domain_profiles() {
        let strategies = accepted_strategies_for_profile(&params.declaration, profile);
        if strategies.is_empty() {
            continue;
        }
        profiles_verified = checked_increment_counter(profiles_verified, 1_usize)?;
        if params.proptest_cases_per_profile == 0_u32 {
            continue;
        }
        let profile_strategy = Union::new(strategies).boxed();
        let config = Config {
            cases: params.proptest_cases_per_profile,
            failure_persistence: Some(Box::new(MapFailurePersistence::default())),
            ..Config::default()
        };
        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.deterministic_seed);
        let mut runner = TestRunner::new_with_rng(config, rng);
        let label = format!("proptest_producer_{}", profile.name());
        let run_outcome = runner.run(&profile_strategy, |sample| {
            verify_producer_sample(&deps.call_deps, &params.declaration, &label, &sample)
                .map_err(|err| TestCaseError::fail(err.to_string()))
        });
        match run_outcome {
            Ok(()) => {
                samples_verified = checked_increment_counter(samples_verified, cases_per_profile)?;
            }
            Err(TestError::Fail(_reason, shrunk_sample)) => {
                verify_producer_sample(
                    &deps.call_deps,
                    &params.declaration,
                    &label,
                    &shrunk_sample,
                )?;
            }
            Err(TestError::Abort(_reason)) => {
                return Err(KdfContractRunnerError::SampleCounterOverflow);
            }
        }
    }

    Ok(KdfProducerContractSuccessReturn {
        member: params.member,
        profiles_verified,
        samples_verified,
    })
}
