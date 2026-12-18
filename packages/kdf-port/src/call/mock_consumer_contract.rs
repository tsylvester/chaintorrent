//! Reusable four-slot consumer-contract runner `run_kdf_consumer_contract` verifying accepted forms and related tuples, unaccepted closed descriptor/envelope refusals, exact-bound and outside-bound refusals, and malformed-encoding `ValueRefusal` with single-use input recovery.

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::capsule_and_key_forms::CapsuleProductReceiptParams;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::piece_geometry::DecodeGroupIndexReceiptParams;

use crate::acceptance::{KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf};
use crate::declaration::KdfMemberDeclaration;
use crate::error::KdfDisposition;
use crate::port::{KdfContextInput, KdfOutput};

use super::call_kdf;
use super::interface::{
    InternalUnitRunnerReturn, KdfCallDeps, KdfCallParams, KdfConsumerContractCheck,
    KdfConsumerContractDeps, KdfConsumerContractParams, KdfConsumerContractPayload,
    KdfConsumerContractReturn, KdfConsumerContractSuccessReturn, KdfContractCheck,
    KdfContractEnvelopeSample, KdfContractFreshSample, KdfContractInvocationSample,
    KdfContractRegressionCase, KdfContractRunnerError, KdfInvocationSampleStrategy,
};
use super::mock_malformed::{
    boundary_samples_for_declaration, unaccepted_variant_samples_for_declaration,
};
use super::mock_malformed_products::{
    is_bound_refusal, key_sample_is_seeded_malformed, malformed_product_strategy_for_declaration,
    optional_key_sample_is_seeded_malformed,
};
use super::mock_proptest::arb_accepted_kdf_invocation_for_declaration;
use super::mock_samples::{checked_increment_counter, reconstruct_consumer_payload};

fn make_consumer_regression_box(
    case_label: &str,
    sample: &KdfContractInvocationSample,
) -> Box<KdfContractRegressionCase> {
    Box::new(KdfContractRegressionCase {
        case_label: case_label.to_owned(),
        sample: sample.clone(),
    })
}

fn consume_accepted_output(output: KdfOutput) {
    match output {
        KdfOutput::MultiUseSecret(_)
        | KdfOutput::MultiUsePieceGroupKey(_)
        | KdfOutput::MultiUseEncapsulatedKey(_) => {}
        KdfOutput::SingleUseSecret(wrapper) => {
            let _ = wrapper.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            });
        }
        KdfOutput::SingleUsePieceGroupKey(product) => {
            let _ = product.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            });
        }
        KdfOutput::SingleUseEncapsulatedKey(product) => {
            let _ = product.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            });
        }
    }
}

fn verify_consumer_accepted_sample(
    call_deps: &KdfCallDeps,
    declaration: &KdfMemberDeclaration,
    check: KdfConsumerContractCheck,
    case_label: &str,
    sample: &KdfContractInvocationSample,
) -> InternalUnitRunnerReturn {
    let KdfContractEnvelopeSample::Fresh(fresh) = &sample.envelope else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_consumer_regression_box(case_label, sample),
        });
    };
    if key_sample_is_seeded_malformed(&fresh.primary_key)
        || optional_key_sample_is_seeded_malformed(fresh.secondary_key.as_ref())
    {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_consumer_regression_box(case_label, sample),
        });
    }
    let Some(payload) = reconstruct_consumer_payload(sample) else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_consumer_regression_box(case_label, sample),
        });
    };
    let Some(slot_forms) = payload.slot_forms() else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_consumer_regression_box(case_label, sample),
        });
    };
    accept_kdf(
        &KdfAcceptanceDeps,
        KdfAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: sample.plan_params.clone(),
            suite_posture: None,
        },
        KdfAcceptancePayload { slot_forms },
    )
    .map_err(|refusal| KdfContractRunnerError::AcceptanceFoldMismatch { refusal })?;

    match call_kdf(
        call_deps,
        KdfCallParams {
            identifier: declaration.member(),
            plan_params: sample.plan_params.clone(),
        },
        payload,
    ) {
        Ok(output) => {
            consume_accepted_output(output);
            Ok(())
        }
        Err(call_error) => Err(KdfContractRunnerError::UnexpectedCallRefusal {
            check: KdfContractCheck::Consumer(check),
            call_error: Box::new(call_error),
            minimized_regression: make_consumer_regression_box(case_label, sample),
        }),
    }
}

fn verify_consumer_refusal_sample(
    call_deps: &KdfCallDeps,
    declaration: &KdfMemberDeclaration,
    check: KdfConsumerContractCheck,
    case_label: &str,
    sample: &KdfContractInvocationSample,
) -> InternalUnitRunnerReturn {
    let Some(payload) = reconstruct_consumer_payload(sample) else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_consumer_regression_box(case_label, sample),
        });
    };
    let Some(reference_payload) = reconstruct_consumer_payload(sample) else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_consumer_regression_box(case_label, sample),
        });
    };
    let expected_unconsumed = reference_payload.into_unconsumed_inputs();

    match call_kdf(
        call_deps,
        KdfCallParams {
            identifier: declaration.member(),
            plan_params: sample.plan_params.clone(),
        },
        payload,
    ) {
        Ok(output) => {
            let unexpected_output_form = output.form_descriptor();
            consume_accepted_output(output);
            Err(
                KdfContractRunnerError::UnacceptedOrMalformedInputSucceeded {
                    check,
                    unexpected_output_form,
                    minimized_regression: make_consumer_regression_box(case_label, sample),
                },
            )
        }
        Err(call_error) => {
            if call_error.disposition() != KdfDisposition::ValueRefusal {
                return Err(KdfContractRunnerError::WrongRefusalDisposition {
                    check,
                    call_error: Box::new(call_error),
                    minimized_regression: make_consumer_regression_box(case_label, sample),
                });
            }
            let recovered = call_error.into_unconsumed_inputs();
            let expected_count = expected_unconsumed.count();
            let recovered_count = recovered.count();
            if recovered_count != expected_count || recovered != expected_unconsumed {
                return Err(KdfContractRunnerError::SingleUseInputRecoveryMismatch {
                    check,
                    expected_count,
                    recovered_count,
                    minimized_regression: make_consumer_regression_box(case_label, sample),
                });
            }
            Ok(())
        }
    }
}

fn context_has_malformed_product(context: &KdfContextInput) -> bool {
    match context {
        KdfContextInput::BoundedPublicTranscript(_)
        | KdfContextInput::PairwiseSessionTranscript(_) => false,
        KdfContextInput::DeploymentPieceGroup(ctx) => {
            ctx.deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .is_err()
                || ctx
                    .group_index
                    .decode_receipt(DecodeGroupIndexReceiptParams {
                        accepted_form: ctx.group_index.form(),
                    })
                    .is_err()
        }
        KdfContextInput::SidecarParameterSetGroup(ctx) => {
            ctx.deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .is_err()
                || ctx
                    .parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ctx.parameter_set_digest.form_descriptor(),
                    })
                    .is_err()
                || ctx
                    .group_index
                    .decode_receipt(DecodeGroupIndexReceiptParams {
                        accepted_form: ctx.group_index.form(),
                    })
                    .is_err()
        }
        KdfContextInput::DualKemCapsuleTranscript(ctx) => {
            ctx.deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .is_err()
                || ctx
                    .parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ctx.parameter_set_digest.form_descriptor(),
                    })
                    .is_err()
                || ctx
                    .group_index
                    .decode_receipt(DecodeGroupIndexReceiptParams {
                        accepted_form: ctx.group_index.form(),
                    })
                    .is_err()
                || ctx
                    .capsule
                    .decode_receipt(CapsuleProductReceiptParams {
                        accepted_form: ctx.capsule.form_descriptor(),
                    })
                    .is_err()
        }
    }
}

fn fresh_has_malformed_encoding(fresh: &KdfContractFreshSample) -> bool {
    key_sample_is_seeded_malformed(&fresh.primary_key)
        || optional_key_sample_is_seeded_malformed(fresh.secondary_key.as_ref())
        || context_has_malformed_product(&fresh.derivation_context)
}

fn fresh_has_outside_bound_transcript(
    declaration: &KdfMemberDeclaration,
    fresh: &KdfContractFreshSample,
) -> bool {
    match &fresh.derivation_context {
        KdfContextInput::BoundedPublicTranscript(ctx) => {
            ctx.transcript_bytes.len() > declaration.max_context_bytes()
        }
        KdfContextInput::PairwiseSessionTranscript(ctx) => {
            ctx.transcript_bytes.is_empty()
                || ctx.transcript_bytes.len() > declaration.max_context_bytes()
        }
        KdfContextInput::DeploymentPieceGroup(_)
        | KdfContextInput::SidecarParameterSetGroup(_)
        | KdfContextInput::DualKemCapsuleTranscript(_) => false,
    }
}

struct ConsumerCounters {
    accepted_combinations_verified: usize,
    unaccepted_variants_refused: usize,
    boundary_cases_verified: usize,
    malformed_cases_refused: usize,
}

fn replay_persisted_consumer_regression(
    call_deps: &KdfCallDeps,
    declaration: &KdfMemberDeclaration,
    regression: &KdfContractRegressionCase,
    counters: &mut ConsumerCounters,
) -> InternalUnitRunnerReturn {
    let label = regression.case_label.as_str();
    let sample = &regression.sample;

    for check in KdfConsumerContractCheck::ALL {
        if label.starts_with(check.name()) {
            match check {
                KdfConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed => {
                    verify_consumer_accepted_sample(call_deps, declaration, check, label, sample)?;
                    counters.accepted_combinations_verified = checked_increment_counter(
                        counters.accepted_combinations_verified,
                        1_usize,
                    )?;
                }
                KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused => {
                    verify_consumer_refusal_sample(call_deps, declaration, check, label, sample)?;
                    counters.unaccepted_variants_refused =
                        checked_increment_counter(counters.unaccepted_variants_refused, 1_usize)?;
                }
                KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal => {
                    verify_consumer_refusal_sample(call_deps, declaration, check, label, sample)?;
                    counters.boundary_cases_verified =
                        checked_increment_counter(counters.boundary_cases_verified, 1_usize)?;
                }
                KdfConsumerContractCheck::MalformedEncodingValueRefusalAndSingleUseRecovery => {
                    verify_consumer_refusal_sample(call_deps, declaration, check, label, sample)?;
                    counters.malformed_cases_refused =
                        checked_increment_counter(counters.malformed_cases_refused, 1_usize)?;
                }
            }
            return Ok(());
        }
    }

    let Some(probe_payload) = reconstruct_consumer_payload(sample) else {
        return Err(KdfContractRunnerError::InvalidRegressionSample {
            minimized_regression: make_consumer_regression_box(label, sample),
        });
    };
    let record_refusal =
        |check: KdfConsumerContractCheck, counter: &mut usize| -> InternalUnitRunnerReturn {
            verify_consumer_refusal_sample(call_deps, declaration, check, label, sample)?;
            *counter = checked_increment_counter(*counter, 1_usize)?;
            Ok(())
        };
    match &sample.envelope {
        KdfContractEnvelopeSample::ResumeByKey => record_refusal(
            KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
            &mut counters.unaccepted_variants_refused,
        )?,
        KdfContractEnvelopeSample::Fresh(fresh) => {
            if fresh_has_malformed_encoding(fresh) {
                record_refusal(
                    KdfConsumerContractCheck::MalformedEncodingValueRefusalAndSingleUseRecovery,
                    &mut counters.malformed_cases_refused,
                )?;
            } else if let Some(slot_forms) = probe_payload.slot_forms() {
                match accept_kdf(
                    &KdfAcceptanceDeps,
                    KdfAcceptanceParams {
                        declaration: declaration.clone(),
                        plan_params: sample.plan_params.clone(),
                        suite_posture: None,
                    },
                    KdfAcceptancePayload { slot_forms },
                ) {
                    Err(ref refusal) if is_bound_refusal(refusal) => record_refusal(
                        KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal,
                        &mut counters.boundary_cases_verified,
                    )?,
                    Err(_) => record_refusal(
                        KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
                        &mut counters.unaccepted_variants_refused,
                    )?,
                    Ok(_) if fresh_has_outside_bound_transcript(declaration, fresh) => {
                        record_refusal(
                            KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal,
                            &mut counters.boundary_cases_verified,
                        )?;
                    }
                    Ok(_) => {
                        verify_consumer_accepted_sample(
                            call_deps,
                            declaration,
                            KdfConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed,
                            label,
                            sample,
                        )?;
                        counters.accepted_combinations_verified = checked_increment_counter(
                            counters.accepted_combinations_verified,
                            1_usize,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn run_seeded_consumer_pass(
    call_deps: &KdfCallDeps,
    params: &KdfConsumerContractParams,
    strategy: KdfInvocationSampleStrategy,
    check: KdfConsumerContractCheck,
    expect_accepted: bool,
) -> InternalUnitRunnerReturn {
    if params.proptest_cases_per_check == 0_u32 {
        return Ok(());
    }
    let label = format!("{}:proptest", check.name());
    let config = Config {
        cases: params.proptest_cases_per_check,
        failure_persistence: Some(Box::new(MapFailurePersistence::default())),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.deterministic_seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let run_res = runner.run(&strategy, |sample| {
        let outcome = if expect_accepted {
            verify_consumer_accepted_sample(call_deps, &params.declaration, check, &label, &sample)
        } else {
            verify_consumer_refusal_sample(call_deps, &params.declaration, check, &label, &sample)
        };
        outcome.map_err(|err| TestCaseError::fail(err.to_string()))
    });
    match run_res {
        Ok(()) => Ok(()),
        Err(TestError::Fail(_reason, shrunk)) => {
            if expect_accepted {
                verify_consumer_accepted_sample(
                    call_deps,
                    &params.declaration,
                    check,
                    &label,
                    &shrunk,
                )
            } else {
                verify_consumer_refusal_sample(
                    call_deps,
                    &params.declaration,
                    check,
                    &label,
                    &shrunk,
                )
            }
        }
        Err(TestError::Abort(_reason)) => Err(KdfContractRunnerError::SampleCounterOverflow),
    }
}

/// Executes persisted regression replay and multi-sample seeded `proptest` consumer-contract verification across all four consumer checks for `params.declaration`.
pub fn run_kdf_consumer_contract(
    deps: &KdfConsumerContractDeps,
    params: KdfConsumerContractParams,
    payload: KdfConsumerContractPayload,
) -> KdfConsumerContractReturn {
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

    let mut counters = ConsumerCounters {
        accepted_combinations_verified: 0_usize,
        unaccepted_variants_refused: 0_usize,
        boundary_cases_verified: 0_usize,
        malformed_cases_refused: 0_usize,
    };

    for regression in &payload.persisted_regressions {
        replay_persisted_consumer_regression(
            &deps.call_deps,
            &params.declaration,
            regression,
            &mut counters,
        )?;
    }

    let cases_per_check = usize::try_from(params.proptest_cases_per_check)
        .map_err(|_| KdfContractRunnerError::SampleCounterOverflow)?;

    if params.proptest_cases_per_check > 0_u32 {
        run_seeded_consumer_pass(
            &deps.call_deps,
            &params,
            arb_accepted_kdf_invocation_for_declaration(params.declaration.clone()),
            KdfConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed,
            true,
        )?;
        counters.accepted_combinations_verified =
            checked_increment_counter(counters.accepted_combinations_verified, cases_per_check)?;
    }

    let unaccepted_label = format!(
        "{}:deterministic",
        KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused.name()
    );
    for sample in unaccepted_variant_samples_for_declaration(&params.declaration) {
        verify_consumer_refusal_sample(
            &deps.call_deps,
            &params.declaration,
            KdfConsumerContractCheck::UnacceptedDescriptorAndEnvelopeVariantsRefused,
            &unaccepted_label,
            &sample,
        )?;
        counters.unaccepted_variants_refused =
            checked_increment_counter(counters.unaccepted_variants_refused, 1_usize)?;
    }

    let boundary_suite = boundary_samples_for_declaration(&params.declaration);
    let boundary_accept_label = format!(
        "{}:exact_bound",
        KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal.name()
    );
    for sample in boundary_suite.exact_bound_accepted {
        verify_consumer_accepted_sample(
            &deps.call_deps,
            &params.declaration,
            KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal,
            &boundary_accept_label,
            &sample,
        )?;
        counters.boundary_cases_verified =
            checked_increment_counter(counters.boundary_cases_verified, 1_usize)?;
    }
    let boundary_refuse_label = format!(
        "{}:outside_bound",
        KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal.name()
    );
    for sample in boundary_suite.outside_bound_refused {
        verify_consumer_refusal_sample(
            &deps.call_deps,
            &params.declaration,
            KdfConsumerContractCheck::ExactBoundaryAcceptanceAndOutsideBoundRefusal,
            &boundary_refuse_label,
            &sample,
        )?;
        counters.boundary_cases_verified =
            checked_increment_counter(counters.boundary_cases_verified, 1_usize)?;
    }

    if params.proptest_cases_per_check > 0_u32 {
        run_seeded_consumer_pass(
            &deps.call_deps,
            &params,
            malformed_product_strategy_for_declaration(&params.declaration),
            KdfConsumerContractCheck::MalformedEncodingValueRefusalAndSingleUseRecovery,
            false,
        )?;
        counters.malformed_cases_refused =
            checked_increment_counter(counters.malformed_cases_refused, cases_per_check)?;
    }

    Ok(KdfConsumerContractSuccessReturn {
        member: params.member,
        accepted_combinations_verified: counters.accepted_combinations_verified,
        unaccepted_variants_refused: counters.unaccepted_variants_refused,
        boundary_cases_verified: counters.boundary_cases_verified,
        malformed_cases_refused: counters.malformed_cases_refused,
    })
}
