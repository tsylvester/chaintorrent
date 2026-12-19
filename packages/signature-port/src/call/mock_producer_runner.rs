//! Reusable `test-support` producer contract runner [`run_signature_producer_contract`] (`CR-03`, `S40`, `X33`).

use crate::declaration::{
    DigitalSignatureProduct, SignatureMessageFormDescriptor, SignatureOperationKind,
    SignatureStagePlanParams, SigningKeyFormDescriptor, arb_signature_message_product_for_form,
};

use super::interface::SignatureCallDeps;
use super::interface_contract::{
    InternalContractUnitReturn, InternalDigitalSignatureContractReturn,
    InternalProducerContractBoxedReturn, SignatureContractCheckKind,
    SignatureContractRegressionCase, SignatureContractRunnerParams,
    SignatureProducerContractFuture, SignatureProducerContractPayload,
    SignatureProducerContractSuccessReturn, SignatureProducerRegressionCase,
    SignatureProducerRegressionSample, ValidatedKeypairMap,
};
use super::mock_shrinking::{
    PositiveSignEvalParams, PositiveVerifyEvalParams, attach_shrunk_regression, derive_case_seed,
    draw_seeded_value, evaluate_positive_sign_sample, evaluate_positive_verify_sample,
    next_shrunk_value, stage_plan_for_message, validate_runner_preconditions_and_fixtures,
};

const PHASE_PRODUCER_SIGN: u8 = 0x11;

struct ProducerSignSeededParams<'a> {
    deps: &'a SignatureCallDeps,
    runner_params: &'a SignatureContractRunnerParams,
    validated: &'a ValidatedKeypairMap,
    plan_params: SignatureStagePlanParams,
    signing_key_form: SigningKeyFormDescriptor,
    message_form: SignatureMessageFormDescriptor,
    use_single_use_custody: bool,
    case_seed: [u8; 32],
}

async fn run_seeded_producer_sign_case(
    seeded: ProducerSignSeededParams<'_>,
) -> InternalDigitalSignatureContractReturn {
    let msg_form = seeded.message_form;
    let Some(initial_message) = draw_seeded_value(seeded.case_seed, || {
        arb_signature_message_product_for_form(msg_form)
    }) else {
        return Ok(crate::declaration::build_digital_signature_product(
            crate::declaration::DigitalSignatureConstructorParamsOverrides::default(),
        ));
    };

    let initial_reg = SignatureProducerRegressionCase {
        plan_params: seeded.plan_params.clone(),
        sample: SignatureProducerRegressionSample::Sign {
            signing_key_form: seeded.signing_key_form,
            use_single_use_custody: seeded.use_single_use_custody,
            message: initial_message.clone(),
        },
    };
    let first_attempt = evaluate_positive_sign_sample(PositiveSignEvalParams {
        deps: seeded.deps,
        runner_params: seeded.runner_params,
        validated: seeded.validated,
        check_kind: SignatureContractCheckKind::ProducerSignOutputConformance,
        plan_params: seeded.plan_params.clone(),
        signing_key_form: seeded.signing_key_form,
        use_single_use_custody: seeded.use_single_use_custody,
        message: initial_message,
        shrunk_regression: None,
    })
    .await;

    let Err(mut best_violation) = first_attempt else {
        return first_attempt;
    };
    let mut best_reg = initial_reg;
    let mut history: Vec<bool> = Vec::new();
    while let Some(candidate_msg) = next_shrunk_value(seeded.case_seed, &history, || {
        arb_signature_message_product_for_form(msg_form)
    }) {
        let candidate_reg = SignatureProducerRegressionCase {
            plan_params: seeded.plan_params.clone(),
            sample: SignatureProducerRegressionSample::Sign {
                signing_key_form: seeded.signing_key_form,
                use_single_use_custody: seeded.use_single_use_custody,
                message: candidate_msg.clone(),
            },
        };
        let attempt = evaluate_positive_sign_sample(PositiveSignEvalParams {
            deps: seeded.deps,
            runner_params: seeded.runner_params,
            validated: seeded.validated,
            check_kind: SignatureContractCheckKind::ProducerSignOutputConformance,
            plan_params: seeded.plan_params.clone(),
            signing_key_form: seeded.signing_key_form,
            use_single_use_custody: seeded.use_single_use_custody,
            message: candidate_msg,
            shrunk_regression: None,
        })
        .await;
        match attempt {
            Err(shrunk_violation) => {
                best_reg = candidate_reg;
                best_violation = shrunk_violation;
                history.push(true);
            }
            Ok(_) => {
                history.push(false);
            }
        }
    }

    Err(attach_shrunk_regression(
        best_violation,
        SignatureContractRegressionCase::Producer(best_reg),
    ))
}

struct ProducerVerifySeededParams<'a> {
    deps: &'a SignatureCallDeps,
    runner_params: &'a SignatureContractRunnerParams,
    validated: &'a ValidatedKeypairMap,
    verify_plan_params: SignatureStagePlanParams,
    signing_key_form: SigningKeyFormDescriptor,
    message_form: SignatureMessageFormDescriptor,
    precomputed_signature: Option<DigitalSignatureProduct>,
    case_seed: [u8; 32],
}

async fn run_seeded_producer_verify_case(
    seeded: ProducerVerifySeededParams<'_>,
) -> InternalContractUnitReturn {
    let msg_form = seeded.message_form;
    let Some(initial_message) = draw_seeded_value(seeded.case_seed, || {
        arb_signature_message_product_for_form(msg_form)
    }) else {
        return Ok(());
    };

    let initial_reg = SignatureProducerRegressionCase {
        plan_params: seeded.verify_plan_params.clone(),
        sample: SignatureProducerRegressionSample::Verify {
            signing_key_form: seeded.signing_key_form,
            message: initial_message.clone(),
        },
    };
    let first_attempt = evaluate_positive_verify_sample(PositiveVerifyEvalParams {
        deps: seeded.deps,
        runner_params: seeded.runner_params,
        validated: seeded.validated,
        check_kind: SignatureContractCheckKind::ProducerVerifyReceiptConformance,
        verify_plan_params: seeded.verify_plan_params.clone(),
        signing_key_form: seeded.signing_key_form,
        message: initial_message,
        precomputed_signature: seeded.precomputed_signature,
        shrunk_regression: None,
    })
    .await;

    let Err(mut best_violation) = first_attempt else {
        return Ok(());
    };
    let mut best_reg = initial_reg;
    let mut history: Vec<bool> = Vec::new();
    while let Some(candidate_msg) = next_shrunk_value(seeded.case_seed, &history, || {
        arb_signature_message_product_for_form(msg_form)
    }) {
        let candidate_reg = SignatureProducerRegressionCase {
            plan_params: seeded.verify_plan_params.clone(),
            sample: SignatureProducerRegressionSample::Verify {
                signing_key_form: seeded.signing_key_form,
                message: candidate_msg.clone(),
            },
        };
        let attempt = evaluate_positive_verify_sample(PositiveVerifyEvalParams {
            deps: seeded.deps,
            runner_params: seeded.runner_params,
            validated: seeded.validated,
            check_kind: SignatureContractCheckKind::ProducerVerifyReceiptConformance,
            verify_plan_params: seeded.verify_plan_params.clone(),
            signing_key_form: seeded.signing_key_form,
            message: candidate_msg,
            precomputed_signature: None,
            shrunk_regression: None,
        })
        .await;
        match attempt {
            Err(shrunk_violation) => {
                best_reg = candidate_reg;
                best_violation = shrunk_violation;
                history.push(true);
            }
            Ok(()) => {
                history.push(false);
            }
        }
    }

    Err(attach_shrunk_regression(
        best_violation,
        SignatureContractRegressionCase::Producer(best_reg),
    ))
}

async fn run_producer_contract_inner(
    deps: &SignatureCallDeps,
    params: SignatureContractRunnerParams,
    payload: SignatureProducerContractPayload,
) -> InternalProducerContractBoxedReturn {
    let validated =
        validate_runner_preconditions_and_fixtures(deps, &params, &payload.keypair_fixtures)?;

    let mut replayed_regressions: usize = 0;
    let mut verified_sign_outputs: usize = 0;
    let mut verified_verification_receipts: usize = 0;

    for reg_case in &payload.regression_cases {
        let attached = Some(SignatureContractRegressionCase::Producer(reg_case.clone()));
        match &reg_case.sample {
            SignatureProducerRegressionSample::Sign {
                signing_key_form,
                use_single_use_custody,
                message,
            } => {
                let _sig = evaluate_positive_sign_sample(PositiveSignEvalParams {
                    deps,
                    runner_params: &params,
                    validated: &validated,
                    check_kind: SignatureContractCheckKind::ProducerSignOutputConformance,
                    plan_params: reg_case.plan_params.clone(),
                    signing_key_form: *signing_key_form,
                    use_single_use_custody: *use_single_use_custody,
                    message: message.clone(),
                    shrunk_regression: attached,
                })
                .await?;
                verified_sign_outputs = verified_sign_outputs.saturating_add(1);
            }
            SignatureProducerRegressionSample::Verify {
                signing_key_form,
                message,
            } => {
                evaluate_positive_verify_sample(PositiveVerifyEvalParams {
                    deps,
                    runner_params: &params,
                    validated: &validated,
                    check_kind: SignatureContractCheckKind::ProducerVerifyReceiptConformance,
                    verify_plan_params: reg_case.plan_params.clone(),
                    signing_key_form: *signing_key_form,
                    message: message.clone(),
                    precomputed_signature: None,
                    shrunk_regression: attached,
                })
                .await?;
                verified_verification_receipts = verified_verification_receipts.saturating_add(1);
            }
        }
        replayed_regressions = replayed_regressions.saturating_add(1);
    }

    for &signing_key_form in params.declaration.accepted_signing_key_forms() {
        for &message_form in params.declaration.accepted_message_forms() {
            if signing_key_form.material_kind()
                != message_form.layer_role().required_secret_material_kind()
            {
                continue;
            }
            let sign_plan = stage_plan_for_message(message_form, SignatureOperationKind::Sign);
            let verify_plan = stage_plan_for_message(message_form, SignatureOperationKind::Verify);
            let form_tag = signing_key_form
                .wire_code()
                .wrapping_mul(17)
                .wrapping_add(message_form.wire_code());

            for case_idx in 0..params.proptest_cases_per_form {
                let persistent_seed = derive_case_seed(
                    params.deterministic_seed,
                    PHASE_PRODUCER_SIGN,
                    form_tag,
                    0_u8,
                    case_idx,
                );
                let emitted_sig = run_seeded_producer_sign_case(ProducerSignSeededParams {
                    deps,
                    runner_params: &params,
                    validated: &validated,
                    plan_params: sign_plan.clone(),
                    signing_key_form,
                    message_form,
                    use_single_use_custody: false,
                    case_seed: persistent_seed,
                })
                .await?;
                verified_sign_outputs = verified_sign_outputs.saturating_add(1);

                let single_use_seed = derive_case_seed(
                    params.deterministic_seed,
                    PHASE_PRODUCER_SIGN,
                    form_tag,
                    1_u8,
                    case_idx,
                );
                let _single_use_sig = run_seeded_producer_sign_case(ProducerSignSeededParams {
                    deps,
                    runner_params: &params,
                    validated: &validated,
                    plan_params: sign_plan.clone(),
                    signing_key_form,
                    message_form,
                    use_single_use_custody: true,
                    case_seed: single_use_seed,
                })
                .await?;
                verified_sign_outputs = verified_sign_outputs.saturating_add(1);

                run_seeded_producer_verify_case(ProducerVerifySeededParams {
                    deps,
                    runner_params: &params,
                    validated: &validated,
                    verify_plan_params: verify_plan.clone(),
                    signing_key_form,
                    message_form,
                    precomputed_signature: Some(emitted_sig),
                    case_seed: persistent_seed,
                })
                .await?;
                verified_verification_receipts = verified_verification_receipts.saturating_add(1);
            }
        }
    }

    Ok(SignatureProducerContractSuccessReturn {
        member_identifier: params.declaration.member_identifier(),
        replayed_regressions,
        verified_sign_outputs,
        verified_verification_receipts,
    })
}

/// Reusable `test-support` producer contract test runner verifying receipt conformance and output form inheritance across persisted regressions and seeded `proptest` samples (`CR-03`).
pub fn run_signature_producer_contract<'a>(
    deps: &'a SignatureCallDeps,
    params: SignatureContractRunnerParams,
    payload: SignatureProducerContractPayload,
) -> SignatureProducerContractFuture<'a> {
    Box::pin(async move {
        run_producer_contract_inner(deps, params, payload)
            .await
            .map_err(|boxed| *boxed)
    })
}
