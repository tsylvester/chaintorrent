//! Exact-bound acceptance and just-outside-bound refusal helpers (`declared_context_bounds` and `S40` component-commitment exclusions) for [`super::run_signature_consumer_contract`] (`CR-03`, `S40`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureStagePlanParams, SignatureStagePlanParamsInputOverrides, SigningKeyFormDescriptor,
    SigningMaterialSlot, build_signature_byte_width_bounds, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params,
};
use crate::error::SignatureDisposition;
use crate::port::{SignatureSignInput, SignatureVerifyInput};

use super::interface::{
    SignatureCallDeps, SignatureCallInput, SignatureCallParams, SignatureCallPayload,
};
use super::interface_contract::{
    InternalContractCountReturn, InternalContractUnitReturn, SignatureConsumerRegressionCase,
    SignatureConsumerRegressionSample, SignatureContractCheckKind, SignatureContractRegressionCase,
    SignatureContractRunnerParams, ValidatedKeypairEntry, ValidatedKeypairMap,
};
use super::mock_shrinking::{
    ExpectedRefusalParams, PositiveSignEvalParams, PositiveVerifyEvalParams, contract_exec_key,
    evaluate_positive_sign_sample, evaluate_positive_verify_sample, lookup_keypair_entry,
    mint_persistent_from_entry, mint_single_use_from_entry, stage_plan_for_message,
    verify_expected_call_refusal,
};

const TESTED_CONTEXT_MIN_BYTES: usize = 8;
const TESTED_CONTEXT_MAX_BYTES: usize = 24;
const DEFAULT_BOUNDS_MESSAGE_PAYLOAD: &[u8] = b"declared-bounds-contract-transcript";
const BOUNDS_MESSAGE_FALLBACK_BYTE: u8 = 0x5B;

fn build_message_with_context_len(
    message_form: SignatureMessageFormDescriptor,
    context_len: usize,
) -> SignatureMessageProduct {
    let msg_bounds = message_form.message_byte_bounds();
    let message_bytes = if msg_bounds.contains(DEFAULT_BOUNDS_MESSAGE_PAYLOAD.len()) {
        DEFAULT_BOUNDS_MESSAGE_PAYLOAD.to_vec()
    } else {
        vec![BOUNDS_MESSAGE_FALLBACK_BYTE; msg_bounds.min_bytes()]
    };
    build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(message_form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(message_form.layer_role()),
                context_policy: Some(message_form.context_policy()),
                domain_context: Some(vec![0x43_u8; context_len]),
                replay_binding: None,
                message_bytes: Some(message_bytes),
            },
        )),
    })
}

pub(super) struct OutsideBoundsEvalParams<'a> {
    pub(super) deps: &'a SignatureCallDeps,
    pub(super) runner_params: &'a SignatureContractRunnerParams,
    pub(super) validated: &'a ValidatedKeypairMap,
    pub(super) plan_params: SignatureStagePlanParams,
    pub(super) signing_key_form: SigningKeyFormDescriptor,
    pub(super) use_single_use_custody: bool,
    pub(super) message: SignatureMessageProduct,
    pub(super) shrunk_regression: Option<SignatureContractRegressionCase>,
}

pub(super) async fn evaluate_outside_bounds_sign_case(
    eval: OutsideBoundsEvalParams<'_>,
) -> InternalContractUnitReturn {
    let entry = lookup_keypair_entry(eval.validated, eval.signing_key_form)?;
    let (signing_material, expected_su) = if eval.use_single_use_custody {
        let su_call = mint_single_use_from_entry(eval.signing_key_form, entry)?;
        let su_exp = mint_single_use_from_entry(eval.signing_key_form, entry)?;
        (SigningMaterialSlot::SingleUse(su_call), Some(su_exp))
    } else {
        let sk = mint_persistent_from_entry(eval.signing_key_form, entry)?;
        (SigningMaterialSlot::Persistent(sk), None)
    };

    let outcome = super::call_signature(
        eval.deps,
        SignatureCallParams {
            identifier: eval.runner_params.declaration.member_identifier(),
            plan_params: eval.plan_params,
        },
        SignatureCallPayload {
            idempotency_key: contract_exec_key(0x41),
            input: SignatureCallInput::Sign(SignatureSignInput {
                signing_material,
                message: eval.message,
            }),
        },
    )
    .await;

    verify_expected_call_refusal(
        outcome,
        ExpectedRefusalParams {
            check_kind: SignatureContractCheckKind::ConsumerOutsideDeclaredBounds,
            operation: SignatureOperationKind::Sign,
            expected_disposition: SignatureDisposition::ValueRefusal,
            expected_refusal_detail: None,
            expected_single_use: expected_su,
            shrunk_regression: eval.shrunk_regression,
        },
    )
}

pub(super) async fn evaluate_outside_bounds_verify_case(
    eval: OutsideBoundsEvalParams<'_>,
) -> InternalContractUnitReturn {
    let entry = lookup_keypair_entry(eval.validated, eval.signing_key_form)?;
    let unconstrained_sign_plan =
        stage_plan_for_message(eval.message.form_descriptor(), SignatureOperationKind::Sign);
    let valid_signature = evaluate_positive_sign_sample(PositiveSignEvalParams {
        deps: eval.deps,
        runner_params: eval.runner_params,
        validated: eval.validated,
        check_kind: SignatureContractCheckKind::ConsumerOutsideDeclaredBounds,
        plan_params: unconstrained_sign_plan,
        signing_key_form: eval.signing_key_form,
        use_single_use_custody: false,
        message: eval.message.clone(),
        shrunk_regression: eval.shrunk_regression.clone(),
    })
    .await?;

    let outcome = super::call_signature(
        eval.deps,
        SignatureCallParams {
            identifier: eval.runner_params.declaration.member_identifier(),
            plan_params: eval.plan_params,
        },
        SignatureCallPayload {
            idempotency_key: contract_exec_key(0x42),
            input: SignatureCallInput::Verify(SignatureVerifyInput {
                verifying_key: entry.fixture.verifying_key.clone(),
                message: eval.message,
                signature: valid_signature,
            }),
        },
    )
    .await;

    verify_expected_call_refusal(
        outcome,
        ExpectedRefusalParams {
            check_kind: SignatureContractCheckKind::ConsumerOutsideDeclaredBounds,
            operation: SignatureOperationKind::Verify,
            expected_disposition: SignatureDisposition::ValueRefusal,
            expected_refusal_detail: None,
            expected_single_use: None,
            shrunk_regression: eval.shrunk_regression,
        },
    )
}

fn pick_disjoint_commitment(entry: &ValidatedKeypairEntry) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    for candidate_byte in 1_u8..=250_u8 {
        let candidate = [candidate_byte; BYTES64_IDENTIFIER_BYTES];
        let clashes_outer = candidate == entry.signing_key_view.public_key_commitment;
        let clashes_comp = match entry.signing_key_view.composite_component_commitments {
            Some(comp) => {
                candidate == comp.mldsa_component_commitment
                    || candidate == comp.p384_component_commitment
            }
            None => false,
        };
        if !clashes_outer && !clashes_comp {
            return candidate;
        }
    }
    [0xFE_u8; BYTES64_IDENTIFIER_BYTES]
}

pub(super) async fn run_declared_bound_checks(
    deps: &SignatureCallDeps,
    runner_params: &SignatureContractRunnerParams,
    validated: &ValidatedKeypairMap,
) -> InternalContractCountReturn {
    let mut count: usize = 0;

    for &signing_key_form in runner_params.declaration.accepted_signing_key_forms() {
        let entry = lookup_keypair_entry(validated, signing_key_form)?;
        for &message_form in runner_params.declaration.accepted_message_forms() {
            if signing_key_form.material_kind()
                != message_form.layer_role().required_secret_material_kind()
            {
                continue;
            }

            match message_form.context_policy() {
                SignatureContextPolicy::RequiredNonEmpty => {
                    let sub_bounds = build_signature_byte_width_bounds(
                        SignatureByteWidthBoundsConstructorParamsOverrides {
                            min_bytes: Some(TESTED_CONTEXT_MIN_BYTES),
                            max_bytes: Some(TESTED_CONTEXT_MAX_BYTES),
                        },
                    );
                    let sign_sub_plan =
                        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                            operation: Some(SignatureOperationKind::Sign),
                            layer_role: Some(message_form.layer_role()),
                            context_policy: Some(message_form.context_policy()),
                            declared_context_bounds: Some(sub_bounds),
                            required_replay_mode: Some(message_form.required_replay_keying_mode()),
                            disallowed_component_commitments: None,
                        });
                    let verify_sub_plan =
                        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                            operation: Some(SignatureOperationKind::Verify),
                            layer_role: Some(message_form.layer_role()),
                            context_policy: Some(message_form.context_policy()),
                            declared_context_bounds: Some(sub_bounds),
                            required_replay_mode: Some(message_form.required_replay_keying_mode()),
                            disallowed_component_commitments: None,
                        });

                    for exact_len in [TESTED_CONTEXT_MIN_BYTES, TESTED_CONTEXT_MAX_BYTES] {
                        let exact_msg = build_message_with_context_len(message_form, exact_len);
                        let exact_sig = evaluate_positive_sign_sample(PositiveSignEvalParams {
                            deps,
                            runner_params,
                            validated,
                            check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
                            plan_params: sign_sub_plan.clone(),
                            signing_key_form,
                            use_single_use_custody: true,
                            message: exact_msg.clone(),
                            shrunk_regression: None,
                        })
                        .await?;
                        evaluate_positive_verify_sample(PositiveVerifyEvalParams {
                            deps,
                            runner_params,
                            validated,
                            check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
                            verify_plan_params: verify_sub_plan.clone(),
                            signing_key_form,
                            message: exact_msg,
                            precomputed_signature: Some(exact_sig),
                            shrunk_regression: None,
                        })
                        .await?;
                        count = count.saturating_add(2);
                    }

                    let below_len = TESTED_CONTEXT_MIN_BYTES.saturating_sub(1);
                    let above_len = TESTED_CONTEXT_MAX_BYTES.saturating_add(1);
                    for outside_len in [below_len, above_len] {
                        let outside_msg = build_message_with_context_len(message_form, outside_len);
                        let sign_reg = Some(SignatureContractRegressionCase::Consumer(
                            SignatureConsumerRegressionCase {
                                plan_params: sign_sub_plan.clone(),
                                sample: SignatureConsumerRegressionSample::OutsideBoundsSign {
                                    signing_key_form,
                                    use_single_use_custody: true,
                                    message: outside_msg.clone(),
                                },
                            },
                        ));
                        evaluate_outside_bounds_sign_case(OutsideBoundsEvalParams {
                            deps,
                            runner_params,
                            validated,
                            plan_params: sign_sub_plan.clone(),
                            signing_key_form,
                            use_single_use_custody: true,
                            message: outside_msg.clone(),
                            shrunk_regression: sign_reg,
                        })
                        .await?;
                        let verify_reg = Some(SignatureContractRegressionCase::Consumer(
                            SignatureConsumerRegressionCase {
                                plan_params: verify_sub_plan.clone(),
                                sample: SignatureConsumerRegressionSample::OutsideBoundsVerify {
                                    signing_key_form,
                                    message: outside_msg.clone(),
                                },
                            },
                        ));
                        evaluate_outside_bounds_verify_case(OutsideBoundsEvalParams {
                            deps,
                            runner_params,
                            validated,
                            plan_params: verify_sub_plan.clone(),
                            signing_key_form,
                            use_single_use_custody: false,
                            message: outside_msg,
                            shrunk_regression: verify_reg,
                        })
                        .await?;
                        count = count.saturating_add(2);
                    }
                }
                SignatureContextPolicy::EmptyExternalStandard => {
                    let empty_msg = build_message_with_context_len(message_form, 0);
                    let sign_plan =
                        stage_plan_for_message(message_form, SignatureOperationKind::Sign);
                    let verify_plan =
                        stage_plan_for_message(message_form, SignatureOperationKind::Verify);
                    let sig = evaluate_positive_sign_sample(PositiveSignEvalParams {
                        deps,
                        runner_params,
                        validated,
                        check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
                        plan_params: sign_plan,
                        signing_key_form,
                        use_single_use_custody: true,
                        message: empty_msg.clone(),
                        shrunk_regression: None,
                    })
                    .await?;
                    evaluate_positive_verify_sample(PositiveVerifyEvalParams {
                        deps,
                        runner_params,
                        validated,
                        check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
                        verify_plan_params: verify_plan,
                        signing_key_form,
                        message: empty_msg,
                        precomputed_signature: Some(sig),
                        shrunk_regression: None,
                    })
                    .await?;
                    count = count.saturating_add(2);
                }
            }

            let disjoint_set = BTreeSet::from([pick_disjoint_commitment(entry)]);
            let disjoint_sign_plan =
                build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Sign),
                    layer_role: Some(message_form.layer_role()),
                    context_policy: Some(message_form.context_policy()),
                    declared_context_bounds: Some(message_form.context_byte_bounds()),
                    required_replay_mode: Some(message_form.required_replay_keying_mode()),
                    disallowed_component_commitments: Some(disjoint_set.clone()),
                });
            let disjoint_verify_plan =
                build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Verify),
                    layer_role: Some(message_form.layer_role()),
                    context_policy: Some(message_form.context_policy()),
                    declared_context_bounds: Some(message_form.context_byte_bounds()),
                    required_replay_mode: Some(message_form.required_replay_keying_mode()),
                    disallowed_component_commitments: Some(disjoint_set),
                });
            let base_msg =
                build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                    form_descriptor: Some(message_form),
                    view: None,
                });
            let disjoint_sig = evaluate_positive_sign_sample(PositiveSignEvalParams {
                deps,
                runner_params,
                validated,
                check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
                plan_params: disjoint_sign_plan,
                signing_key_form,
                use_single_use_custody: true,
                message: base_msg.clone(),
                shrunk_regression: None,
            })
            .await?;
            evaluate_positive_verify_sample(PositiveVerifyEvalParams {
                deps,
                runner_params,
                validated,
                check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
                verify_plan_params: disjoint_verify_plan,
                signing_key_form,
                message: base_msg.clone(),
                precomputed_signature: Some(disjoint_sig),
                shrunk_regression: None,
            })
            .await?;
            count = count.saturating_add(2);

            let mut colliding_targets = vec![entry.signing_key_view.public_key_commitment];
            if let Some(comp) = entry.signing_key_view.composite_component_commitments {
                colliding_targets.push(comp.mldsa_component_commitment);
                colliding_targets.push(comp.p384_component_commitment);
            }
            for colliding in colliding_targets {
                let colliding_set = BTreeSet::from([colliding]);
                let collide_sign_plan =
                    build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Sign),
                        layer_role: Some(message_form.layer_role()),
                        context_policy: Some(message_form.context_policy()),
                        declared_context_bounds: Some(message_form.context_byte_bounds()),
                        required_replay_mode: Some(message_form.required_replay_keying_mode()),
                        disallowed_component_commitments: Some(colliding_set.clone()),
                    });
                let collide_verify_plan =
                    build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Verify),
                        layer_role: Some(message_form.layer_role()),
                        context_policy: Some(message_form.context_policy()),
                        declared_context_bounds: Some(message_form.context_byte_bounds()),
                        required_replay_mode: Some(message_form.required_replay_keying_mode()),
                        disallowed_component_commitments: Some(colliding_set),
                    });
                evaluate_outside_bounds_sign_case(OutsideBoundsEvalParams {
                    deps,
                    runner_params,
                    validated,
                    plan_params: collide_sign_plan,
                    signing_key_form,
                    use_single_use_custody: true,
                    message: base_msg.clone(),
                    shrunk_regression: None,
                })
                .await?;
                evaluate_outside_bounds_verify_case(OutsideBoundsEvalParams {
                    deps,
                    runner_params,
                    validated,
                    plan_params: collide_verify_plan,
                    signing_key_form,
                    use_single_use_custody: false,
                    message: base_msg.clone(),
                    shrunk_regression: None,
                })
                .await?;
                count = count.saturating_add(2);
            }
        }
    }

    Ok(count)
}
