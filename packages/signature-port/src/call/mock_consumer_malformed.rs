//! Malformed-encoding `proptest` shrinking and tampered/invalid-value `ValueRefusal` checks for [`super::run_signature_consumer_contract`] (`CR-03`, `S40`, `X33`).

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    CompositeComponentKeyCommitments, DigitalSignatureConstructorParams, DigitalSignatureProduct,
    DigitalSignatureReceiptParams, SignatureKeyUsageIsolation, SignatureMessageConstructorParams,
    SignatureMessageConstructorParamsOverrides, SignatureMessageProduct,
    SignatureMessageReceiptParams, SignatureOperationKind, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyProduct, VerifyingKeyViewOverrides,
    arb_malformed_digital_signature_product, arb_malformed_signature_message_product,
    arb_malformed_signing_key_product, arb_malformed_single_use_signing_material,
    arb_malformed_verifying_key_product, build_signature_message_product,
    build_verifying_key_product, build_verifying_key_view,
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
    ExpectedRefusalParams, PositiveSignEvalParams, attach_shrunk_regression, contract_exec_key,
    derive_case_seed, draw_seeded_value, evaluate_positive_sign_sample, lookup_keypair_entry,
    mint_persistent_from_entry, mint_single_use_from_entry, next_shrunk_value,
    stage_plan_for_message, verify_expected_call_refusal,
};

const PHASE_CONSUMER_MALFORMED: u8 = 0x51;

pub(super) struct MalformedEvalContext<'a> {
    pub(super) deps: &'a SignatureCallDeps,
    pub(super) runner_params: &'a SignatureContractRunnerParams,
    pub(super) validated: &'a ValidatedKeypairMap,
}

pub(super) async fn evaluate_malformed_consumer_case(
    ctx: &MalformedEvalContext<'_>,
    reg_case: &SignatureConsumerRegressionCase,
    attach_regression: bool,
) -> InternalContractUnitReturn {
    let check_kind = SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues;
    let member_id = ctx.runner_params.declaration.member_identifier();
    let shrunk_regression = if attach_regression {
        Some(SignatureContractRegressionCase::Consumer(reg_case.clone()))
    } else {
        None
    };

    match &reg_case.sample {
        SignatureConsumerRegressionSample::MalformedSigningKey { product, message } => {
            let outcome = super::call_signature(
                ctx.deps,
                SignatureCallParams {
                    identifier: member_id,
                    plan_params: reg_case.plan_params.clone(),
                },
                SignatureCallPayload {
                    idempotency_key: contract_exec_key(0x52),
                    input: SignatureCallInput::Sign(SignatureSignInput {
                        signing_material: SigningMaterialSlot::Persistent(product.clone()),
                        message: message.clone(),
                    }),
                },
            )
            .await;
            verify_expected_call_refusal(
                outcome,
                ExpectedRefusalParams {
                    check_kind,
                    operation: SignatureOperationKind::Sign,
                    expected_disposition: SignatureDisposition::ValueRefusal,
                    expected_refusal_detail: None,
                    expected_single_use: None,
                    shrunk_regression,
                },
            )
        }
        SignatureConsumerRegressionSample::MalformedMessageOnSign {
            signing_key_form,
            use_single_use_custody,
            message,
        } => {
            let entry = lookup_keypair_entry(ctx.validated, *signing_key_form)?;
            let (signing_material, expected_su) = if *use_single_use_custody {
                let su_call = mint_single_use_from_entry(*signing_key_form, entry)?;
                let su_exp = mint_single_use_from_entry(*signing_key_form, entry)?;
                (SigningMaterialSlot::SingleUse(su_call), Some(su_exp))
            } else {
                let sk = mint_persistent_from_entry(*signing_key_form, entry)?;
                (SigningMaterialSlot::Persistent(sk), None)
            };
            let outcome = super::call_signature(
                ctx.deps,
                SignatureCallParams {
                    identifier: member_id,
                    plan_params: reg_case.plan_params.clone(),
                },
                SignatureCallPayload {
                    idempotency_key: contract_exec_key(0x53),
                    input: SignatureCallInput::Sign(SignatureSignInput {
                        signing_material,
                        message: message.clone(),
                    }),
                },
            )
            .await;
            verify_expected_call_refusal(
                outcome,
                ExpectedRefusalParams {
                    check_kind,
                    operation: SignatureOperationKind::Sign,
                    expected_disposition: SignatureDisposition::ValueRefusal,
                    expected_refusal_detail: None,
                    expected_single_use: expected_su,
                    shrunk_regression,
                },
            )
        }
        SignatureConsumerRegressionSample::MalformedVerifyingKey {
            product,
            message,
            signature,
        } => {
            let outcome = super::call_signature(
                ctx.deps,
                SignatureCallParams {
                    identifier: member_id,
                    plan_params: reg_case.plan_params.clone(),
                },
                SignatureCallPayload {
                    idempotency_key: contract_exec_key(0x54),
                    input: SignatureCallInput::Verify(SignatureVerifyInput {
                        verifying_key: product.clone(),
                        message: message.clone(),
                        signature: signature.clone(),
                    }),
                },
            )
            .await;
            verify_expected_call_refusal(
                outcome,
                ExpectedRefusalParams {
                    check_kind,
                    operation: SignatureOperationKind::Verify,
                    expected_disposition: SignatureDisposition::ValueRefusal,
                    expected_refusal_detail: None,
                    expected_single_use: None,
                    shrunk_regression,
                },
            )
        }
        SignatureConsumerRegressionSample::MalformedMessageOnVerify {
            signing_key_form,
            message,
            signature,
        }
        | SignatureConsumerRegressionSample::MalformedOrInvalidSignature {
            signing_key_form,
            message,
            signature,
        } => {
            let entry = lookup_keypair_entry(ctx.validated, *signing_key_form)?;
            let outcome = super::call_signature(
                ctx.deps,
                SignatureCallParams {
                    identifier: member_id,
                    plan_params: reg_case.plan_params.clone(),
                },
                SignatureCallPayload {
                    idempotency_key: contract_exec_key(0x55),
                    input: SignatureCallInput::Verify(SignatureVerifyInput {
                        verifying_key: entry.fixture.verifying_key.clone(),
                        message: message.clone(),
                        signature: signature.clone(),
                    }),
                },
            )
            .await;
            verify_expected_call_refusal(
                outcome,
                ExpectedRefusalParams {
                    check_kind,
                    operation: SignatureOperationKind::Verify,
                    expected_disposition: SignatureDisposition::ValueRefusal,
                    expected_refusal_detail: None,
                    expected_single_use: None,
                    shrunk_regression,
                },
            )
        }
        SignatureConsumerRegressionSample::AcceptedSign { .. }
        | SignatureConsumerRegressionSample::AcceptedVerify { .. }
        | SignatureConsumerRegressionSample::OutsideBoundsSign { .. }
        | SignatureConsumerRegressionSample::OutsideBoundsVerify { .. } => Ok(()),
    }
}

async fn run_seeded_malformed_case<T: std::fmt::Debug>(
    ctx: &MalformedEvalContext<'_>,
    case_seed: [u8; 32],
    make_strategy: impl Fn() -> proptest::prelude::BoxedStrategy<T>,
    make_regression: impl Fn(T) -> SignatureConsumerRegressionCase,
) -> InternalContractUnitReturn {
    let Some(initial_item) = draw_seeded_value(case_seed, &make_strategy) else {
        return Ok(());
    };
    let initial_reg = make_regression(initial_item);
    let first_attempt = evaluate_malformed_consumer_case(ctx, &initial_reg, false).await;
    let Err(mut best_violation) = first_attempt else {
        return Ok(());
    };
    let mut best_reg = initial_reg;
    let mut history: Vec<bool> = Vec::new();
    loop {
        let Some(candidate_item) = next_shrunk_value(case_seed, &history, &make_strategy) else {
            break;
        };
        let candidate_reg = make_regression(candidate_item);
        let attempt = evaluate_malformed_consumer_case(ctx, &candidate_reg, false).await;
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
        SignatureContractRegressionCase::Consumer(best_reg),
    ))
}

fn build_tampered_message(base_msg: &SignatureMessageProduct) -> Option<SignatureMessageProduct> {
    let mut view = base_msg
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: base_msg.form_descriptor(),
        })
        .ok()?;
    if let Some(first_byte) = view.message_bytes.get_mut(0) {
        *first_byte ^= 0x01_u8;
    }
    SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
        form_descriptor: base_msg.form_descriptor(),
        view,
    })
    .ok()
}

fn build_bit_flipped_signature(
    base_sig: &DigitalSignatureProduct,
) -> Option<DigitalSignatureProduct> {
    let mut view = base_sig
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: base_sig.form_descriptor(),
        })
        .ok()?;
    if let Some(first_byte) = view.signature_bytes.get_mut(0) {
        let flipped = *first_byte ^ 0x01_u8;
        *first_byte = if flipped == 0_u8 { 0x02_u8 } else { flipped };
    }
    DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
        form_descriptor: base_sig.form_descriptor(),
        view,
    })
    .ok()
}

fn build_mismatched_commitment_verifying_key(entry: &ValidatedKeypairEntry) -> VerifyingKeyProduct {
    let orig_byte = entry.verifying_key_view.key_commitment[0];
    let alt_byte = if orig_byte == 0xE1_u8 {
        0xE2_u8
    } else {
        0xE1_u8
    };
    let alt_outer = [alt_byte; BYTES64_IDENTIFIER_BYTES];
    let alt_components = match entry.verifying_key_view.usage_isolation {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => None,
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
            Some(CompositeComponentKeyCommitments {
                mldsa_component_commitment: [alt_byte.wrapping_add(1).max(1);
                    BYTES64_IDENTIFIER_BYTES],
                p384_component_commitment: [alt_byte.wrapping_add(2).max(2);
                    BYTES64_IDENTIFIER_BYTES],
            })
        }
    };
    build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(entry.fixture.verifying_key.form_descriptor()),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(entry.verifying_key_view.scheme_id),
            usage_isolation: Some(entry.verifying_key_view.usage_isolation),
            key_commitment: Some(alt_outer),
            composite_component_commitments: Some(alt_components),
            public_key_bytes: Some(entry.verifying_key_view.public_key_bytes.clone()),
        })),
    })
}

pub(super) async fn run_malformed_and_invalid_checks(
    ctx: &MalformedEvalContext<'_>,
) -> InternalContractCountReturn {
    let mut count: usize = 0;
    let member_id = ctx.runner_params.declaration.member_identifier();

    for &signing_key_form in ctx.runner_params.declaration.accepted_signing_key_forms() {
        let entry = lookup_keypair_entry(ctx.validated, signing_key_form)?;
        for &message_form in ctx.runner_params.declaration.accepted_message_forms() {
            if signing_key_form.material_kind()
                != message_form.layer_role().required_secret_material_kind()
            {
                continue;
            }
            let sign_plan = stage_plan_for_message(message_form, SignatureOperationKind::Sign);
            let verify_plan = stage_plan_for_message(message_form, SignatureOperationKind::Verify);
            let base_msg =
                build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                    form_descriptor: Some(message_form),
                    view: None,
                });
            let base_sig = evaluate_positive_sign_sample(PositiveSignEvalParams {
                deps: ctx.deps,
                runner_params: ctx.runner_params,
                validated: ctx.validated,
                check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
                plan_params: sign_plan.clone(),
                signing_key_form,
                use_single_use_custody: false,
                message: base_msg.clone(),
                shrunk_regression: None,
            })
            .await?;
            let vk_form = entry.fixture.verifying_key.form_descriptor();
            let sig_form = base_sig.form_descriptor();
            let form_tag = signing_key_form
                .wire_code()
                .wrapping_mul(19)
                .wrapping_add(message_form.wire_code());

            for case_idx in 0..ctx.runner_params.proptest_cases_per_form {
                let sk_seed = derive_case_seed(
                    ctx.runner_params.deterministic_seed,
                    PHASE_CONSUMER_MALFORMED,
                    form_tag,
                    0_u8,
                    case_idx,
                );
                let sp_sk = sign_plan.clone();
                let bm_sk = base_msg.clone();
                run_seeded_malformed_case(
                    ctx,
                    sk_seed,
                    move || arb_malformed_signing_key_product(signing_key_form),
                    move |product| SignatureConsumerRegressionCase {
                        plan_params: sp_sk.clone(),
                        sample: SignatureConsumerRegressionSample::MalformedSigningKey {
                            product,
                            message: bm_sk.clone(),
                        },
                    },
                )
                .await?;
                count = count.saturating_add(1);

                let su_seed = derive_case_seed(
                    ctx.runner_params.deterministic_seed,
                    PHASE_CONSUMER_MALFORMED,
                    form_tag,
                    1_u8,
                    case_idx,
                );
                let maybe_su_call = draw_seeded_value(su_seed, || {
                    arb_malformed_single_use_signing_material(signing_key_form)
                });
                let maybe_su_exp = draw_seeded_value(su_seed, || {
                    arb_malformed_single_use_signing_material(signing_key_form)
                });
                if let (Some(su_call), Some(su_exp)) = (maybe_su_call, maybe_su_exp)
                    && su_call
                        .decode_receipt(crate::declaration::SigningKeyReceiptParams {
                            accepted_form: signing_key_form,
                        })
                        .is_err()
                {
                    let su_outcome = super::call_signature(
                        ctx.deps,
                        SignatureCallParams {
                            identifier: member_id,
                            plan_params: sign_plan.clone(),
                        },
                        SignatureCallPayload {
                            idempotency_key: contract_exec_key(0x56),
                            input: SignatureCallInput::Sign(SignatureSignInput {
                                signing_material: SigningMaterialSlot::SingleUse(su_call),
                                message: base_msg.clone(),
                            }),
                        },
                    )
                    .await;
                    verify_expected_call_refusal(
                        su_outcome,
                        ExpectedRefusalParams {
                            check_kind: SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
                            operation: SignatureOperationKind::Sign,
                            expected_disposition: SignatureDisposition::ValueRefusal,
                            expected_refusal_detail: None,
                            expected_single_use: Some(su_exp),
                            shrunk_regression: None,
                        },
                    )?;
                    count = count.saturating_add(1);
                }

                let msg_sign_seed = derive_case_seed(
                    ctx.runner_params.deterministic_seed,
                    PHASE_CONSUMER_MALFORMED,
                    form_tag,
                    2_u8,
                    case_idx,
                );
                let sp_msg = sign_plan.clone();
                run_seeded_malformed_case(
                    ctx,
                    msg_sign_seed,
                    move || arb_malformed_signature_message_product(message_form),
                    move |message| SignatureConsumerRegressionCase {
                        plan_params: sp_msg.clone(),
                        sample: SignatureConsumerRegressionSample::MalformedMessageOnSign {
                            signing_key_form,
                            use_single_use_custody: true,
                            message,
                        },
                    },
                )
                .await?;
                count = count.saturating_add(1);

                let vk_seed = derive_case_seed(
                    ctx.runner_params.deterministic_seed,
                    PHASE_CONSUMER_MALFORMED,
                    form_tag,
                    3_u8,
                    case_idx,
                );
                let vp_vk = verify_plan.clone();
                let bm_vk = base_msg.clone();
                let bs_vk = base_sig.clone();
                run_seeded_malformed_case(
                    ctx,
                    vk_seed,
                    move || arb_malformed_verifying_key_product(vk_form),
                    move |product| SignatureConsumerRegressionCase {
                        plan_params: vp_vk.clone(),
                        sample: SignatureConsumerRegressionSample::MalformedVerifyingKey {
                            product,
                            message: bm_vk.clone(),
                            signature: bs_vk.clone(),
                        },
                    },
                )
                .await?;
                count = count.saturating_add(1);

                let msg_ver_seed = derive_case_seed(
                    ctx.runner_params.deterministic_seed,
                    PHASE_CONSUMER_MALFORMED,
                    form_tag,
                    4_u8,
                    case_idx,
                );
                let vp_msg = verify_plan.clone();
                let bs_msg = base_sig.clone();
                run_seeded_malformed_case(
                    ctx,
                    msg_ver_seed,
                    move || arb_malformed_signature_message_product(message_form),
                    move |message| SignatureConsumerRegressionCase {
                        plan_params: vp_msg.clone(),
                        sample: SignatureConsumerRegressionSample::MalformedMessageOnVerify {
                            signing_key_form,
                            message,
                            signature: bs_msg.clone(),
                        },
                    },
                )
                .await?;
                count = count.saturating_add(1);

                let sig_seed = derive_case_seed(
                    ctx.runner_params.deterministic_seed,
                    PHASE_CONSUMER_MALFORMED,
                    form_tag,
                    5_u8,
                    case_idx,
                );
                let vp_sig = verify_plan.clone();
                let bm_sig = base_msg.clone();
                run_seeded_malformed_case(
                    ctx,
                    sig_seed,
                    move || arb_malformed_digital_signature_product(sig_form),
                    move |signature| SignatureConsumerRegressionCase {
                        plan_params: vp_sig.clone(),
                        sample: SignatureConsumerRegressionSample::MalformedOrInvalidSignature {
                            signing_key_form,
                            message: bm_sig.clone(),
                            signature,
                        },
                    },
                )
                .await?;
                count = count.saturating_add(1);
            }

            if let Some(tampered_msg) = build_tampered_message(&base_msg) {
                let tampered_reg = SignatureConsumerRegressionCase {
                    plan_params: verify_plan.clone(),
                    sample: SignatureConsumerRegressionSample::MalformedMessageOnVerify {
                        signing_key_form,
                        message: tampered_msg,
                        signature: base_sig.clone(),
                    },
                };
                evaluate_malformed_consumer_case(ctx, &tampered_reg, true).await?;
                count = count.saturating_add(1);
            }

            if let Some(flipped_sig) = build_bit_flipped_signature(&base_sig) {
                let flipped_reg = SignatureConsumerRegressionCase {
                    plan_params: verify_plan.clone(),
                    sample: SignatureConsumerRegressionSample::MalformedOrInvalidSignature {
                        signing_key_form,
                        message: base_msg.clone(),
                        signature: flipped_sig,
                    },
                };
                evaluate_malformed_consumer_case(ctx, &flipped_reg, true).await?;
                count = count.saturating_add(1);
            }

            let mismatched_vk = build_mismatched_commitment_verifying_key(entry);
            let mismatch_reg = SignatureConsumerRegressionCase {
                plan_params: verify_plan,
                sample: SignatureConsumerRegressionSample::MalformedVerifyingKey {
                    product: mismatched_vk,
                    message: base_msg,
                    signature: base_sig,
                },
            };
            evaluate_malformed_consumer_case(ctx, &mismatch_reg, true).await?;
            count = count.saturating_add(1);
        }
    }

    Ok(count)
}
