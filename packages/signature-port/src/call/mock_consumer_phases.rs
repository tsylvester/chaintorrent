//! Phase helpers for [`super::run_signature_consumer_contract`]: closed unaccepted descriptor, operation-mismatch, and unselected-identifier refusals (`CR-03`, `LC08`, `S40`, `X33`).

use crate::acceptance::{
    SignatureAcceptanceParams, SignatureAcceptancePayload, SignatureInputForms,
    SignatureSignInputForms, SignatureSigningCustodyForm, SignatureVerifyInputForms,
};
use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    SignatureIdentifier, SignatureInputSlot, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureOperationKind, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, build_digital_signature_product, build_signature_message_product,
    build_single_use_signing_material, build_verifying_key_product,
};
use crate::error::{SignatureDisposition, SignatureRefusalDetail};
use crate::port::{SignatureSignInput, SignatureVerifyInput};

use super::interface::{
    SignatureCallDeps, SignatureCallInput, SignatureCallParams, SignatureCallPayload,
};
use super::interface_contract::{
    InternalContractCountReturn, SignatureContractCheckKind, SignatureContractRunnerParams,
    ValidatedKeypairMap,
};
use super::mock_consumer_bindings::{
    check_incompatible_custody_and_protocol_bindings, expect_acceptance_refusal,
};
use super::mock_shrinking::{
    ExpectedRefusalParams, PositiveSignEvalParams, contract_exec_key,
    evaluate_positive_sign_sample, lookup_keypair_entry, mint_single_use_from_entry,
    stage_plan_for_message, verify_expected_call_refusal,
};

pub(super) async fn run_unaccepted_descriptor_checks(
    deps: &SignatureCallDeps,
    runner_params: &SignatureContractRunnerParams,
    validated: &ValidatedKeypairMap,
) -> InternalContractCountReturn {
    let check_kind = SignatureContractCheckKind::ConsumerUnacceptedFormDescriptors;
    let member_id = runner_params.declaration.member_identifier();
    let mut compatible_pair: Option<(SigningKeyFormDescriptor, SignatureMessageFormDescriptor)> =
        None;
    for &sk_form in runner_params.declaration.accepted_signing_key_forms() {
        for &msg_form in runner_params.declaration.accepted_message_forms() {
            if sk_form.material_kind() == msg_form.layer_role().required_secret_material_kind() {
                compatible_pair = Some((sk_form, msg_form));
                break;
            }
        }
        if compatible_pair.is_some() {
            break;
        }
    }
    let Some((base_sk_form, base_msg_form)) = compatible_pair else {
        return Ok(0);
    };
    let base_entry = lookup_keypair_entry(validated, base_sk_form)?;

    let base_sign_plan = stage_plan_for_message(base_msg_form, SignatureOperationKind::Sign);
    let base_verify_plan = stage_plan_for_message(base_msg_form, SignatureOperationKind::Verify);
    let base_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(base_msg_form),
        view: None,
    });
    let base_sig = evaluate_positive_sign_sample(PositiveSignEvalParams {
        deps,
        runner_params,
        validated,
        check_kind: SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds,
        plan_params: base_sign_plan.clone(),
        signing_key_form: base_sk_form,
        use_single_use_custody: false,
        message: base_msg.clone(),
        shrunk_regression: None,
    })
    .await?;

    let mut count = check_incompatible_custody_and_protocol_bindings(
        runner_params,
        base_sk_form,
        base_msg_form,
    )?;

    let sign_accept_params = SignatureAcceptanceParams {
        declaration: runner_params.declaration.clone(),
        plan_params: base_sign_plan.clone(),
        collaborator_set: runner_params.declaration.collaborator_set(),
    };
    let verify_accept_params = SignatureAcceptanceParams {
        declaration: runner_params.declaration.clone(),
        plan_params: base_verify_plan.clone(),
        collaborator_set: runner_params.declaration.collaborator_set(),
    };

    for candidate_sk_form in SigningKeyFormDescriptor::ALL {
        let accepted_by_member = runner_params
            .declaration
            .accepted_signing_key_forms()
            .contains(&candidate_sk_form)
            && candidate_sk_form.material_kind()
                == base_msg_form.layer_role().required_secret_material_kind();
        if accepted_by_member {
            continue;
        }
        expect_acceptance_refusal(
            &sign_accept_params,
            SignatureAcceptancePayload {
                input_forms: SignatureInputForms::Sign(SignatureSignInputForms {
                    signing_key_form: candidate_sk_form,
                    signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(
                        candidate_sk_form,
                    ),
                    message_form: base_msg_form,
                }),
                protocol_binding: None,
                provenance: None,
            },
        )?;
        let su_call = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(candidate_sk_form),
            view: None,
        });
        let su_expected = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(candidate_sk_form),
            view: None,
        });
        let outcome = super::call_signature(
            deps,
            SignatureCallParams {
                identifier: member_id,
                plan_params: base_sign_plan.clone(),
            },
            SignatureCallPayload {
                idempotency_key: contract_exec_key(0x31),
                input: SignatureCallInput::Sign(SignatureSignInput {
                    signing_material: SigningMaterialSlot::SingleUse(su_call),
                    message: base_msg.clone(),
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
                expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                    expected_slot: SignatureInputSlot::SigningKey,
                }),
                expected_single_use: Some(su_expected),
                shrunk_regression: None,
            },
        )?;
        count = count.saturating_add(1);
    }

    for candidate_vk_form in VerifyingKeyFormDescriptor::ALL {
        if runner_params
            .declaration
            .accepted_verifying_key_forms()
            .contains(&candidate_vk_form)
        {
            continue;
        }
        let matching_sig_form =
            DigitalSignatureFormDescriptor::for_scheme(candidate_vk_form.scheme_id());
        expect_acceptance_refusal(
            &verify_accept_params,
            SignatureAcceptancePayload {
                input_forms: SignatureInputForms::Verify(SignatureVerifyInputForms {
                    verifying_key_form: candidate_vk_form,
                    message_form: base_msg_form,
                    signature_form: matching_sig_form,
                }),
                protocol_binding: None,
                provenance: None,
            },
        )?;
        let candidate_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(candidate_vk_form),
            view: None,
        });
        let candidate_sig =
            build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
                form_descriptor: Some(matching_sig_form),
                view: None,
            });
        let outcome = super::call_signature(
            deps,
            SignatureCallParams {
                identifier: member_id,
                plan_params: base_verify_plan.clone(),
            },
            SignatureCallPayload {
                idempotency_key: contract_exec_key(0x32),
                input: SignatureCallInput::Verify(SignatureVerifyInput {
                    verifying_key: candidate_vk,
                    message: base_msg.clone(),
                    signature: candidate_sig,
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
                expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                    expected_slot: SignatureInputSlot::VerifyingKey,
                }),
                expected_single_use: None,
                shrunk_regression: None,
            },
        )?;
        count = count.saturating_add(1);
    }

    for candidate_msg_form in SignatureMessageFormDescriptor::ALL {
        let candidate_msg =
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                form_descriptor: Some(candidate_msg_form),
                view: None,
            });
        if candidate_msg_form != base_msg_form {
            expect_acceptance_refusal(
                &sign_accept_params,
                SignatureAcceptancePayload {
                    input_forms: SignatureInputForms::Sign(SignatureSignInputForms {
                        signing_key_form: base_sk_form,
                        signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(
                            base_sk_form,
                        ),
                        message_form: candidate_msg_form,
                    }),
                    protocol_binding: None,
                    provenance: None,
                },
            )?;
            let su_call = mint_single_use_from_entry(base_sk_form, base_entry)?;
            let su_expected = mint_single_use_from_entry(base_sk_form, base_entry)?;
            let sign_outcome = super::call_signature(
                deps,
                SignatureCallParams {
                    identifier: member_id,
                    plan_params: base_sign_plan.clone(),
                },
                SignatureCallPayload {
                    idempotency_key: contract_exec_key(0x33),
                    input: SignatureCallInput::Sign(SignatureSignInput {
                        signing_material: SigningMaterialSlot::SingleUse(su_call),
                        message: candidate_msg.clone(),
                    }),
                },
            )
            .await;
            verify_expected_call_refusal(
                sign_outcome,
                ExpectedRefusalParams {
                    check_kind,
                    operation: SignatureOperationKind::Sign,
                    expected_disposition: SignatureDisposition::ValueRefusal,
                    expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                        expected_slot: SignatureInputSlot::MessageTranscript,
                    }),
                    expected_single_use: Some(su_expected),
                    shrunk_regression: None,
                },
            )?;
            count = count.saturating_add(1);
        }

        if !runner_params
            .declaration
            .accepted_message_forms()
            .contains(&candidate_msg_form)
        {
            let disallowed_plan =
                stage_plan_for_message(candidate_msg_form, SignatureOperationKind::Sign);
            let disallowed_accept_params = SignatureAcceptanceParams {
                declaration: runner_params.declaration.clone(),
                plan_params: disallowed_plan.clone(),
                collaborator_set: runner_params.declaration.collaborator_set(),
            };
            expect_acceptance_refusal(
                &disallowed_accept_params,
                SignatureAcceptancePayload {
                    input_forms: SignatureInputForms::Sign(SignatureSignInputForms {
                        signing_key_form: base_sk_form,
                        signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(
                            base_sk_form,
                        ),
                        message_form: candidate_msg_form,
                    }),
                    protocol_binding: None,
                    provenance: None,
                },
            )?;
            let su_call = mint_single_use_from_entry(base_sk_form, base_entry)?;
            let su_expected = mint_single_use_from_entry(base_sk_form, base_entry)?;
            let disallowed_outcome = super::call_signature(
                deps,
                SignatureCallParams {
                    identifier: member_id,
                    plan_params: disallowed_plan,
                },
                SignatureCallPayload {
                    idempotency_key: contract_exec_key(0x34),
                    input: SignatureCallInput::Sign(SignatureSignInput {
                        signing_material: SigningMaterialSlot::SingleUse(su_call),
                        message: candidate_msg,
                    }),
                },
            )
            .await;
            verify_expected_call_refusal(
                disallowed_outcome,
                ExpectedRefusalParams {
                    check_kind,
                    operation: SignatureOperationKind::Sign,
                    expected_disposition: SignatureDisposition::ValueRefusal,
                    expected_refusal_detail: None,
                    expected_single_use: Some(su_expected),
                    shrunk_regression: None,
                },
            )?;
            count = count.saturating_add(1);
        }
    }

    for candidate_sig_form in DigitalSignatureFormDescriptor::ALL {
        if runner_params
            .declaration
            .accepted_signature_forms()
            .contains(&candidate_sig_form)
        {
            continue;
        }
        expect_acceptance_refusal(
            &verify_accept_params,
            SignatureAcceptancePayload {
                input_forms: SignatureInputForms::Verify(SignatureVerifyInputForms {
                    verifying_key_form: base_entry.fixture.verifying_key.form_descriptor(),
                    message_form: base_msg_form,
                    signature_form: candidate_sig_form,
                }),
                protocol_binding: None,
                provenance: None,
            },
        )?;
        let candidate_sig =
            build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
                form_descriptor: Some(candidate_sig_form),
                view: None,
            });
        let outcome = super::call_signature(
            deps,
            SignatureCallParams {
                identifier: member_id,
                plan_params: base_verify_plan.clone(),
            },
            SignatureCallPayload {
                idempotency_key: contract_exec_key(0x35),
                input: SignatureCallInput::Verify(SignatureVerifyInput {
                    verifying_key: base_entry.fixture.verifying_key.clone(),
                    message: base_msg.clone(),
                    signature: candidate_sig,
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
                expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                    expected_slot: SignatureInputSlot::DigitalSignature,
                }),
                expected_single_use: None,
                shrunk_regression: None,
            },
        )?;
        count = count.saturating_add(1);
    }

    let su_op_call = mint_single_use_from_entry(base_sk_form, base_entry)?;
    let su_op_expected = mint_single_use_from_entry(base_sk_form, base_entry)?;
    let sign_under_verify = super::call_signature(
        deps,
        SignatureCallParams {
            identifier: member_id,
            plan_params: base_verify_plan.clone(),
        },
        SignatureCallPayload {
            idempotency_key: contract_exec_key(0x36),
            input: SignatureCallInput::Sign(SignatureSignInput {
                signing_material: SigningMaterialSlot::SingleUse(su_op_call),
                message: base_msg.clone(),
            }),
        },
    )
    .await;
    verify_expected_call_refusal(
        sign_under_verify,
        ExpectedRefusalParams {
            check_kind,
            operation: SignatureOperationKind::Sign,
            expected_disposition: SignatureDisposition::ValueRefusal,
            expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            }),
            expected_single_use: Some(su_op_expected),
            shrunk_regression: None,
        },
    )?;
    count = count.saturating_add(1);

    let verify_under_sign = super::call_signature(
        deps,
        SignatureCallParams {
            identifier: member_id,
            plan_params: base_sign_plan.clone(),
        },
        SignatureCallPayload {
            idempotency_key: contract_exec_key(0x37),
            input: SignatureCallInput::Verify(SignatureVerifyInput {
                verifying_key: base_entry.fixture.verifying_key.clone(),
                message: base_msg.clone(),
                signature: base_sig.clone(),
            }),
        },
    )
    .await;
    verify_expected_call_refusal(
        verify_under_sign,
        ExpectedRefusalParams {
            check_kind,
            operation: SignatureOperationKind::Verify,
            expected_disposition: SignatureDisposition::ValueRefusal,
            expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::VerifyingKey,
            }),
            expected_single_use: None,
            shrunk_regression: None,
        },
    )?;
    count = count.saturating_add(1);

    let unselected_id = match member_id {
        SignatureIdentifier::MlDsa87 => SignatureIdentifier::Ed25519,
        SignatureIdentifier::MlDsa65
        | SignatureIdentifier::CompositeMlDsa87P384
        | SignatureIdentifier::CompositeMlDsa65P384
        | SignatureIdentifier::Ed25519
        | SignatureIdentifier::Secp256k1
        | SignatureIdentifier::P256
        | SignatureIdentifier::P384 => SignatureIdentifier::MlDsa87,
    };
    let mut reduced_members = deps.members.clone();
    reduced_members.remove(&unselected_id);
    let reduced_deps = SignatureCallDeps {
        members: reduced_members,
    };
    let su_unsel_call = mint_single_use_from_entry(base_sk_form, base_entry)?;
    let su_unsel_expected = mint_single_use_from_entry(base_sk_form, base_entry)?;
    let unsel_outcome = super::call_signature(
        &reduced_deps,
        SignatureCallParams {
            identifier: unselected_id,
            plan_params: base_sign_plan,
        },
        SignatureCallPayload {
            idempotency_key: contract_exec_key(0x38),
            input: SignatureCallInput::Sign(SignatureSignInput {
                signing_material: SigningMaterialSlot::SingleUse(su_unsel_call),
                message: base_msg,
            }),
        },
    )
    .await;
    verify_expected_call_refusal(
        unsel_outcome,
        ExpectedRefusalParams {
            check_kind,
            operation: SignatureOperationKind::Sign,
            expected_disposition: SignatureDisposition::PreEffectFailure,
            expected_refusal_detail: Some(SignatureRefusalDetail::UnselectedIdentifier {
                identifier: unselected_id,
            }),
            expected_single_use: Some(su_unsel_expected),
            shrunk_regression: None,
        },
    )?;
    count = count.saturating_add(1);

    Ok(count)
}
