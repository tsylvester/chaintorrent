//! Positive-path `Sign`/`Verify` output conformance evaluation and refusal-contract verification helpers for [`super`] contract runners (`CR-03`, `S40`, `X33`).

use protocol_products::intent_and_voucher_forms::signature_byte_bounds_for_scheme;

use crate::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureEmittedOutputForm, accept_signature_forms,
};
use crate::declaration::{
    DigitalSignatureProduct, DigitalSignatureReceiptParams, SignatureInheritedProperty,
    SignatureMessageProduct, SignatureMessageReceiptParams, SignatureOperationKind,
    SignatureStagePlanParams, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationReceiptParams, SigningKeyFormDescriptor, SigningMaterialSlot,
    SingleUseSigningMaterial, build_signature_stage_plan_params,
};
use crate::error::{SignatureDisposition, SignatureRefusalDetail};
use crate::port::{SignatureSignInput, SignatureVerifyInput};

use super::interface::{
    SignatureCallDeps, SignatureCallInput, SignatureCallOutput, SignatureCallParams,
    SignatureCallPayload, SignatureCallReturn,
};
use super::interface_contract::{
    InternalContractUnitReturn, InternalDigitalSignatureContractReturn, SignatureContractCheckKind,
    SignatureContractRegressionCase, SignatureContractRunnerParams, SignatureContractViolation,
    ValidatedKeypairMap,
};
use super::mock_shrinking::{
    contract_exec_key, lookup_keypair_entry, mint_persistent_from_entry, mint_single_use_from_entry,
};

pub(super) struct PositiveSignEvalParams<'a> {
    pub(super) deps: &'a SignatureCallDeps,
    pub(super) runner_params: &'a SignatureContractRunnerParams,
    pub(super) validated: &'a ValidatedKeypairMap,
    pub(super) check_kind: SignatureContractCheckKind,
    pub(super) plan_params: SignatureStagePlanParams,
    pub(super) signing_key_form: SigningKeyFormDescriptor,
    pub(super) use_single_use_custody: bool,
    pub(super) message: SignatureMessageProduct,
    pub(super) shrunk_regression: Option<SignatureContractRegressionCase>,
}

pub(super) async fn evaluate_positive_sign_sample(
    eval: PositiveSignEvalParams<'_>,
) -> InternalDigitalSignatureContractReturn {
    let entry = lookup_keypair_entry(eval.validated, eval.signing_key_form)?;

    let signing_material = if eval.use_single_use_custody {
        SigningMaterialSlot::SingleUse(mint_single_use_from_entry(eval.signing_key_form, entry)?)
    } else {
        SigningMaterialSlot::Persistent(mint_persistent_from_entry(eval.signing_key_form, entry)?)
    };

    let msg_view = eval
        .message
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: eval.message.form_descriptor(),
        })
        .map_err(|reason| {
            Box::new(SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: SignatureEmittedOutputForm::DigitalSignature(
                    eval.runner_params.declaration.emitted_signature_form(),
                ),
                actual_form: SignatureEmittedOutputForm::DigitalSignature(
                    eval.runner_params.declaration.emitted_signature_form(),
                ),
                reason: Some(reason),
                shrunk_regression: eval.shrunk_regression.clone(),
            })
        })?;

    let call_input = SignatureCallInput::Sign(SignatureSignInput {
        signing_material,
        message: eval.message,
    });
    let accepted = accept_signature_forms(
        &SignatureAcceptanceDeps {},
        SignatureAcceptanceParams {
            declaration: eval.runner_params.declaration.clone(),
            plan_params: eval.plan_params.clone(),
            collaborator_set: eval.runner_params.declaration.collaborator_set(),
        },
        SignatureAcceptancePayload {
            input_forms: call_input.input_forms(),
            protocol_binding: None,
            provenance: None,
        },
    )
    .map_err(|refusal| {
        Box::new(SignatureContractViolation::UnexpectedAcceptanceRefusal {
            check_kind: eval.check_kind,
            refusal,
        })
    })?;

    let output = super::call_signature(
        eval.deps,
        SignatureCallParams {
            identifier: eval.runner_params.declaration.member_identifier(),
            plan_params: eval.plan_params,
        },
        SignatureCallPayload {
            idempotency_key: contract_exec_key(eval.signing_key_form.wire_code()),
            input: call_input,
        },
    )
    .await
    .map_err(|err| {
        Box::new(SignatureContractViolation::UnexpectedCallFailure {
            check_kind: eval.check_kind,
            error: Box::new(err),
            shrunk_regression: eval.shrunk_regression.clone(),
        })
    })?;

    let actual_form = output.emitted_form();
    let (
        SignatureEmittedOutputForm::DigitalSignature(expected_sig_form),
        SignatureCallOutput::DigitalSignature(sig_product),
    ) = (accepted.emitted_form, output)
    else {
        return Err(Box::new(
            SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: None,
                shrunk_regression: eval.shrunk_regression,
            },
        ));
    };
    if actual_form != accepted.emitted_form {
        return Err(Box::new(
            SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: None,
                shrunk_regression: eval.shrunk_regression,
            },
        ));
    }

    let sig_view = sig_product
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: expected_sig_form,
        })
        .map_err(|reason| {
            Box::new(SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: Some(reason),
                shrunk_regression: eval.shrunk_regression.clone(),
            })
        })?;

    let bounds = signature_byte_bounds_for_scheme(sig_view.scheme_id);
    let len_ok = sig_view.signature_bytes.len() >= bounds.min_bytes
        && sig_view.signature_bytes.len() <= bounds.max_bytes;
    let inheritance_ok =
        accepted
            .output_inheritance
            .inherited_fields
            .iter()
            .all(|field| match field.property {
                SignatureInheritedProperty::SchemeId => {
                    sig_view.scheme_id == entry.signing_key_view.scheme_id
                }
                SignatureInheritedProperty::UsageIsolation => {
                    sig_view.usage_isolation == entry.signing_key_view.usage_isolation
                }
                SignatureInheritedProperty::SignerKeyCommitment => {
                    sig_view.signer_key_commitment == entry.signing_key_view.public_key_commitment
                }
                SignatureInheritedProperty::LayerRole => sig_view.layer_role == msg_view.layer_role,
                SignatureInheritedProperty::ContextPolicy => {
                    sig_view.context_policy == msg_view.context_policy
                }
                SignatureInheritedProperty::VerifiedKeyCommitment
                | SignatureInheritedProperty::ReplayBinding => false,
            });

    if !len_ok || !inheritance_ok {
        return Err(Box::new(
            SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: None,
                shrunk_regression: eval.shrunk_regression,
            },
        ));
    }

    Ok(sig_product)
}

pub(super) struct PositiveVerifyEvalParams<'a> {
    pub(super) deps: &'a SignatureCallDeps,
    pub(super) runner_params: &'a SignatureContractRunnerParams,
    pub(super) validated: &'a ValidatedKeypairMap,
    pub(super) check_kind: SignatureContractCheckKind,
    pub(super) verify_plan_params: SignatureStagePlanParams,
    pub(super) signing_key_form: SigningKeyFormDescriptor,
    pub(super) message: SignatureMessageProduct,
    pub(super) precomputed_signature: Option<DigitalSignatureProduct>,
    pub(super) shrunk_regression: Option<SignatureContractRegressionCase>,
}

pub(super) async fn evaluate_positive_verify_sample(
    eval: PositiveVerifyEvalParams<'_>,
) -> InternalContractUnitReturn {
    let entry = lookup_keypair_entry(eval.validated, eval.signing_key_form)?;

    let signature = match eval.precomputed_signature {
        Some(sig) => sig,
        None => {
            let sign_plan_params =
                build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Sign),
                    layer_role: Some(eval.verify_plan_params.layer_role()),
                    context_policy: Some(eval.verify_plan_params.context_policy()),
                    declared_context_bounds: Some(
                        eval.verify_plan_params.declared_context_bounds(),
                    ),
                    required_replay_mode: Some(eval.verify_plan_params.required_replay_mode()),
                    disallowed_component_commitments: Some(
                        eval.verify_plan_params
                            .disallowed_component_commitments()
                            .clone(),
                    ),
                });
            evaluate_positive_sign_sample(PositiveSignEvalParams {
                deps: eval.deps,
                runner_params: eval.runner_params,
                validated: eval.validated,
                check_kind: eval.check_kind,
                plan_params: sign_plan_params,
                signing_key_form: eval.signing_key_form,
                use_single_use_custody: false,
                message: eval.message.clone(),
                shrunk_regression: eval.shrunk_regression.clone(),
            })
            .await?
        }
    };

    let msg_view = eval
        .message
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: eval.message.form_descriptor(),
        })
        .map_err(|reason| {
            Box::new(SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: SignatureEmittedOutputForm::VerificationReceipt(
                    eval.runner_params.declaration.emitted_verification_form(),
                ),
                actual_form: SignatureEmittedOutputForm::VerificationReceipt(
                    eval.runner_params.declaration.emitted_verification_form(),
                ),
                reason: Some(reason),
                shrunk_regression: eval.shrunk_regression.clone(),
            })
        })?;

    let call_input = SignatureCallInput::Verify(SignatureVerifyInput {
        verifying_key: entry.fixture.verifying_key.clone(),
        message: eval.message,
        signature,
    });
    let accepted = accept_signature_forms(
        &SignatureAcceptanceDeps {},
        SignatureAcceptanceParams {
            declaration: eval.runner_params.declaration.clone(),
            plan_params: eval.verify_plan_params.clone(),
            collaborator_set: eval.runner_params.declaration.collaborator_set(),
        },
        SignatureAcceptancePayload {
            input_forms: call_input.input_forms(),
            protocol_binding: None,
            provenance: None,
        },
    )
    .map_err(|refusal| {
        Box::new(SignatureContractViolation::UnexpectedAcceptanceRefusal {
            check_kind: eval.check_kind,
            refusal,
        })
    })?;

    let output = super::call_signature(
        eval.deps,
        SignatureCallParams {
            identifier: eval.runner_params.declaration.member_identifier(),
            plan_params: eval.verify_plan_params,
        },
        SignatureCallPayload {
            idempotency_key: contract_exec_key(eval.signing_key_form.wire_code().wrapping_add(1)),
            input: call_input,
        },
    )
    .await
    .map_err(|err| {
        Box::new(SignatureContractViolation::UnexpectedCallFailure {
            check_kind: eval.check_kind,
            error: Box::new(err),
            shrunk_regression: eval.shrunk_regression.clone(),
        })
    })?;

    let actual_form = output.emitted_form();
    let (
        SignatureEmittedOutputForm::VerificationReceipt(expected_ver_form),
        SignatureCallOutput::VerificationReceipt(ver_product),
    ) = (accepted.emitted_form, output)
    else {
        return Err(Box::new(
            SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: None,
                shrunk_regression: eval.shrunk_regression,
            },
        ));
    };
    if actual_form != accepted.emitted_form {
        return Err(Box::new(
            SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: None,
                shrunk_regression: eval.shrunk_regression,
            },
        ));
    }

    let ver_view = ver_product
        .decode_receipt(SignatureVerificationReceiptParams {
            accepted_form: expected_ver_form,
        })
        .map_err(|reason| {
            Box::new(SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: Some(reason),
                shrunk_regression: eval.shrunk_regression.clone(),
            })
        })?;

    let inheritance_ok =
        accepted
            .output_inheritance
            .inherited_fields
            .iter()
            .all(|field| match field.property {
                SignatureInheritedProperty::SchemeId => {
                    ver_view.scheme_id == entry.verifying_key_view.scheme_id
                }
                SignatureInheritedProperty::VerifiedKeyCommitment => {
                    ver_view.verified_key_commitment == entry.verifying_key_view.key_commitment
                }
                SignatureInheritedProperty::LayerRole => ver_view.layer_role == msg_view.layer_role,
                SignatureInheritedProperty::ContextPolicy => {
                    ver_view.context_policy == msg_view.context_policy
                }
                SignatureInheritedProperty::ReplayBinding => {
                    ver_view.replay_binding == msg_view.replay_binding
                }
                SignatureInheritedProperty::UsageIsolation
                | SignatureInheritedProperty::SignerKeyCommitment => false,
            });

    if !inheritance_ok {
        return Err(Box::new(
            SignatureContractViolation::EmittedOutputConformanceFailed {
                check_kind: eval.check_kind,
                expected_form: accepted.emitted_form,
                actual_form,
                reason: None,
                shrunk_regression: eval.shrunk_regression,
            },
        ));
    }

    Ok(())
}

pub(super) struct ExpectedRefusalParams {
    pub(super) check_kind: SignatureContractCheckKind,
    pub(super) operation: SignatureOperationKind,
    pub(super) expected_disposition: SignatureDisposition,
    pub(super) expected_refusal_detail: Option<SignatureRefusalDetail>,
    pub(super) expected_single_use: Option<SingleUseSigningMaterial>,
    pub(super) shrunk_regression: Option<SignatureContractRegressionCase>,
}

pub(super) fn verify_expected_call_refusal(
    outcome: SignatureCallReturn,
    expected: ExpectedRefusalParams,
) -> InternalContractUnitReturn {
    match outcome {
        Ok(output) => Err(Box::new(
            SignatureContractViolation::ExpectedRefusalSucceeded {
                check_kind: expected.check_kind,
                operation: expected.operation,
                emitted_form: output.emitted_form(),
                shrunk_regression: expected.shrunk_regression,
            },
        )),
        Err(mut err) => {
            let disposition_ok = err.disposition() == expected.expected_disposition;
            let detail_ok = match &expected.expected_refusal_detail {
                Some(detail) => err.refusal_detail() == Some(detail),
                None => true,
            };
            let expected_su_flag = expected.expected_single_use.is_some();
            let has_su = err.has_unconsumed_signing_material();
            if !disposition_ok || !detail_ok || expected_su_flag != has_su {
                return Err(Box::new(
                    SignatureContractViolation::RefusalContractMismatch {
                        check_kind: expected.check_kind,
                        expected_disposition: expected.expected_disposition,
                        expected_refusal_detail: expected.expected_refusal_detail,
                        expected_single_use_recovery: expected_su_flag,
                        single_use_recovered: has_su,
                        actual_error: Box::new(err),
                        shrunk_regression: expected.shrunk_regression,
                    },
                ));
            }
            if let Some(expected_su) = expected.expected_single_use {
                let taken = err.take_unconsumed_signing_material();
                let matches_expected = taken.as_ref() == Some(&expected_su);
                if !matches_expected || err.has_unconsumed_signing_material() {
                    return Err(Box::new(
                        SignatureContractViolation::RefusalContractMismatch {
                            check_kind: expected.check_kind,
                            expected_disposition: expected.expected_disposition,
                            expected_refusal_detail: expected.expected_refusal_detail,
                            expected_single_use_recovery: true,
                            single_use_recovered: false,
                            actual_error: Box::new(err),
                            shrunk_regression: expected.shrunk_regression,
                        },
                    ));
                }
                let _none_after_take = err.into_unconsumed_signing_material();
            }
            Ok(())
        }
    }
}
