//! Private deterministic `ECDSA P-256` verification execution with pre-decode receipt
//! acceptance, exact `CT-KEY-COMMIT-V1` commitment checking, fixed `64`-byte and canonical
//! `64..=72`-byte `ASN.1 DER` decoding (admitting standard high-`S`), and secret-free `tracing`
//! telemetry for [`super`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use signature_port::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureInputForms, SignatureVerifyInputForms, accept_signature_forms,
};
use signature_port::declaration::{
    DigitalSignatureReceiptParams, SignatureMessageReceiptParams, SignatureOperationKind,
    SignatureVerificationConstructorParams, SignatureVerificationProduct,
    SignatureVerificationView, VerifyingKeyReceiptParams,
};
use signature_port::error::SignatureError;
use signature_port::port::{
    SignatureVerifyFuture, SignatureVerifyInput, SignatureVerifyParams, SignatureVerifyPayload,
};
use tracing::Instrument as _;

use crate::declaration::{
    P256_COLLABORATOR_SET, P256_SCHEME_ID, P256_SIGNATURE_FORM, P256_VERIFICATION_FORM,
    P256_VERIFYING_KEY_FORM,
};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorParams, P256IntoSignatureErrorParams,
    P256VerifyDeclarationStage, P256VerifyErrorReason,
};

use super::crypto::{
    P256VerifyCryptoParams, decode_p256_signature, decode_p256_verifying_key,
    verify_p256_signature, verify_verifying_key_commitment,
};
use super::interface::{InternalP256VerifyOutcome, P256SignatureConcrete};
use super::telemetry::{TelemetryTimer, build_concrete_span, emit_err_event, emit_ok_event};

fn make_verify_error(reason: P256VerifyErrorReason) -> Box<P256Error> {
    Box::new(P256Error::new(P256ErrorParams {
        classification: P256ErrorClassification::Verify { reason },
    }))
}

pub(super) fn encode_verification_output(
    view: SignatureVerificationView,
) -> InternalP256VerifyOutcome {
    SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
        form_descriptor: P256_VERIFICATION_FORM,
        view,
    })
    .map_err(|source| {
        make_verify_error(P256VerifyErrorReason::SignatureDeclaration {
            stage: P256VerifyDeclarationStage::VerificationOutputEncode,
            source,
        })
    })
}

fn verify_inner(
    concrete: &P256SignatureConcrete,
    params: &SignatureVerifyParams,
    input: &SignatureVerifyInput,
) -> InternalP256VerifyOutcome {
    let verifying_key_form = input.verifying_key.form_descriptor();
    let message_form = input.message.form_descriptor();
    let signature_form = input.signature.form_descriptor();

    accept_signature_forms(
        &SignatureAcceptanceDeps {},
        SignatureAcceptanceParams {
            declaration: concrete.member_declaration().clone(),
            plan_params: params.plan_params.clone(),
            collaborator_set: P256_COLLABORATOR_SET,
        },
        SignatureAcceptancePayload {
            input_forms: SignatureInputForms::Verify(SignatureVerifyInputForms {
                verifying_key_form,
                message_form,
                signature_form,
            }),
            protocol_binding: None,
            provenance: None,
        },
    )
    .map_err(|refusal| make_verify_error(P256VerifyErrorReason::SignatureAcceptance(refusal)))?;

    let verifying_key_view = input
        .verifying_key
        .decode_receipt(VerifyingKeyReceiptParams {
            accepted_form: P256_VERIFYING_KEY_FORM,
        })
        .map_err(|source| {
            make_verify_error(P256VerifyErrorReason::SignatureDeclaration {
                stage: P256VerifyDeclarationStage::VerifyingKeyReceiptDecode,
                source,
            })
        })?;

    let message_view = input
        .message
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: message_form,
        })
        .map_err(|source| {
            make_verify_error(P256VerifyErrorReason::SignatureDeclaration {
                stage: P256VerifyDeclarationStage::MessageReceiptDecode,
                source,
            })
        })?;

    let signature_view = input
        .signature
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: P256_SIGNATURE_FORM,
        })
        .map_err(|source| {
            make_verify_error(P256VerifyErrorReason::SignatureDeclaration {
                stage: P256VerifyDeclarationStage::DigitalSignatureReceiptDecode,
                source,
            })
        })?;

    let declared_bounds = params.plan_params.declared_context_bounds();
    let actual_ctx_bytes = message_view.domain_context.len();
    if !declared_bounds.contains(actual_ctx_bytes) {
        return Err(make_verify_error(
            P256VerifyErrorReason::DomainContextOutsideStageBounds {
                min_bytes: declared_bounds.min_bytes(),
                max_bytes: declared_bounds.max_bytes(),
                actual_bytes: actual_ctx_bytes,
            },
        ));
    }

    if params
        .plan_params
        .contains_disallowed_component_commitment(&verifying_key_view.key_commitment)
    {
        return Err(make_verify_error(
            P256VerifyErrorReason::ExcludedKeyCommitment,
        ));
    }

    if verifying_key_view.key_commitment != signature_view.signer_key_commitment {
        return Err(make_verify_error(
            P256VerifyErrorReason::SignerKeyCommitmentMismatch,
        ));
    }

    if message_view.layer_role != signature_view.layer_role
        || message_view.context_policy != signature_view.context_policy
    {
        return Err(make_verify_error(
            P256VerifyErrorReason::SignatureLayerOrContextMismatch {
                expected_layer_role: message_view.layer_role,
                actual_layer_role: signature_view.layer_role,
                expected_context_policy: message_view.context_policy,
                actual_context_policy: signature_view.context_policy,
            },
        ));
    }

    let verifying_key = decode_p256_verifying_key(&verifying_key_view.public_key_bytes)
        .map_err(make_verify_error)?;

    verify_verifying_key_commitment(
        &verifying_key_view.public_key_bytes,
        &verifying_key_view.key_commitment,
    )
    .map_err(make_verify_error)?;

    let decoded_signature =
        decode_p256_signature(&signature_view.signature_bytes).map_err(make_verify_error)?;

    verify_p256_signature(P256VerifyCryptoParams {
        verifying_key: &verifying_key,
        signature: decoded_signature,
        context_policy: message_view.context_policy,
        layer_role: message_view.layer_role,
        domain_context: &message_view.domain_context,
        message_bytes: &message_view.message_bytes,
    })
    .map_err(make_verify_error)?;

    encode_verification_output(SignatureVerificationView {
        scheme_id: P256_SCHEME_ID,
        layer_role: message_view.layer_role,
        context_policy: message_view.context_policy,
        verified_key_commitment: verifying_key_view.key_commitment,
        replay_binding: message_view.replay_binding,
    })
}

pub(super) fn execute_verify<'a>(
    concrete: &'a P256SignatureConcrete,
    params: SignatureVerifyParams,
    payload: SignatureVerifyPayload,
) -> SignatureVerifyFuture<'a> {
    let span = build_concrete_span(&payload.idempotency_key, SignatureOperationKind::Verify);
    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let SignatureVerifyPayload {
                idempotency_key,
                input,
            } = payload;

            match verify_inner(concrete, &params, &input) {
                Ok(product) => {
                    emit_ok_event(
                        SignatureOperationKind::Verify,
                        P256_VERIFICATION_FORM.name(),
                        timer.elapsed_micros(),
                    );
                    Ok(product)
                }
                Err(member_err) => {
                    let member_err = *member_err;
                    let reason_kind = member_err.reason_kind();
                    let lifted: SignatureError =
                        member_err.into_signature_error(P256IntoSignatureErrorParams {
                            stage_idempotency_key: Some(idempotency_key),
                        });
                    emit_err_event(
                        SignatureOperationKind::Verify,
                        reason_kind,
                        &lifted,
                        timer.elapsed_micros(),
                    );
                    Err(lifted)
                }
            }
        }
        .instrument(span),
    )
}
