//! Private deterministic Category 5 `FIPS 204` `ML-DSA-87` verification execution with zero inner `entropy-port` calls, post-decode `S40` and signer-commitment provenance enforcement, `CT-KEY-COMMIT-V1` `cSHAKE256-512` key-commitment verification, and signature-byte-free `SignatureVerificationProduct` emission for [`super`] (`CR-03@v2`, `E93`).

use std::collections::BTreeSet;

use fips204::ml_dsa_87::PublicKey;
use fips204::traits::{SerDes, Verifier};
use protocol_products::intent_and_voucher_forms::signature_byte_bounds_for_scheme;
use signature_port::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureCompositionRefusal, SignatureInputForms, SignatureKeyProvenance,
    SignatureVerifyInputForms, accept_signature_forms,
};
use signature_port::declaration::{
    DigitalSignatureReceiptParams, SignatureMessageReceiptParams, SignatureOperationKind,
    SignatureVerificationConstructorParams, SignatureVerificationProduct,
    SignatureVerificationView, SignatureVerifyInputSlot, VerifyingKeyReceiptParams,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignatureVerifyCause,
};
use signature_port::port::{
    SignatureVerifyFuture, SignatureVerifyInput, SignatureVerifyParams, SignatureVerifyPayload,
};
use tracing::Instrument;

use crate::declaration::{
    ML_DSA_87_SCHEME_ID, ML_DSA_87_SIGNATURE_BYTE_LENGTH, ML_DSA_87_VERIFYING_KEY_BYTES,
    MlDsa87OperationEntropyRequirement,
};
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParams, MlDsa87ErrorReason, MlDsa87VerifyErrorConversionParams,
};

use super::interface::{
    InternalMlDsa87CryptographicVerifyOk, InternalMlDsa87CryptographicVerifyReturn,
    InternalMlDsa87VerifyProductReturn, MlDsa87SignatureConcrete,
};
use super::telemetry::{
    TelemetryTimer, VerifyTelemetryContext, build_verify_span, emit_verify_err_event,
    emit_verify_ok_event,
};

const fn map_verify_refusal_slot(
    refusal: &SignatureCompositionRefusal,
) -> SignatureVerifyInputSlot {
    match refusal {
        SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. } => {
            SignatureVerifyInputSlot::DigitalSignature
        }
        SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedMessageForm { .. }
        | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. } => {
            SignatureVerifyInputSlot::MessageTranscript
        }
        SignatureCompositionRefusal::CollaboratorSetMismatch { .. }
        | SignatureCompositionRefusal::OperationMismatch { .. }
        | SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { .. }
        | SignatureCompositionRefusal::SchemeDisallowedForLayer { .. }
        | SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { .. }
        | SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedSigningKeyForm { .. }
        | SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningScope { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { .. }
        | SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { .. }
        | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. }
        | SignatureCompositionRefusal::ZeroProvenanceCommitment
        | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
        | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. }
        | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
            SignatureVerifyInputSlot::VerifyingKey
        }
    }
}

#[inline(never)]
fn verify_fips204_signature(
    pk_array: [u8; ML_DSA_87_VERIFYING_KEY_BYTES],
    sig_array: [u8; ML_DSA_87_SIGNATURE_BYTE_LENGTH],
    message_bytes: &[u8],
    domain_context: &[u8],
    layer_role: signature_port::declaration::SignatureLayerRole,
    context_policy: signature_port::declaration::SignatureContextPolicy,
) -> InternalMlDsa87CryptographicVerifyReturn {
    let public_key = PublicKey::try_from_bytes(pk_array).map_err(|_| {
        MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::MalformedVerifyingKey,
        })
    })?;

    if !public_key.verify(message_bytes, &sig_array, domain_context) {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::CryptographicVerificationFailed {
                layer_role,
                context_policy,
            },
        }));
    }
    Ok(InternalMlDsa87CryptographicVerifyOk)
}

#[inline(never)]
fn verify_after_pre_decode(
    concrete: &MlDsa87SignatureConcrete,
    params: &SignatureVerifyParams,
    verify_input_forms: SignatureVerifyInputForms,
    input: &SignatureVerifyInput,
) -> InternalMlDsa87VerifyProductReturn {
    match concrete
        .declaration
        .operation_entropy_requirement(SignatureOperationKind::Verify)
    {
        MlDsa87OperationEntropyRequirement::DeterministicVerification => {}
        MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
            expected_output_forms,
            ..
        } => {
            return Err(MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                    actual_form: expected_output_forms.random_bytes,
                },
            }));
        }
    }

    if verify_input_forms.verifying_key_form != concrete.declaration.emitted_verifying_key_form() {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::DisallowedVerifyingKeyForm {
                key_form: verify_input_forms.verifying_key_form,
            },
        }));
    }
    if verify_input_forms.signature_form != concrete.declaration.emitted_signature_form() {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::DisallowedDigitalSignatureForm {
                signature_form: verify_input_forms.signature_form,
            },
        }));
    }

    let verifying_key_view = input
        .verifying_key
        .decode_receipt(VerifyingKeyReceiptParams {
            accepted_form: verify_input_forms.verifying_key_form,
        })
        .map_err(|err| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::SignatureDeclaration(err),
            })
        })?;
    let message_view = input
        .message
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: verify_input_forms.message_form,
        })
        .map_err(|err| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::SignatureDeclaration(err),
            })
        })?;
    let signature_view = input
        .signature
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: verify_input_forms.signature_form,
        })
        .map_err(|err| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::SignatureDeclaration(err),
            })
        })?;

    let _accepted_provenance = accept_signature_forms(
        &SignatureAcceptanceDeps {},
        SignatureAcceptanceParams {
            declaration: concrete.declaration.family_declaration().clone(),
            plan_params: params.plan_params.clone(),
            collaborator_set: concrete.declaration.collaborator_set(),
        },
        SignatureAcceptancePayload {
            input_forms: SignatureInputForms::Verify(verify_input_forms),
            protocol_binding: None,
            provenance: Some(SignatureKeyProvenance {
                active_key_commitment: verifying_key_view.key_commitment,
                signature_signer_commitment: Some(signature_view.signer_key_commitment),
                composite_components: verifying_key_view.composite_component_commitments,
                peer_standalone_key_commitments: BTreeSet::new(),
                peer_composite_component_commitments: BTreeSet::new(),
            }),
        },
    )
    .map_err(|refusal| {
        MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::SignatureAcceptance(refusal),
        })
    })?;

    if signature_view.layer_role != message_view.layer_role
        || message_view.layer_role != params.plan_params.layer_role()
        || !concrete
            .declaration
            .admits_layer_role(signature_view.layer_role)
    {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::DisallowedLayerRole {
                layer_role: signature_view.layer_role,
            },
        }));
    }

    let ctx_len = message_view.domain_context.len();
    if signature_view.context_policy != message_view.context_policy
        || !params
            .plan_params
            .declared_context_bounds()
            .contains(ctx_len)
        || !concrete
            .declaration
            .context_byte_bounds(message_view.context_policy)
            .contains(ctx_len)
    {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
                context_policy: message_view.context_policy,
                actual_bytes: ctx_len,
            },
        }));
    }

    let pk_len = verifying_key_view.public_key_bytes.len();
    let pk_array: [u8; ML_DSA_87_VERIFYING_KEY_BYTES] = verifying_key_view
        .public_key_bytes
        .try_into()
        .map_err(|_| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::VerifyingKeyByteWidth {
                    actual_bytes: pk_len,
                },
            })
        })?;

    let sig_bounds = signature_byte_bounds_for_scheme(ML_DSA_87_SCHEME_ID);
    let sig_len = signature_view.signature_bytes.len();
    if sig_len < sig_bounds.min_bytes || sig_len > sig_bounds.max_bytes {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::SignatureByteWidth {
                actual_bytes: sig_len,
            },
        }));
    }
    let sig_array: [u8; ML_DSA_87_SIGNATURE_BYTE_LENGTH] =
        signature_view.signature_bytes.try_into().map_err(|_| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::SignatureByteWidth {
                    actual_bytes: sig_len,
                },
            })
        })?;

    let expected_commitment =
        super::compute_verifying_key_commitment(&concrete.declaration, &pk_array)?;
    if expected_commitment != verifying_key_view.key_commitment {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            },
        }));
    }

    let InternalMlDsa87CryptographicVerifyOk = verify_fips204_signature(
        pk_array,
        sig_array,
        &message_view.message_bytes,
        &message_view.domain_context,
        message_view.layer_role,
        message_view.context_policy,
    )?;

    SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
        form_descriptor: concrete.declaration.emitted_verification_form(),
        view: SignatureVerificationView {
            scheme_id: concrete.declaration.scheme_id(),
            layer_role: message_view.layer_role,
            context_policy: message_view.context_policy,
            verified_key_commitment: verifying_key_view.key_commitment,
            replay_binding: message_view.replay_binding,
        },
    })
    .map_err(|err| {
        MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::SignatureDeclaration(err),
        })
    })
}

pub(super) fn execute_verify<'a>(
    concrete: &'a MlDsa87SignatureConcrete,
    params: SignatureVerifyParams,
    payload: SignatureVerifyPayload,
) -> SignatureVerifyFuture<'a> {
    let span = build_verify_span(
        &payload.idempotency_key,
        concrete.member_identifier(),
        params.plan_params.layer_role(),
    );
    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let SignatureVerifyPayload {
                idempotency_key,
                input,
            } = payload;
            let verifying_key_form = input.verifying_key.form_descriptor();
            let message_form = input.message.form_descriptor();
            let signature_form = input.signature.form_descriptor();
            let verify_input_forms = SignatureVerifyInputForms {
                verifying_key_form,
                message_form,
                signature_form,
            };
            let telemetry_ctx = VerifyTelemetryContext {
                member_identifier: concrete.member_identifier(),
                layer_role: params.plan_params.layer_role(),
                verifying_key_form,
                message_form,
                signature_form,
            };

            if let Err(refusal) = accept_signature_forms(
                &SignatureAcceptanceDeps {},
                SignatureAcceptanceParams {
                    declaration: concrete.declaration.family_declaration().clone(),
                    plan_params: params.plan_params.clone(),
                    collaborator_set: concrete.declaration.collaborator_set(),
                },
                SignatureAcceptancePayload {
                    input_forms: SignatureInputForms::Verify(verify_input_forms),
                    protocol_binding: None,
                    provenance: None,
                },
            ) {
                let expected_slot = map_verify_refusal_slot(&refusal);
                let sig_err = SignatureError::new(SignatureErrorParams {
                    member_identifier: concrete.member_identifier(),
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::Verify {
                        disposition: SignatureDisposition::ValueRefusal,
                        cause: SignatureVerifyCause::ReceiptFormRefusal { expected_slot },
                    },
                });
                emit_verify_err_event(&telemetry_ctx, &sig_err, timer.elapsed_micros());
                return Err(sig_err);
            }

            match verify_after_pre_decode(concrete, &params, verify_input_forms, &input) {
                Ok(receipt) => {
                    emit_verify_ok_event(
                        &telemetry_ctx,
                        receipt.form_descriptor(),
                        timer.elapsed_micros(),
                    );
                    Ok(receipt)
                }
                Err(member_err) => {
                    let sig_err = member_err.into_verify_signature_error(
                        MlDsa87VerifyErrorConversionParams {
                            declaration: &concrete.declaration,
                            stage_idempotency_key: Some(idempotency_key),
                        },
                    );
                    emit_verify_err_event(&telemetry_ctx, &sig_err, timer.elapsed_micros());
                    Err(sig_err)
                }
            }
        }
        .instrument(span),
    )
}
