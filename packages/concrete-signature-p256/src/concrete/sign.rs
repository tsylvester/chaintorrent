//! Private deterministic `RFC 6979` `ECDSA P-256` signing execution with pre-decode receipt
//! acceptance, single-use pre-effect move recovery, `CT-KEY-COMMIT-V1` commitment binding, and
//! secret-free `tracing` telemetry for [`super`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use signature_port::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureInputForms, SignatureSignInputForms, SignatureSigningCustodyForm,
    accept_signature_forms,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureProduct, DigitalSignatureView,
    SignatureMessageReceiptParams, SignatureOperationKind, SigningKeyReceiptParams,
    SigningMaterialSlot, SingleUseSigningMaterial,
};
use signature_port::error::SignatureError;
use signature_port::port::{
    SignatureSignFuture, SignatureSignInput, SignatureSignParams, SignatureSignPayload,
};
use tracing::Instrument as _;

use crate::declaration::{
    P256_COLLABORATOR_SET, P256_KEY_USAGE_ISOLATION, P256_SCHEME_ID, P256_SIGNATURE_FORM,
    P256_SIGNING_KEY_FORM,
};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorParams, P256IntoSignatureErrorParams,
    P256SignDeclarationStage, P256SignErrorReason,
};

use super::crypto::{
    P256SignCryptoParams, decode_p256_signing_key, sign_p256_deterministic,
    verify_signing_key_commitment,
};
use super::interface::{InternalP256CommitOutcome, InternalP256SignOutcome, P256SignatureConcrete};
use super::telemetry::{TelemetryTimer, build_concrete_span, emit_err_event, emit_ok_event};

fn make_sign_error(
    reason: P256SignErrorReason,
    unconsumed_signing_material: Option<SingleUseSigningMaterial>,
) -> Box<P256Error> {
    Box::new(P256Error::new(P256ErrorParams {
        classification: P256ErrorClassification::Sign {
            reason,
            unconsumed_signing_material,
        },
    }))
}

pub(super) fn encode_digital_signature_output(
    view: DigitalSignatureView,
    signing_material: SigningMaterialSlot,
) -> InternalP256SignOutcome {
    DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
        form_descriptor: P256_SIGNATURE_FORM,
        view,
    })
    .map_err(|source| {
        make_sign_error(
            P256SignErrorReason::SignatureDeclaration {
                stage: P256SignDeclarationStage::DigitalSignatureOutputEncode,
                source,
            },
            signing_material.into_single_use(),
        )
    })
}

pub(super) fn commit_single_use_material(
    single_use: SingleUseSigningMaterial,
    mode: SingleUseCommitMode,
) -> InternalP256CommitOutcome {
    single_use
        .commit(SingleUseCommitParams { mode })
        .map(|_receipt| ())
        .map_err(|commit_error| {
            let source = commit_error.reason().clone();
            let unconsumed = commit_error.into_unconsumed();
            make_sign_error(
                P256SignErrorReason::SignatureDeclaration {
                    stage: P256SignDeclarationStage::SingleUseMaterialCommit,
                    source,
                },
                Some(unconsumed),
            )
        })
}

fn sign_inner(
    concrete: &P256SignatureConcrete,
    params: &SignatureSignParams,
    input: SignatureSignInput,
) -> InternalP256SignOutcome {
    let SignatureSignInput {
        signing_material,
        message,
    } = input;

    let signing_key_form = signing_material.form_descriptor();
    let signing_custody_form = match &signing_material {
        SigningMaterialSlot::Persistent(_) => {
            SignatureSigningCustodyForm::for_persistent_key(signing_key_form)
        }
        SigningMaterialSlot::SingleUse(single_use) => SignatureSigningCustodyForm::SingleUse {
            single_use_form: single_use.single_use_form_descriptor(),
        },
    };
    let message_form = message.form_descriptor();

    if let Err(refusal) = accept_signature_forms(
        &SignatureAcceptanceDeps {},
        SignatureAcceptanceParams {
            declaration: concrete.member_declaration().clone(),
            plan_params: params.plan_params.clone(),
            collaborator_set: P256_COLLABORATOR_SET,
        },
        SignatureAcceptancePayload {
            input_forms: SignatureInputForms::Sign(SignatureSignInputForms {
                signing_key_form,
                signing_custody_form,
                message_form,
            }),
            protocol_binding: None,
            provenance: None,
        },
    ) {
        return Err(make_sign_error(
            P256SignErrorReason::SignatureAcceptance(refusal),
            signing_material.into_single_use(),
        ));
    }

    let signing_key_view = match signing_material.decode_receipt(SigningKeyReceiptParams {
        accepted_form: P256_SIGNING_KEY_FORM,
    }) {
        Ok(view) => view,
        Err(source) => {
            return Err(make_sign_error(
                P256SignErrorReason::SignatureDeclaration {
                    stage: P256SignDeclarationStage::SigningKeyReceiptDecode,
                    source,
                },
                signing_material.into_single_use(),
            ));
        }
    };

    let message_view = match message.decode_receipt(SignatureMessageReceiptParams {
        accepted_form: message_form,
    }) {
        Ok(view) => view,
        Err(source) => {
            return Err(make_sign_error(
                P256SignErrorReason::SignatureDeclaration {
                    stage: P256SignDeclarationStage::MessageReceiptDecode,
                    source,
                },
                signing_material.into_single_use(),
            ));
        }
    };

    let declared_bounds = params.plan_params.declared_context_bounds();
    let actual_ctx_bytes = message_view.domain_context.len();
    if !declared_bounds.contains(actual_ctx_bytes) {
        return Err(make_sign_error(
            P256SignErrorReason::DomainContextOutsideStageBounds {
                min_bytes: declared_bounds.min_bytes(),
                max_bytes: declared_bounds.max_bytes(),
                actual_bytes: actual_ctx_bytes,
            },
            signing_material.into_single_use(),
        ));
    }

    if params
        .plan_params
        .contains_disallowed_component_commitment(&signing_key_view.public_key_commitment)
    {
        return Err(make_sign_error(
            P256SignErrorReason::ExcludedKeyCommitment,
            signing_material.into_single_use(),
        ));
    }

    let signing_key = match decode_p256_signing_key(
        signing_key_view.signing_key_material.expose_secret_bytes(),
    ) {
        Ok(key) => key,
        Err(reason) => {
            return Err(make_sign_error(reason, signing_material.into_single_use()));
        }
    };

    if let Err(reason) =
        verify_signing_key_commitment(&signing_key, &signing_key_view.public_key_commitment)
    {
        return Err(make_sign_error(reason, signing_material.into_single_use()));
    }

    let signature_bytes = match sign_p256_deterministic(P256SignCryptoParams {
        signing_key: &signing_key,
        context_policy: message_view.context_policy,
        layer_role: message_view.layer_role,
        domain_context: &message_view.domain_context,
        message_bytes: &message_view.message_bytes,
    }) {
        Ok(bytes) => bytes,
        Err(reason) => {
            return Err(make_sign_error(reason, signing_material.into_single_use()));
        }
    };

    drop(signing_key);

    let output_view = DigitalSignatureView {
        scheme_id: P256_SCHEME_ID,
        usage_isolation: P256_KEY_USAGE_ISOLATION,
        layer_role: message_view.layer_role,
        context_policy: message_view.context_policy,
        signer_key_commitment: signing_key_view.public_key_commitment,
        signature_bytes,
    };

    match signing_material {
        SigningMaterialSlot::Persistent(persistent) => encode_digital_signature_output(
            output_view,
            SigningMaterialSlot::Persistent(persistent),
        ),
        SigningMaterialSlot::SingleUse(single_use) => {
            let encoded =
                match DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
                    form_descriptor: P256_SIGNATURE_FORM,
                    view: output_view,
                }) {
                    Ok(product) => product,
                    Err(source) => {
                        return Err(make_sign_error(
                            P256SignErrorReason::SignatureDeclaration {
                                stage: P256SignDeclarationStage::DigitalSignatureOutputEncode,
                                source,
                            },
                            Some(single_use),
                        ));
                    }
                };
            commit_single_use_material(single_use, SingleUseCommitMode::OutputEmission)?;
            Ok(encoded)
        }
    }
}

pub(super) fn execute_sign<'a>(
    concrete: &'a P256SignatureConcrete,
    params: SignatureSignParams,
    payload: SignatureSignPayload,
) -> SignatureSignFuture<'a> {
    let span = build_concrete_span(&payload.idempotency_key, SignatureOperationKind::Sign);
    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let SignatureSignPayload {
                idempotency_key,
                input,
            } = payload;

            match sign_inner(concrete, &params, input) {
                Ok(product) => {
                    emit_ok_event(
                        SignatureOperationKind::Sign,
                        P256_SIGNATURE_FORM.name(),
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
                        SignatureOperationKind::Sign,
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
