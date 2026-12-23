//! Private Category 5 `FIPS 204` `ML-DSA-87` signing execution over `CT-KEY-COMMIT-V1` `cSHAKE256-512` key-commitment verification, injected `entropy-port`, `Zeroizing` secret buffers, post-decode `S40` provenance enforcement, and single-use `OutputEmission` commit for [`super`] (`CR-03@v2`, `E93`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitParams;
use entropy_port::call::EntropyCallParams;
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyInput, EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use fips204::ml_dsa_87::{KG, PrivateKey};
use fips204::traits::{KeyGen, SerDes, Signer};
use signature_port::acceptance::{
    SignatureAcceptanceDeps, SignatureAcceptanceParams, SignatureAcceptancePayload,
    SignatureCompositionRefusal, SignatureInputForms, SignatureKeyProvenance,
    SignatureSignInputForms, SignatureSigningCustodyForm, accept_signature_forms,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureProduct, DigitalSignatureView,
    SignatureMessageReceiptParams, SignatureOperationKind, SignatureSignInputSlot,
    SigningKeyReceiptParams, SigningMaterialSlot,
};
use signature_port::error::{
    SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause,
};
use signature_port::port::{
    SignatureSignFuture, SignatureSignInput, SignatureSignParams, SignatureSignPayload,
};
use tracing::Instrument;
use zeroize::Zeroizing;

use crate::declaration::{
    ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES, ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
    ML_DSA_87_INNER_ENTROPY_DRAW_FORM, ML_DSA_87_INNER_ENTROPY_REQUEST_FORM,
    ML_DSA_87_SEED_SIGNING_KEY_BYTES, ML_DSA_87_SINGLE_USE_COMMIT_MODE,
    MlDsa87OperationEntropyRequirement,
};
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParams, MlDsa87ErrorReason, MlDsa87SignErrorConversionParams,
    MlDsa87SigningKeyDescriptorNarrowing, MlDsa87SigningKeyEncoding,
};

use super::interface::{
    InternalMlDsa87HedgedRndReturn, InternalMlDsa87PrivateKeyReturn,
    InternalMlDsa87ReconstructedSigningKey, InternalMlDsa87SignProductReturn,
    InternalMlDsa87SignatureBytesReturn, ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL,
    MlDsa87SignatureConcrete,
};
use super::telemetry::{
    SignTelemetryContext, TelemetryTimer, build_sign_span, emit_sign_err_event, emit_sign_ok_event,
};

const fn map_sign_refusal_slot(refusal: &SignatureCompositionRefusal) -> SignatureSignInputSlot {
    match refusal {
        SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedMessageForm { .. }
        | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. } => {
            SignatureSignInputSlot::MessageTranscript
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
        | SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. }
        | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. }
        | SignatureCompositionRefusal::ZeroProvenanceCommitment
        | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
        | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. }
        | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
            SignatureSignInputSlot::SigningKey
        }
    }
}

#[inline(never)]
fn reconstruct_private_key(
    key_encoding: MlDsa87SigningKeyEncoding,
    raw_key_bytes: &[u8],
) -> InternalMlDsa87PrivateKeyReturn {
    let expected_bytes = key_encoding.expected_key_bytes();
    if raw_key_bytes.len() != expected_bytes {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::SigningKeyByteWidth {
                key_form: key_encoding.into_signing_key_form(),
                actual_bytes: raw_key_bytes.len(),
            },
        }));
    }
    match key_encoding {
        MlDsa87SigningKeyEncoding::Seed(_) => {
            let mut seed_buf = Zeroizing::new([0_u8; ML_DSA_87_SEED_SIGNING_KEY_BYTES]);
            seed_buf.copy_from_slice(raw_key_bytes);
            let (pk, sk) = KG::keygen_from_seed(&seed_buf);
            let derived_public_key_bytes = pk.into_bytes();
            Ok(InternalMlDsa87ReconstructedSigningKey {
                sk: Box::new(sk),
                derived_public_key_bytes,
            })
        }
        MlDsa87SigningKeyEncoding::Expanded(expanded_form) => {
            let mut sk_buf = Zeroizing::new([0_u8; ML_DSA_87_EXPANDED_PRIVATE_KEY_BYTES]);
            sk_buf.copy_from_slice(raw_key_bytes);
            let sk = PrivateKey::try_from_bytes(*sk_buf).map_err(|_| {
                MlDsa87Error::new(MlDsa87ErrorParams {
                    reason: MlDsa87ErrorReason::MalformedExpandedSigningKey {
                        key_form: expanded_form,
                    },
                })
            })?;
            let derived_public_key_bytes = sk.get_public_key().into_bytes();
            Ok(InternalMlDsa87ReconstructedSigningKey {
                sk: Box::new(sk),
                derived_public_key_bytes,
            })
        }
    }
}

#[inline(never)]
fn compute_hedged_signature_bytes(
    sk: &PrivateKey,
    rnd: &[u8; ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES],
    message_bytes: &[u8],
    domain_context: &[u8],
    key_encoding: MlDsa87SigningKeyEncoding,
    context_policy: signature_port::declaration::SignatureContextPolicy,
) -> InternalMlDsa87SignatureBytesReturn {
    sk.try_sign_with_seed(rnd, message_bytes, domain_context)
        .map(|sig_array| sig_array.to_vec())
        .map_err(|_| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::HedgedSigningRejected {
                    key_form: key_encoding.into_signing_key_form(),
                    context_policy,
                    context_bytes: domain_context.len(),
                },
            })
        })
}

async fn draw_hedged_signing_rnd(
    concrete: &MlDsa87SignatureConcrete,
    stage_idempotency_key: StageIdempotencyKey,
) -> InternalMlDsa87HedgedRndReturn {
    let (inner_identifier, inner_plan_params, expected_draw_form) = match concrete
        .declaration
        .operation_entropy_requirement(SignatureOperationKind::Sign)
    {
        MlDsa87OperationEntropyRequirement::HedgedRandomnessDraw {
            inner_identifier,
            plan_params,
            expected_output_forms,
            ..
        } => (
            inner_identifier,
            plan_params,
            expected_output_forms.random_bytes,
        ),
        MlDsa87OperationEntropyRequirement::DeterministicVerification => {
            return Err(MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                    actual_form: ML_DSA_87_INNER_ENTROPY_DRAW_FORM,
                },
            }));
        }
    };

    let child_key = stage_idempotency_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: ML_DSA_87_INNER_ENTROPY_CHILD_KEY_LABEL,
            issued_at_unix_millis: stage_idempotency_key.issued_at_unix_millis(),
        })
        .map_err(|err| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::IdempotencyPrimitive(err),
            })
        })?;

    let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: ML_DSA_87_INNER_ENTROPY_REQUEST_FORM,
        view: EntropyRequestView {
            draw_byte_length: inner_plan_params.draw_byte_length,
        },
    })
    .map_err(|err| {
        MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::EntropyDeclaration(err),
        })
    })?;

    let entropy_output = (concrete.deps.call_entropy)(
        &concrete.deps.entropy_deps,
        EntropyCallParams {
            identifier: inner_identifier,
            plan_params: inner_plan_params,
        },
        EntropyPortPayload {
            idempotency_key: child_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
        },
    )
    .await
    .map_err(|err| {
        MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::Entropy(err),
        })
    })?;

    let actual_form = entropy_output.random_bytes.form_descriptor();
    if actual_form != expected_draw_form {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::UnexpectedEntropyDrawForm { actual_form },
        }));
    }

    let draw_view = entropy_output
        .random_bytes
        .decode_receipt(expected_draw_form)
        .map_err(|err| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::EntropyDeclaration(err),
            })
        })?;

    let rnd_slice = draw_view.random_bytes.expose_secret_bytes();
    if rnd_slice.len() != ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::EntropyDrawByteWidth {
                actual_bytes: rnd_slice.len(),
            },
        }));
    }

    let mut rnd = Zeroizing::new([0_u8; ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES]);
    rnd.copy_from_slice(rnd_slice);
    Ok(rnd)
}

async fn sign_after_pre_decode(
    concrete: &MlDsa87SignatureConcrete,
    params: &SignatureSignParams,
    idempotency_key: StageIdempotencyKey,
    sign_input_forms: SignatureSignInputForms,
    input: &SignatureSignInput,
) -> InternalMlDsa87SignProductReturn {
    let key_encoding =
        match MlDsa87SigningKeyEncoding::narrow_descriptor(sign_input_forms.signing_key_form) {
            MlDsa87SigningKeyDescriptorNarrowing::Admitted(enc) => enc,
            MlDsa87SigningKeyDescriptorNarrowing::Disallowed(key_form) => {
                return Err(MlDsa87Error::new(MlDsa87ErrorParams {
                    reason: MlDsa87ErrorReason::DisallowedSigningKeyForm { key_form },
                }));
            }
        };

    let signing_key_view = input
        .signing_material
        .decode_receipt(SigningKeyReceiptParams {
            accepted_form: sign_input_forms.signing_key_form,
        })
        .map_err(|err| {
            MlDsa87Error::new(MlDsa87ErrorParams {
                reason: MlDsa87ErrorReason::SignatureDeclaration(err),
            })
        })?;

    let message_view = input
        .message
        .decode_receipt(SignatureMessageReceiptParams {
            accepted_form: sign_input_forms.message_form,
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
            input_forms: SignatureInputForms::Sign(sign_input_forms),
            protocol_binding: None,
            provenance: Some(SignatureKeyProvenance {
                active_key_commitment: signing_key_view.public_key_commitment,
                signature_signer_commitment: None,
                composite_components: signing_key_view.composite_component_commitments,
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

    if message_view.layer_role != params.plan_params.layer_role()
        || !concrete
            .declaration
            .admits_layer_role(message_view.layer_role)
    {
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::DisallowedLayerRole {
                layer_role: message_view.layer_role,
            },
        }));
    }

    let ctx_len = message_view.domain_context.len();
    if !params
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

    let public_key_commitment = signing_key_view.public_key_commitment;
    let InternalMlDsa87ReconstructedSigningKey {
        sk,
        derived_public_key_bytes,
    } = reconstruct_private_key(
        key_encoding,
        signing_key_view.signing_key_material.expose_secret_bytes(),
    )?;
    drop(signing_key_view);

    let expected_commitment =
        super::compute_verifying_key_commitment(&concrete.declaration, &derived_public_key_bytes)?;
    if expected_commitment != public_key_commitment {
        drop(sk);
        return Err(MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Sign,
            },
        }));
    }

    let rnd = draw_hedged_signing_rnd(concrete, idempotency_key).await?;
    let signature_bytes = compute_hedged_signature_bytes(
        &sk,
        &rnd,
        &message_view.message_bytes,
        &message_view.domain_context,
        key_encoding,
        message_view.context_policy,
    )?;
    drop(rnd);
    drop(sk);

    DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
        form_descriptor: concrete.declaration.emitted_signature_form(),
        view: DigitalSignatureView {
            scheme_id: concrete.declaration.scheme_id(),
            usage_isolation: concrete.declaration.key_usage_isolation(),
            layer_role: message_view.layer_role,
            context_policy: message_view.context_policy,
            signer_key_commitment: public_key_commitment,
            signature_bytes,
        },
    })
    .map_err(|err| {
        MlDsa87Error::new(MlDsa87ErrorParams {
            reason: MlDsa87ErrorReason::SignatureDeclaration(err),
        })
    })
}

pub(super) fn execute_sign<'a>(
    concrete: &'a MlDsa87SignatureConcrete,
    params: SignatureSignParams,
    payload: SignatureSignPayload,
) -> SignatureSignFuture<'a> {
    let span = build_sign_span(
        &payload.idempotency_key,
        concrete.member_identifier(),
        params.plan_params.layer_role(),
    );
    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let SignatureSignPayload {
                idempotency_key,
                input,
            } = payload;
            let signing_key_form = input.signing_material.form_descriptor();
            let message_form = input.message.form_descriptor();
            let signing_custody_form = match &input.signing_material {
                SigningMaterialSlot::Persistent(_) => {
                    SignatureSigningCustodyForm::for_persistent_key(signing_key_form)
                }
                SigningMaterialSlot::SingleUse(_) => {
                    SignatureSigningCustodyForm::for_single_use_key(signing_key_form)
                }
            };
            let sign_input_forms = SignatureSignInputForms {
                signing_key_form,
                signing_custody_form,
                message_form,
            };
            let telemetry_ctx = SignTelemetryContext {
                member_identifier: concrete.member_identifier(),
                layer_role: params.plan_params.layer_role(),
                signing_key_form,
                message_form,
            };

            if let Err(refusal) = accept_signature_forms(
                &SignatureAcceptanceDeps {},
                SignatureAcceptanceParams {
                    declaration: concrete.declaration.family_declaration().clone(),
                    plan_params: params.plan_params.clone(),
                    collaborator_set: concrete.declaration.collaborator_set(),
                },
                SignatureAcceptancePayload {
                    input_forms: SignatureInputForms::Sign(sign_input_forms),
                    protocol_binding: None,
                    provenance: None,
                },
            ) {
                let expected_slot = map_sign_refusal_slot(&refusal);
                let sig_err = SignatureError::new(SignatureErrorParams {
                    member_identifier: concrete.member_identifier(),
                    stage_idempotency_key: Some(idempotency_key),
                    classification: SignatureErrorClassification::SignPreEffect {
                        disposition: SignaturePreEffectDisposition::ValueRefusal,
                        cause: SignatureRecoverableSignCause::ReceiptFormRefusal { expected_slot },
                        unconsumed_signing_material: input.signing_material.into_single_use(),
                    },
                });
                emit_sign_err_event(&telemetry_ctx, &sig_err, timer.elapsed_micros());
                return Err(sig_err);
            }

            let signature_product = match sign_after_pre_decode(
                concrete,
                &params,
                idempotency_key,
                sign_input_forms,
                &input,
            )
            .await
            {
                Ok(product) => product,
                Err(member_err) => {
                    let sig_err =
                        member_err.into_sign_signature_error(MlDsa87SignErrorConversionParams {
                            declaration: &concrete.declaration,
                            stage_idempotency_key: Some(idempotency_key),
                            unconsumed_signing_material: input.signing_material.into_single_use(),
                        });
                    emit_sign_err_event(&telemetry_ctx, &sig_err, timer.elapsed_micros());
                    return Err(sig_err);
                }
            };

            if let Some(single_use) = input.signing_material.into_single_use()
                && let Err(commit_err) = single_use.commit(SingleUseCommitParams {
                    mode: ML_DSA_87_SINGLE_USE_COMMIT_MODE,
                })
            {
                let reason = commit_err.reason().clone();
                let unconsumed = commit_err.into_unconsumed();
                let sig_err = MlDsa87Error::new(MlDsa87ErrorParams {
                    reason: MlDsa87ErrorReason::SignatureDeclaration(reason),
                })
                .into_sign_signature_error(MlDsa87SignErrorConversionParams {
                    declaration: &concrete.declaration,
                    stage_idempotency_key: Some(idempotency_key),
                    unconsumed_signing_material: Some(unconsumed),
                });
                emit_sign_err_event(&telemetry_ctx, &sig_err, timer.elapsed_micros());
                return Err(sig_err);
            }

            emit_sign_ok_event(
                &telemetry_ctx,
                signature_product.form_descriptor(),
                timer.elapsed_micros(),
            );
            Ok(signature_product)
        }
        .instrument(span),
    )
}
