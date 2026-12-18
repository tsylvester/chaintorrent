//! Internal policy, `hashing-port` form acceptance, boundary product encoding, `call_hashing` dispatch, and receipt decoding for [`super::derive_context_material`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use hashing_port::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams,
    DecodeHashingSecretXofOutputParams, DecodeHashingXofOutputParams, HashingByteInputForm,
    HashingByteInputProduct, HashingByteInputProductConstructorParams, HashingByteInputRole,
    HashingByteInputView, HashingBytes64DigestForm, HashingCustomizationMode,
    HashingDeclarationError, HashingDigestOutput, HashingDigestSourceForm,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams, HashingInput,
    HashingInputForm, HashingOutput, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputView, HashingSecretXofOutputForm,
    HashingSecurityTier, HashingSingleUseInputForm, HashingSingleUseInputProduct,
    HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
    HashingStagePlanParams, HashingXofOutputEnvelope, HashingXofOutputForm, HashingXofOutputTarget,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::interface::{
    DerivationHashingSource, DerivationTranscriptRequest, DeriveContextMaterialDeps,
    DeriveContextMaterialError, DeriveContextMaterialErrorConstructorParams,
    DeriveContextMaterialFailureReason, DeriveContextMaterialParams, DeriveContextMaterialPayload,
    DeriveContextMaterialReturn, DeriveContextMaterialSuccessReturn,
};

const TRANSCRIPT_MAX_PAYLOAD_BYTES_U32: u32 = 512;

fn refuse_with_payload(
    reason: DeriveContextMaterialFailureReason,
    payload: DeriveContextMaterialPayload,
) -> DeriveContextMaterialError {
    DeriveContextMaterialError::new(DeriveContextMaterialErrorConstructorParams {
        reason,
        unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
    })
}

pub(super) fn execute_derive_context_material(
    deps: &DeriveContextMaterialDeps,
    params: DeriveContextMaterialParams,
    payload: DeriveContextMaterialPayload,
) -> DeriveContextMaterialReturn {
    let validated_form = match params.expected_context_form.validate() {
        Ok(form) => form,
        Err(err) => {
            return Err(refuse_with_payload(
                DeriveContextMaterialFailureReason::ContextValidation(err),
                payload,
            ));
        }
    };

    let actual_form = payload.context.form();
    if actual_form != validated_form {
        return Err(refuse_with_payload(
            DeriveContextMaterialFailureReason::ContextFormMismatch {
                expected_form: validated_form,
                actual_form,
            },
            payload,
        ));
    }

    match (
        params.request.requires_confidential_source(),
        &payload.source,
    ) {
        (true, DerivationHashingSource::TranscriptOnly) => {
            return Err(refuse_with_payload(
                DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret,
                payload,
            ));
        }
        (
            false,
            DerivationHashingSource::ConfidentialSeed(_)
            | DerivationHashingSource::SingleUseInput(_),
        ) => {
            return Err(refuse_with_payload(
                DeriveContextMaterialFailureReason::ConfidentialSourceRequiresSecretRequest,
                payload,
            ));
        }
        (false, DerivationHashingSource::TranscriptOnly)
        | (
            true,
            DerivationHashingSource::ConfidentialSeed(_)
            | DerivationHashingSource::SingleUseInput(_),
        ) => {}
    }

    match params.request {
        DerivationTranscriptRequest::PublicDigest64 => {}
        DerivationTranscriptRequest::PublicXofStream { output_byte_length } => {
            let actual_bytes = usize::try_from(output_byte_length).unwrap_or(usize::MAX);
            if actual_bytes == 0 || actual_bytes > MAX_HASHING_XOF_OUTPUT_BYTES {
                return Err(refuse_with_payload(
                    DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds {
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                        actual_bytes,
                    },
                    payload,
                ));
            }
        }
        DerivationTranscriptRequest::SecretDigest64 { output_secret_form } => {
            if output_secret_form.custody_class() == SecretCustodyClass::CustodyProtected {
                return Err(refuse_with_payload(
                    DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                        material_kind: output_secret_form.material_kind(),
                    },
                    payload,
                ));
            }
            let actual_bytes = output_secret_form.declared_byte_length();
            if actual_bytes != BYTES64_DIGEST_BYTE_LENGTH {
                return Err(refuse_with_payload(
                    DeriveContextMaterialFailureReason::SecretDigestWidthMismatch {
                        expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                        actual_bytes,
                    },
                    payload,
                ));
            }
        }
        DerivationTranscriptRequest::SecretXofMaterial { output_secret_form } => {
            if output_secret_form.custody_class() == SecretCustodyClass::CustodyProtected {
                return Err(refuse_with_payload(
                    DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                        material_kind: output_secret_form.material_kind(),
                    },
                    payload,
                ));
            }
            let actual_bytes = output_secret_form.declared_byte_length();
            if actual_bytes == 0 || actual_bytes > MAX_HASHING_SECRET_XOF_OUTPUT_BYTES {
                return Err(refuse_with_payload(
                    DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds {
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
                        actual_bytes,
                    },
                    payload,
                ));
            }
        }
    }

    let Some(member) = deps.hashing.members.get(&params.hashing_identifier) else {
        return Err(refuse_with_payload(
            DeriveContextMaterialFailureReason::UnselectedHashingMember {
                identifier: params.hashing_identifier,
            },
            payload,
        ));
    };
    if member.declaration.identifier() != params.hashing_identifier {
        return Err(refuse_with_payload(
            DeriveContextMaterialFailureReason::UnselectedHashingMember {
                identifier: params.hashing_identifier,
            },
            payload,
        ));
    }

    let required_tier = validated_form.required_hashing_security_tier();
    let member_tier = member.declaration.security_tier();
    if required_tier == HashingSecurityTier::PostQuantumCategory5
        && member_tier != HashingSecurityTier::PostQuantumCategory5
    {
        return Err(refuse_with_payload(
            DeriveContextMaterialFailureReason::SecurityTierBelowContextRequirement {
                required_tier,
                member_tier,
            },
            payload,
        ));
    }

    let domain_tag = match HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: validated_form.role().domain_customization_tag().to_vec(),
    }) {
        Ok(tag) => tag,
        Err(err) => {
            return Err(refuse_with_payload(
                DeriveContextMaterialFailureReason::HashingDeclaration(err),
                payload,
            ));
        }
    };

    let transcript_byte_form = HashingByteInputForm {
        input_role: HashingByteInputRole::DomainMessage,
        max_payload_bytes: TRANSCRIPT_MAX_PAYLOAD_BYTES_U32,
    };

    let (public_prefix_form, source_form) = match &payload.source {
        DerivationHashingSource::TranscriptOnly => (
            None,
            HashingDigestSourceForm::PublicBytes(transcript_byte_form),
        ),
        DerivationHashingSource::ConfidentialSeed(secret) => (
            Some(transcript_byte_form),
            HashingDigestSourceForm::SecretMaterial(HashingSecretInputForm {
                secret_form: secret.form_descriptor(),
            }),
        ),
        DerivationHashingSource::SingleUseInput(wrapper) => (
            Some(transcript_byte_form),
            HashingDigestSourceForm::SingleUseMaterial(HashingSingleUseInputForm {
                single_use_form: wrapper.form_descriptor(),
            }),
        ),
    };

    let (stage_params, input_form) = match params.request {
        DerivationTranscriptRequest::PublicDigest64 => (
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: member_tier,
                domain_tag,
                secret_output_form: None,
            },
            HashingInputForm::DigestBytes64 {
                public_prefix: public_prefix_form,
                source: source_form,
            },
        ),
        DerivationTranscriptRequest::SecretDigest64 { output_secret_form } => (
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: member_tier,
                domain_tag,
                secret_output_form: Some(output_secret_form),
            },
            HashingInputForm::DigestBytes64 {
                public_prefix: public_prefix_form,
                source: source_form,
            },
        ),
        DerivationTranscriptRequest::PublicXofStream { output_byte_length } => (
            HashingStagePlanParams::ExpandXof {
                expected_security_tier: member_tier,
                domain_tag,
                output_target: HashingXofOutputTarget::PublicBytes { output_byte_length },
            },
            HashingInputForm::ExpandXof {
                public_prefix: public_prefix_form,
                source: source_form,
            },
        ),
        DerivationTranscriptRequest::SecretXofMaterial { output_secret_form } => (
            HashingStagePlanParams::ExpandXof {
                expected_security_tier: member_tier,
                domain_tag,
                output_target: HashingXofOutputTarget::SecretMaterial { output_secret_form },
            },
            HashingInputForm::ExpandXof {
                public_prefix: public_prefix_form,
                source: source_form,
            },
        ),
    };

    if let Err(refusal) = accept_hashing_forms(
        &HashingAcceptanceDeps,
        HashingAcceptanceParams {
            member_declaration: member.declaration.clone(),
            stage_params: stage_params.clone(),
        },
        HashingAcceptancePayload { input_form },
    ) {
        return Err(refuse_with_payload(
            DeriveContextMaterialFailureReason::HashingAcceptance(refusal),
            payload,
        ));
    }

    let DeriveContextMaterialPayload {
        idempotency_key,
        context,
        source,
    } = payload;

    let transcript_product =
        match HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: transcript_byte_form,
            view: HashingByteInputView {
                input_role: HashingByteInputRole::DomainMessage,
                payload_bytes: context.canonical_transcript_bytes().to_vec(),
            },
        }) {
            Ok(product) => product,
            Err(err) => {
                return Err(DeriveContextMaterialError::new(
                    DeriveContextMaterialErrorConstructorParams {
                        reason: DeriveContextMaterialFailureReason::HashingDeclaration(err),
                        unconsumed_single_use_inputs: source.into_unconsumed_single_use_wrappers(),
                    },
                ));
            }
        };

    let (public_prefix, digest_source) = match source {
        DerivationHashingSource::TranscriptOnly => (
            None,
            HashingDigestSourceInput::PublicBytes(transcript_product),
        ),
        DerivationHashingSource::ConfidentialSeed(secret) => {
            let secret_form = secret.form_descriptor();
            let secret_product = match HashingSecretInputProduct::try_new(
                HashingSecretInputProductConstructorParams {
                    form: HashingSecretInputForm { secret_form },
                    view: HashingSecretInputView {
                        secret_bytes: secret,
                    },
                },
            ) {
                Ok(product) => product,
                Err(err) => {
                    return Err(DeriveContextMaterialError::new(
                        DeriveContextMaterialErrorConstructorParams {
                            reason: DeriveContextMaterialFailureReason::HashingDeclaration(err),
                            unconsumed_single_use_inputs: Vec::new(),
                        },
                    ));
                }
            };
            (
                Some(transcript_product),
                HashingDigestSourceInput::SecretMaterial(secret_product),
            )
        }
        DerivationHashingSource::SingleUseInput(wrapper) => {
            let single_use_form = wrapper.form_descriptor();
            let single_use_product = match HashingSingleUseInputProduct::try_new(
                HashingSingleUseInputProductConstructorParams {
                    form: HashingSingleUseInputForm { single_use_form },
                    view: HashingSingleUseInputView {
                        single_use_input: wrapper,
                    },
                },
            ) {
                Ok(product) => product,
                Err(encode_err) => {
                    let reason = DeriveContextMaterialFailureReason::HashingDeclaration(
                        encode_err.reason().clone(),
                    );
                    let recovered = encode_err.into_unconsumed_input();
                    return Err(DeriveContextMaterialError::new(
                        DeriveContextMaterialErrorConstructorParams {
                            reason,
                            unconsumed_single_use_inputs: vec![recovered],
                        },
                    ));
                }
            };
            (
                Some(transcript_product),
                HashingDigestSourceInput::SingleUseMaterial(single_use_product),
            )
        }
    };

    let hashing_input = match params.request {
        DerivationTranscriptRequest::PublicDigest64
        | DerivationTranscriptRequest::SecretDigest64 { .. } => HashingInput::DigestBytes64 {
            public_prefix,
            source: digest_source,
        },
        DerivationTranscriptRequest::PublicXofStream { .. }
        | DerivationTranscriptRequest::SecretXofMaterial { .. } => HashingInput::ExpandXof {
            public_prefix,
            source: digest_source,
        },
    };

    let hashing_output = match call_hashing(
        &deps.hashing,
        HashingCallParams {
            identifier: params.hashing_identifier,
            plan_params: stage_params,
        },
        HashingPortPayload {
            idempotency_key,
            envelope: HashingInvocationEnvelope::Fresh(hashing_input),
        },
    ) {
        Ok(output) => output,
        Err(hashing_err) => {
            return Err(DeriveContextMaterialError::new(
                DeriveContextMaterialErrorConstructorParams {
                    reason: DeriveContextMaterialFailureReason::HashingCall(hashing_err),
                    unconsumed_single_use_inputs: Vec::new(),
                },
            ));
        }
    };

    decode_derived_output(params.request, member_tier, hashing_output)
}

fn decode_derived_output(
    request: DerivationTranscriptRequest,
    member_tier: HashingSecurityTier,
    hashing_output: HashingOutput,
) -> DeriveContextMaterialReturn {
    match (request, hashing_output) {
        (
            DerivationTranscriptRequest::PublicDigest64,
            HashingOutput::DigestBytes64 {
                digest: HashingDigestOutput::PublicDigest(product),
            },
        ) => {
            let decoded = product
                .decode_receipt(DecodeHashingBytes64DigestParams {
                    accepted_form: HashingBytes64DigestForm {
                        security_tier: member_tier,
                        customization_mode: HashingCustomizationMode::DomainSeparated,
                    },
                })
                .map_err(|err| {
                    DeriveContextMaterialError::new(DeriveContextMaterialErrorConstructorParams {
                        reason: DeriveContextMaterialFailureReason::HashingDeclaration(err),
                        unconsumed_single_use_inputs: Vec::new(),
                    })
                })?;
            Ok(DeriveContextMaterialSuccessReturn::PublicDigest(
                decoded.view.digest_bytes,
            ))
        }
        (
            DerivationTranscriptRequest::PublicXofStream { output_byte_length },
            HashingOutput::ExpandXof {
                xof_output: HashingXofOutputEnvelope::PublicStream(product),
            },
        ) => {
            let decoded = product
                .decode_receipt(DecodeHashingXofOutputParams {
                    accepted_form: HashingXofOutputForm {
                        security_tier: member_tier,
                        customization_mode: HashingCustomizationMode::DomainSeparated,
                        output_byte_length,
                    },
                })
                .map_err(|err| {
                    DeriveContextMaterialError::new(DeriveContextMaterialErrorConstructorParams {
                        reason: DeriveContextMaterialFailureReason::HashingDeclaration(err),
                        unconsumed_single_use_inputs: Vec::new(),
                    })
                })?;
            Ok(DeriveContextMaterialSuccessReturn::PublicStream(
                decoded.view.output_bytes,
            ))
        }
        (
            DerivationTranscriptRequest::SecretDigest64 { output_secret_form },
            HashingOutput::DigestBytes64 {
                digest: HashingDigestOutput::SecretDigest(product),
            },
        )
        | (
            DerivationTranscriptRequest::SecretXofMaterial { output_secret_form },
            HashingOutput::ExpandXof {
                xof_output: HashingXofOutputEnvelope::SecretStream(product),
            },
        ) => {
            let decoded = product
                .decode_receipt(DecodeHashingSecretXofOutputParams {
                    accepted_form: HashingSecretXofOutputForm {
                        security_tier: member_tier,
                        customization_mode: HashingCustomizationMode::DomainSeparated,
                        output_secret_form,
                    },
                })
                .map_err(|err| {
                    DeriveContextMaterialError::new(DeriveContextMaterialErrorConstructorParams {
                        reason: DeriveContextMaterialFailureReason::HashingDeclaration(err),
                        unconsumed_single_use_inputs: Vec::new(),
                    })
                })?;
            Ok(DeriveContextMaterialSuccessReturn::ConfidentialMaterial(
                decoded.view.output_secret,
            ))
        }
        (
            DerivationTranscriptRequest::PublicDigest64
            | DerivationTranscriptRequest::PublicXofStream { .. }
            | DerivationTranscriptRequest::SecretDigest64 { .. }
            | DerivationTranscriptRequest::SecretXofMaterial { .. },
            HashingOutput::CommitMerkle { .. }
            | HashingOutput::ExtractVerifiedSlice { .. }
            | HashingOutput::VerifySliceProof { .. }
            | HashingOutput::AnswerCustodyChallenge { .. }
            | HashingOutput::AuditCustodyResponse { .. }
            | HashingOutput::DigestBytes64 { .. }
            | HashingOutput::ExpandXof { .. },
        ) => Err(DeriveContextMaterialError::new(
            DeriveContextMaterialErrorConstructorParams {
                reason: DeriveContextMaterialFailureReason::HashingDeclaration(
                    HashingDeclarationError::FormDescriptorMismatch,
                ),
                unconsumed_single_use_inputs: Vec::new(),
            },
        )),
    }
}
