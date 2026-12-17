//! `DigestBytes64` and `ExpandXof` receipt-decoding, single-use output-emission commitment, and `KMAC256` stream
//! helpers for [`super::test_reference_port::ReferenceTestHashingPort`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingByteInputParams, DecodeHashingSecretInputParams,
    DecodeHashingSingleUseInputParams, HashingByteInputProduct, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestView, HashingDigestOutput,
    HashingDigestOutputForm, HashingDigestSourceInput, HashingDomainTag, HashingIdentifier,
    HashingOperationKind, HashingOutput, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputView,
    HashingSingleUseInputProduct, HashingXofOutputEnvelope, HashingXofOutputEnvelopeForm,
    HashingXofOutputForm, HashingXofOutputProduct, HashingXofOutputProductConstructorParams,
    HashingXofOutputView,
};
use crate::error::HashingError;
use crate::port::HashingPortReturn;

use super::test_reference_port::{expand_kmac_bytes, kmac_stream_64, member_value_refusal};

fn decode_digest_inputs(
    id: HashingIdentifier,
    operation: HashingOperationKind,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
) -> Result<(Vec<u8>, Option<HashingSingleUseInputProduct>), HashingError> {
    let mut transcript = Vec::new();
    if let Some(prefix_prod) = public_prefix {
        let accepted_form = prefix_prod.form();
        match prefix_prod.decode_receipt(DecodeHashingByteInputParams { accepted_form }) {
            Ok(ok) => {
                let prefix_len =
                    u32::try_from(ok.view.payload_bytes.len()).expect("prefix length fits in u32");
                transcript.extend_from_slice(&prefix_len.to_le_bytes());
                transcript.extend_from_slice(&ok.view.payload_bytes);
            }
            Err(_) => {
                let recovered = source
                    .into_unconsumed_single_use_wrapper()
                    .into_iter()
                    .collect();
                return Err(member_value_refusal(id, operation, 520, recovered));
            }
        }
    }
    let su_to_commit = match source {
        HashingDigestSourceInput::PublicBytes(prod) => {
            let accepted_form = prod.form();
            let ok = prod
                .decode_receipt(DecodeHashingByteInputParams { accepted_form })
                .map_err(|_| member_value_refusal(id, operation, 521, Vec::new()))?;
            transcript.extend_from_slice(&ok.view.payload_bytes);
            None
        }
        HashingDigestSourceInput::SecretMaterial(prod) => {
            let accepted_form = prod.form();
            let ok = prod
                .decode_receipt(DecodeHashingSecretInputParams { accepted_form })
                .map_err(|_| member_value_refusal(id, operation, 522, Vec::new()))?;
            transcript.extend_from_slice(ok.view.secret_bytes.expose_secret_bytes());
            None
        }
        HashingDigestSourceInput::SingleUseMaterial(prod) => {
            let accepted_form = prod.form();
            {
                let borrowed = match prod
                    .decode_receipt(DecodeHashingSingleUseInputParams { accepted_form })
                {
                    Ok(b) => b,
                    Err(_) => {
                        return Err(member_value_refusal(
                            id,
                            operation,
                            523,
                            vec![prod.into_unconsumed_single_use_wrapper()],
                        ));
                    }
                };
                transcript.extend_from_slice(borrowed.view.single_use_input.expose_secret_bytes());
            }
            Some(prod)
        }
    };
    Ok((transcript, su_to_commit))
}

pub(super) fn handle_digest_bytes64(
    id: HashingIdentifier,
    domain_tag: &HashingDomainTag,
    digest_form: HashingDigestOutputForm,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
) -> HashingPortReturn {
    let op = HashingOperationKind::DigestBytes64;
    let (transcript, su_opt) = decode_digest_inputs(id, op, public_prefix, source)?;
    let raw = kmac_stream_64(id.name().as_bytes(), domain_tag.as_bytes(), &transcript);
    let digest = match digest_form {
        HashingDigestOutputForm::PublicDigest(form) => HashingDigestOutput::PublicDigest(
            HashingBytes64DigestProduct::try_new(HashingBytes64DigestProductConstructorParams {
                form,
                view: HashingBytes64DigestView {
                    security_tier: form.security_tier,
                    customization_mode: form.customization_mode,
                    digest_bytes: raw,
                },
            })
            .expect("valid 64B public digest"),
        ),
        HashingDigestOutputForm::SecretDigest(form) => {
            let output_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: form.output_secret_form,
                secret_bytes: raw[..BYTES64_DIGEST_BYTE_LENGTH].to_vec(),
            })
            .expect("valid 64B secret digest wrapper");
            HashingDigestOutput::SecretDigest(
                HashingSecretXofOutputProduct::try_new(
                    HashingSecretXofOutputProductConstructorParams {
                        form,
                        view: HashingSecretXofOutputView {
                            security_tier: form.security_tier,
                            customization_mode: form.customization_mode,
                            output_secret,
                        },
                    },
                )
                .expect("valid 64B secret digest product"),
            )
        }
    };
    if let Some(su_prod) = su_opt {
        su_prod
            .commit_for_output_emission()
            .map_err(|err| member_value_refusal(id, op, 524, vec![err.into_unconsumed()]))?;
    }
    Ok(HashingOutput::DigestBytes64 { digest })
}

pub(super) fn handle_expand_xof(
    id: HashingIdentifier,
    domain_tag: &HashingDomainTag,
    xof_form: HashingXofOutputEnvelopeForm,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
) -> HashingPortReturn {
    let op = HashingOperationKind::ExpandXof;
    let (transcript, su_opt) = decode_digest_inputs(id, op, public_prefix, source)?;
    let seed_digest = kmac_stream_64(id.name().as_bytes(), domain_tag.as_bytes(), &transcript);
    let xof_output = match xof_form {
        HashingXofOutputEnvelopeForm::PublicStream(HashingXofOutputForm {
            security_tier,
            customization_mode,
            output_byte_length,
        }) => {
            let out_bytes = expand_kmac_bytes(
                b"ct.ref.xof.pub.v1",
                domain_tag.as_bytes(),
                &seed_digest,
                usize::try_from(output_byte_length).expect("u32 fits in usize"),
            );
            HashingXofOutputEnvelope::PublicStream(
                HashingXofOutputProduct::try_new(HashingXofOutputProductConstructorParams {
                    form: HashingXofOutputForm {
                        security_tier,
                        customization_mode,
                        output_byte_length,
                    },
                    view: HashingXofOutputView {
                        security_tier,
                        customization_mode,
                        output_bytes: out_bytes,
                    },
                })
                .expect("valid public XOF product"),
            )
        }
        HashingXofOutputEnvelopeForm::SecretStream(form) => {
            let out_bytes = expand_kmac_bytes(
                b"ct.ref.xof.sec.v1",
                domain_tag.as_bytes(),
                &seed_digest,
                form.output_secret_form.declared_byte_length(),
            );
            let output_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: form.output_secret_form,
                secret_bytes: out_bytes,
            })
            .expect("valid secret XOF wrapper");
            HashingXofOutputEnvelope::SecretStream(
                HashingSecretXofOutputProduct::try_new(
                    HashingSecretXofOutputProductConstructorParams {
                        form,
                        view: HashingSecretXofOutputView {
                            security_tier: form.security_tier,
                            customization_mode: form.customization_mode,
                            output_secret,
                        },
                    },
                )
                .expect("valid secret XOF product"),
            )
        }
    };
    if let Some(su_prod) = su_opt {
        su_prod
            .commit_for_output_emission()
            .map_err(|err| member_value_refusal(id, op, 525, vec![err.into_unconsumed()]))?;
    }
    Ok(HashingOutput::ExpandXof { xof_output })
}
