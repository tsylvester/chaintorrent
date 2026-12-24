//! Concrete `DigestBytes64` and `ExpandXof` operation handlers over private `blake3::Hasher` with
//! injective `DomainSeparated` key derivation, RAII scrubbing of confidential hashers/buffers, and
//! decode-before-commit `SingleUseWrapper` recovery for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingByteInputParams, DecodeHashingSecretInputParams,
    DecodeHashingSingleUseInputParams, HashingByteInputProduct, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestView,
    HashingCustomizationMode, HashingDeclarationError, HashingDigestOutput,
    HashingDigestOutputForm, HashingDigestSourceInput, HashingDomainTag, HashingOperationKind,
    HashingOutput, HashingSecretXofOutputProduct, HashingSecretXofOutputProductConstructorParams,
    HashingSecretXofOutputView, HashingXofOutputEnvelope, HashingXofOutputEnvelopeForm,
    HashingXofOutputProduct, HashingXofOutputProductConstructorParams, HashingXofOutputView,
};
use hashing_port::error::HashingRecoverableDisposition;
use hashing_port::port::HashingPortReturn;
use zeroize::Zeroize;

use crate::error::{
    Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind,
    Blake3BaoSingleUseCommitErrorParams,
};

const DOMAIN_SEPARATED_KDF_CONTEXT: &str = "chaintorrent.blake3_bao.domain_separated.v1";

fn digest_value_refusal(
    operation: HashingOperationKind,
    kind: Blake3BaoErrorKind,
    unconsumed_single_use_inputs: Vec<SingleUseWrapper>,
) -> Blake3BaoError {
    Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind,
        unconsumed_single_use_inputs,
    })
}

fn source_into_unconsumed(source: HashingDigestSourceInput) -> Vec<SingleUseWrapper> {
    match source {
        HashingDigestSourceInput::SingleUseMaterial(prod) => {
            vec![prod.into_unconsumed_single_use_wrapper()]
        }
        HashingDigestSourceInput::PublicBytes(_) | HashingDigestSourceInput::SecretMaterial(_) => {
            Vec::new()
        }
    }
}

fn squeeze_blake3_bytes(
    domain_tag: &HashingDomainTag,
    public_prefix: Option<&[u8]>,
    source_bytes: &[u8],
    out_buf: &mut [u8],
) -> Result<(), Blake3BaoErrorKind> {
    let mut hasher = match domain_tag.customization_mode() {
        HashingCustomizationMode::Uncustomized => {
            let mut h = blake3::Hasher::new();
            if let Some(prefix) = public_prefix {
                h.update(prefix);
            }
            h
        }
        HashingCustomizationMode::DomainSeparated => {
            let tag_bytes = domain_tag.as_bytes();
            let tag_len_u32 = u32::try_from(tag_bytes.len()).map_err(|_| {
                Blake3BaoErrorKind::HashingDeclaration(
                    HashingDeclarationError::ViewDoesNotMatchForm,
                )
            })?;
            let mut kdf = blake3::Hasher::new_derive_key(DOMAIN_SEPARATED_KDF_CONTEXT);
            kdf.update(&tag_len_u32.to_le_bytes());
            kdf.update(tag_bytes);
            let mut domain_key = *kdf.finalize().as_bytes();
            kdf.zeroize();

            let mut h = blake3::Hasher::new_keyed(&domain_key);
            domain_key.zeroize();

            match public_prefix {
                Some(prefix) => {
                    let prefix_len_u64 = u64::try_from(prefix.len()).map_err(|_| {
                        Blake3BaoErrorKind::HashingDeclaration(
                            HashingDeclarationError::ViewDoesNotMatchForm,
                        )
                    })?;
                    h.update(&[1_u8]);
                    h.update(&prefix_len_u64.to_le_bytes());
                    h.update(prefix);
                }
                None => {
                    h.update(&[0_u8]);
                }
            }
            h
        }
    };

    hasher.update(source_bytes);
    let mut reader = hasher.finalize_xof();
    reader.fill(out_buf);
    reader.zeroize();
    hasher.zeroize();
    Ok(())
}

fn build_secret_wrapper_from_squeeze(
    domain_tag: &HashingDomainTag,
    public_prefix: Option<&[u8]>,
    source_bytes: &[u8],
    output_secret_form: SecretFormDescriptor,
) -> Result<SecretWrapper, Blake3BaoErrorKind> {
    let mut buf = vec![0_u8; output_secret_form.declared_byte_length()];
    if let Err(err) = squeeze_blake3_bytes(domain_tag, public_prefix, source_bytes, &mut buf) {
        buf.as_mut_slice().zeroize();
        buf.zeroize();
        return Err(err);
    }
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: output_secret_form,
        secret_bytes: buf,
    })
    .map_err(Blake3BaoErrorKind::SecretWrapper)
}

enum Blake3StreamTarget {
    DigestBytes64(HashingDigestOutputForm),
    ExpandXof(HashingXofOutputEnvelopeForm),
}

impl Blake3StreamTarget {
    const fn operation(&self) -> HashingOperationKind {
        match self {
            Self::DigestBytes64(_) => HashingOperationKind::DigestBytes64,
            Self::ExpandXof(_) => HashingOperationKind::ExpandXof,
        }
    }
}

fn compute_and_encode_output(
    domain_tag: &HashingDomainTag,
    public_prefix: Option<&[u8]>,
    source_bytes: &[u8],
    target: &Blake3StreamTarget,
) -> Result<HashingOutput, Blake3BaoErrorKind> {
    match target {
        Blake3StreamTarget::DigestBytes64(digest_form) => {
            let digest = match *digest_form {
                HashingDigestOutputForm::PublicDigest(pub_form) => {
                    let mut digest_bytes = [0_u8; BYTES64_DIGEST_BYTE_LENGTH];
                    squeeze_blake3_bytes(
                        domain_tag,
                        public_prefix,
                        source_bytes,
                        &mut digest_bytes,
                    )?;
                    let prod = HashingBytes64DigestProduct::try_new(
                        HashingBytes64DigestProductConstructorParams {
                            form: pub_form,
                            view: HashingBytes64DigestView {
                                security_tier: pub_form.security_tier,
                                customization_mode: pub_form.customization_mode,
                                digest_bytes,
                            },
                        },
                    )
                    .map_err(Blake3BaoErrorKind::HashingDeclaration)?;
                    HashingDigestOutput::PublicDigest(prod)
                }
                HashingDigestOutputForm::SecretDigest(sec_form) => {
                    let output_secret = build_secret_wrapper_from_squeeze(
                        domain_tag,
                        public_prefix,
                        source_bytes,
                        sec_form.output_secret_form,
                    )?;
                    let prod = HashingSecretXofOutputProduct::try_new(
                        HashingSecretXofOutputProductConstructorParams {
                            form: sec_form,
                            view: HashingSecretXofOutputView {
                                security_tier: sec_form.security_tier,
                                customization_mode: sec_form.customization_mode,
                                output_secret,
                            },
                        },
                    )
                    .map_err(Blake3BaoErrorKind::HashingDeclaration)?;
                    HashingDigestOutput::SecretDigest(prod)
                }
            };
            Ok(HashingOutput::DigestBytes64 { digest })
        }
        Blake3StreamTarget::ExpandXof(xof_form) => {
            let xof_output = match *xof_form {
                HashingXofOutputEnvelopeForm::PublicStream(pub_form) => {
                    let out_len = usize::try_from(pub_form.output_byte_length).map_err(|_| {
                        Blake3BaoErrorKind::OutputByteLengthOutOfRange {
                            min_bytes: 1,
                            max_bytes: crate::declaration::BLAKE3_BAO_MAX_XOF_OUTPUT_BYTES,
                            actual_bytes: usize::MAX,
                        }
                    })?;
                    let mut output_bytes = vec![0_u8; out_len];
                    squeeze_blake3_bytes(
                        domain_tag,
                        public_prefix,
                        source_bytes,
                        &mut output_bytes,
                    )?;
                    let prod = HashingXofOutputProduct::try_new(
                        HashingXofOutputProductConstructorParams {
                            form: pub_form,
                            view: HashingXofOutputView {
                                security_tier: pub_form.security_tier,
                                customization_mode: pub_form.customization_mode,
                                output_bytes,
                            },
                        },
                    )
                    .map_err(Blake3BaoErrorKind::HashingDeclaration)?;
                    HashingXofOutputEnvelope::PublicStream(prod)
                }
                HashingXofOutputEnvelopeForm::SecretStream(sec_form) => {
                    let output_secret = build_secret_wrapper_from_squeeze(
                        domain_tag,
                        public_prefix,
                        source_bytes,
                        sec_form.output_secret_form,
                    )?;
                    let prod = HashingSecretXofOutputProduct::try_new(
                        HashingSecretXofOutputProductConstructorParams {
                            form: sec_form,
                            view: HashingSecretXofOutputView {
                                security_tier: sec_form.security_tier,
                                customization_mode: sec_form.customization_mode,
                                output_secret,
                            },
                        },
                    )
                    .map_err(Blake3BaoErrorKind::HashingDeclaration)?;
                    HashingXofOutputEnvelope::SecretStream(prod)
                }
            };
            Ok(HashingOutput::ExpandXof { xof_output })
        }
    }
}

fn execute_stream_operation(
    domain_tag: &HashingDomainTag,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
    target: &Blake3StreamTarget,
) -> HashingPortReturn {
    let op = target.operation();
    let decoded_prefix = match public_prefix {
        Some(prefix_prod) => match prefix_prod.decode_receipt(DecodeHashingByteInputParams {
            accepted_form: prefix_prod.form(),
        }) {
            Ok(decoded) => Some(decoded.view.payload_bytes),
            Err(err) => {
                return Err(digest_value_refusal(
                    op,
                    Blake3BaoErrorKind::HashingDeclaration(err),
                    source_into_unconsumed(source),
                )
                .into_hashing_error());
            }
        },
        None => None,
    };

    match source {
        HashingDigestSourceInput::PublicBytes(byte_prod) => {
            let decoded = match byte_prod.decode_receipt(DecodeHashingByteInputParams {
                accepted_form: byte_prod.form(),
            }) {
                Ok(decoded) => decoded,
                Err(err) => {
                    return Err(digest_value_refusal(
                        op,
                        Blake3BaoErrorKind::HashingDeclaration(err),
                        Vec::new(),
                    )
                    .into_hashing_error());
                }
            };
            compute_and_encode_output(
                domain_tag,
                decoded_prefix.as_deref(),
                decoded.view.payload_bytes.as_slice(),
                target,
            )
            .map_err(|kind| digest_value_refusal(op, kind, Vec::new()).into_hashing_error())
        }
        HashingDigestSourceInput::SecretMaterial(secret_prod) => {
            let decoded = match secret_prod.decode_receipt(DecodeHashingSecretInputParams {
                accepted_form: secret_prod.form(),
            }) {
                Ok(decoded) => decoded,
                Err(err) => {
                    return Err(digest_value_refusal(
                        op,
                        Blake3BaoErrorKind::HashingDeclaration(err),
                        Vec::new(),
                    )
                    .into_hashing_error());
                }
            };
            compute_and_encode_output(
                domain_tag,
                decoded_prefix.as_deref(),
                decoded.view.secret_bytes.expose_secret_bytes(),
                target,
            )
            .map_err(|kind| digest_value_refusal(op, kind, Vec::new()).into_hashing_error())
        }
        HashingDigestSourceInput::SingleUseMaterial(single_use_prod) => {
            let output_result =
                match single_use_prod.decode_receipt(DecodeHashingSingleUseInputParams {
                    accepted_form: single_use_prod.form(),
                }) {
                    Ok(decoded) => compute_and_encode_output(
                        domain_tag,
                        decoded_prefix.as_deref(),
                        decoded.view.single_use_input.expose_secret_bytes(),
                        target,
                    ),
                    Err(err) => Err(Blake3BaoErrorKind::HashingDeclaration(err)),
                };

            let encoded_output = match output_result {
                Ok(output) => output,
                Err(kind) => {
                    let unconsumed = single_use_prod.into_unconsumed_single_use_wrapper();
                    return Err(
                        digest_value_refusal(op, kind, vec![unconsumed]).into_hashing_error()
                    );
                }
            };

            match single_use_prod.commit_for_output_emission() {
                Ok(_receipt) => Ok(encoded_output),
                Err(commit_error) => Err(Blake3BaoError::from_single_use_commit_error(
                    Blake3BaoSingleUseCommitErrorParams {
                        operation: op,
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        commit_error,
                    },
                )
                .into_hashing_error()),
            }
        }
    }
}

pub(super) fn execute_digest_bytes64(
    domain_tag: &HashingDomainTag,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
    expected_digest_form: HashingDigestOutputForm,
) -> HashingPortReturn {
    execute_stream_operation(
        domain_tag,
        public_prefix,
        source,
        &Blake3StreamTarget::DigestBytes64(expected_digest_form),
    )
}

pub(super) fn execute_expand_xof(
    domain_tag: &HashingDomainTag,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
    expected_xof_form: HashingXofOutputEnvelopeForm,
) -> HashingPortReturn {
    execute_stream_operation(
        domain_tag,
        public_prefix,
        source,
        &Blake3StreamTarget::ExpandXof(expected_xof_form),
    )
}
