//! Private concrete boundary translation, RAII confidential buffer scrubbing, decode-before-commit single-use
//! custody ordering, and dispatch for `DigestBytes64` and `ExpandXof` over [`crate::tree_engine`].

use hashing_port::declaration::{
    DecodeHashingByteInputParams, DecodeHashingSecretInputParams,
    DecodeHashingSingleUseInputParams, HashingByteInputProduct, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestView,
    HashingDeclarationError, HashingDigestOutput, HashingDigestOutputForm,
    HashingDigestSourceInput, HashingDomainTag, HashingInputSlot, HashingOperationKind,
    HashingOutput, HashingSecretXofOutputProduct, HashingSecretXofOutputProductConstructorParams,
    HashingSecretXofOutputView, HashingXofOutputEnvelope, HashingXofOutputEnvelopeForm,
    HashingXofOutputProduct, HashingXofOutputProductConstructorParams, HashingXofOutputView,
};
use hashing_port::port::HashingPortReturn;
use zeroize::Zeroize;

use crate::declaration::{
    AdmitCtMerkleSecretInputFormParams, AdmitCtMerkleSecretOutputFormParams,
    AdmitCtMerkleSingleUseInputFormParams, CT_MERKLE_MAX_PUBLIC_INPUT_BYTES,
    CT_MERKLE_MAX_XOF_OUTPUT_BYTES, CtMerkleDeclaration, CtMerkleSpongeMode,
};
use crate::error::{CtMerkleError, CtMerkleHashingErrorParams, CtMerkleSingleUseRecovery};
use crate::tree_engine::execute_ct_merkle_tree_engine;
use crate::tree_engine::interface::{
    CtMerkleDigestBytes64Output, CtMerkleDigestBytes64Payload, CtMerkleDigestOutputTarget,
    CtMerkleExpandXofOutput, CtMerkleExpandXofPayload, CtMerkleXofOutputTarget,
    ExecuteCtMerkleTreeEngineDeps, ExecuteCtMerkleTreeEngineParams,
    ExecuteCtMerkleTreeEnginePayload, ExecuteCtMerkleTreeEngineSuccessReturn,
};

use super::interface::{ConcreteOperationReturn, OptionalPublicPrefixReturn};

/// RAII guard scrubbing a temporary concatenated confidential `prefix || source` buffer via
/// `zeroize::Zeroize::zeroize` on every exit path.
struct ZeroizingBuffer {
    bytes: Vec<u8>,
}

impl ZeroizingBuffer {
    fn from_prefix_and_source(
        prefix: &[u8],
        source: &[u8],
        slot: HashingInputSlot,
    ) -> Result<Self, CtMerkleError> {
        let total_len = prefix.len().checked_add(source.len()).ok_or(
            CtMerkleError::PayloadExceedsCapacityCeiling {
                slot,
                max_bytes: CT_MERKLE_MAX_PUBLIC_INPUT_BYTES,
                actual_bytes: usize::MAX,
            },
        )?;
        let mut bytes = Vec::with_capacity(total_len);
        bytes.extend_from_slice(prefix);
        bytes.extend_from_slice(source);
        Ok(Self { bytes })
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        self.bytes.zeroize();
    }
}

enum SpongeRequestKind {
    DigestBytes64 {
        expected_digest_form: HashingDigestOutputForm,
        output_target: CtMerkleDigestOutputTarget,
    },
    ExpandXof {
        expected_xof_form: HashingXofOutputEnvelopeForm,
        output_target: CtMerkleXofOutputTarget,
    },
}

fn decode_optional_prefix(
    public_prefix: Option<HashingByteInputProduct>,
) -> OptionalPublicPrefixReturn {
    let Some(prefix_prod) = public_prefix else {
        return Ok(None);
    };
    let decoded = prefix_prod
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: prefix_prod.form(),
        })
        .map_err(CtMerkleError::HashingDeclaration)?;
    Ok(Some(decoded.view.payload_bytes))
}

fn run_sponge_and_encode_output(
    sponge_mode: CtMerkleSpongeMode,
    domain_tag: &[u8],
    input_bytes: &[u8],
    request_kind: &SpongeRequestKind,
) -> ConcreteOperationReturn {
    match request_kind {
        SpongeRequestKind::DigestBytes64 {
            expected_digest_form,
            output_target,
        } => {
            let engine_out = execute_ct_merkle_tree_engine(
                &ExecuteCtMerkleTreeEngineDeps {},
                ExecuteCtMerkleTreeEngineParams {},
                ExecuteCtMerkleTreeEnginePayload::DigestBytes64(CtMerkleDigestBytes64Payload {
                    sponge_mode,
                    domain_tag,
                    input_bytes,
                    output_target: *output_target,
                }),
            )?;
            let digest_out = match engine_out {
                ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(out) => out,
                #[cfg(test)]
                ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::DigestBytes64,
                        actual: HashingOperationKind::DigestBytes64,
                    });
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(_) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::DigestBytes64,
                        actual: HashingOperationKind::DigestBytes64,
                    });
                }
            };
            let digest = match (expected_digest_form, digest_out) {
                (
                    HashingDigestOutputForm::PublicDigest(pub_form),
                    CtMerkleDigestBytes64Output::PublicFixed(digest_bytes),
                ) => {
                    let prod = HashingBytes64DigestProduct::try_new(
                        HashingBytes64DigestProductConstructorParams {
                            form: *pub_form,
                            view: HashingBytes64DigestView {
                                security_tier: pub_form.security_tier,
                                customization_mode: pub_form.customization_mode,
                                digest_bytes,
                            },
                        },
                    )
                    .map_err(CtMerkleError::HashingDeclaration)?;
                    HashingDigestOutput::PublicDigest(prod)
                }
                (
                    HashingDigestOutputForm::SecretDigest(sec_form),
                    CtMerkleDigestBytes64Output::SecretWrapped(output_secret),
                ) => {
                    let prod = HashingSecretXofOutputProduct::try_new(
                        HashingSecretXofOutputProductConstructorParams {
                            form: *sec_form,
                            view: HashingSecretXofOutputView {
                                security_tier: sec_form.security_tier,
                                customization_mode: sec_form.customization_mode,
                                output_secret,
                            },
                        },
                    )
                    .map_err(CtMerkleError::HashingDeclaration)?;
                    HashingDigestOutput::SecretDigest(prod)
                }
                (
                    HashingDigestOutputForm::PublicDigest(_),
                    CtMerkleDigestBytes64Output::SecretWrapped(_),
                )
                | (
                    HashingDigestOutputForm::SecretDigest(_),
                    CtMerkleDigestBytes64Output::PublicFixed(_),
                ) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::DigestBytes64,
                        actual: HashingOperationKind::DigestBytes64,
                    });
                }
            };
            Ok(HashingOutput::DigestBytes64 { digest })
        }
        SpongeRequestKind::ExpandXof {
            expected_xof_form,
            output_target,
        } => {
            let engine_out = execute_ct_merkle_tree_engine(
                &ExecuteCtMerkleTreeEngineDeps {},
                ExecuteCtMerkleTreeEngineParams {},
                ExecuteCtMerkleTreeEnginePayload::ExpandXof(CtMerkleExpandXofPayload {
                    sponge_mode,
                    domain_tag,
                    input_bytes,
                    output_target: *output_target,
                }),
            )?;
            let xof_out = match engine_out {
                ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(out) => out,
                #[cfg(test)]
                ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::ExpandXof,
                        actual: HashingOperationKind::ExpandXof,
                    });
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::ExpandXof,
                        actual: HashingOperationKind::ExpandXof,
                    });
                }
            };
            let xof_output = match (expected_xof_form, xof_out) {
                (
                    HashingXofOutputEnvelopeForm::PublicStream(pub_form),
                    CtMerkleExpandXofOutput::PublicStream(output_bytes),
                ) => {
                    let prod = HashingXofOutputProduct::try_new(
                        HashingXofOutputProductConstructorParams {
                            form: *pub_form,
                            view: HashingXofOutputView {
                                security_tier: pub_form.security_tier,
                                customization_mode: pub_form.customization_mode,
                                output_bytes,
                            },
                        },
                    )
                    .map_err(CtMerkleError::HashingDeclaration)?;
                    HashingXofOutputEnvelope::PublicStream(prod)
                }
                (
                    HashingXofOutputEnvelopeForm::SecretStream(sec_form),
                    CtMerkleExpandXofOutput::SecretWrapped(output_secret),
                ) => {
                    let prod = HashingSecretXofOutputProduct::try_new(
                        HashingSecretXofOutputProductConstructorParams {
                            form: *sec_form,
                            view: HashingSecretXofOutputView {
                                security_tier: sec_form.security_tier,
                                customization_mode: sec_form.customization_mode,
                                output_secret,
                            },
                        },
                    )
                    .map_err(CtMerkleError::HashingDeclaration)?;
                    HashingXofOutputEnvelope::SecretStream(prod)
                }
                (
                    HashingXofOutputEnvelopeForm::PublicStream(_),
                    CtMerkleExpandXofOutput::SecretWrapped(_),
                )
                | (
                    HashingXofOutputEnvelopeForm::SecretStream(_),
                    CtMerkleExpandXofOutput::PublicStream(_),
                ) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::ExpandXof,
                        actual: HashingOperationKind::ExpandXof,
                    });
                }
            };
            Ok(HashingOutput::ExpandXof { xof_output })
        }
    }
}

fn execute_sponge_with_source(
    declaration: &CtMerkleDeclaration,
    domain_tag: &HashingDomainTag,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
    request_kind: &SpongeRequestKind,
) -> HashingPortReturn {
    let decoded_prefix = match decode_optional_prefix(public_prefix) {
        Ok(prefix) => prefix,
        Err(ct_err) => {
            return Err(ct_err.into_hashing_error(CtMerkleHashingErrorParams {
                recovery: CtMerkleSingleUseRecovery::DigestSource(source),
            }));
        }
    };
    let sponge_mode = CtMerkleSpongeMode::from_customization_mode(domain_tag.customization_mode());
    let tag_bytes = domain_tag.as_bytes();

    match source {
        HashingDigestSourceInput::PublicBytes(byte_prod) => {
            let decoded_src = match byte_prod.decode_receipt(DecodeHashingByteInputParams {
                accepted_form: byte_prod.form(),
            }) {
                Ok(decoded) => decoded,
                Err(err) => {
                    return Err(CtMerkleError::HashingDeclaration(err).into_hashing_error(
                        CtMerkleHashingErrorParams {
                            recovery: CtMerkleSingleUseRecovery::Empty,
                        },
                    ));
                }
            };
            let result = match decoded_prefix.as_deref() {
                None => run_sponge_and_encode_output(
                    sponge_mode,
                    tag_bytes,
                    decoded_src.view.payload_bytes.as_slice(),
                    request_kind,
                ),
                Some(prefix_slice) => {
                    let combined = ZeroizingBuffer::from_prefix_and_source(
                        prefix_slice,
                        decoded_src.view.payload_bytes.as_slice(),
                        HashingInputSlot::DigestSource,
                    );
                    match combined {
                        Ok(buf) => run_sponge_and_encode_output(
                            sponge_mode,
                            tag_bytes,
                            buf.as_slice(),
                            request_kind,
                        ),
                        Err(err) => Err(err),
                    }
                }
            };
            result.map_err(|ct_err| {
                ct_err.into_hashing_error(CtMerkleHashingErrorParams {
                    recovery: CtMerkleSingleUseRecovery::Empty,
                })
            })
        }
        HashingDigestSourceInput::SecretMaterial(secret_prod) => {
            if let Err(err) =
                declaration.admit_secret_input_form(AdmitCtMerkleSecretInputFormParams {
                    input_form: secret_prod.form(),
                })
            {
                return Err(CtMerkleError::Declaration(err).into_hashing_error(
                    CtMerkleHashingErrorParams {
                        recovery: CtMerkleSingleUseRecovery::Empty,
                    },
                ));
            }
            let decoded_src = match secret_prod.decode_receipt(DecodeHashingSecretInputParams {
                accepted_form: secret_prod.form(),
            }) {
                Ok(decoded) => decoded,
                Err(err) => {
                    return Err(CtMerkleError::HashingDeclaration(err).into_hashing_error(
                        CtMerkleHashingErrorParams {
                            recovery: CtMerkleSingleUseRecovery::Empty,
                        },
                    ));
                }
            };
            let secret_slice = decoded_src.view.secret_bytes.expose_secret_bytes();
            let result = match decoded_prefix.as_deref() {
                None => {
                    run_sponge_and_encode_output(sponge_mode, tag_bytes, secret_slice, request_kind)
                }
                Some(prefix_slice) => {
                    match ZeroizingBuffer::from_prefix_and_source(
                        prefix_slice,
                        secret_slice,
                        HashingInputSlot::DigestSource,
                    ) {
                        Ok(buf) => run_sponge_and_encode_output(
                            sponge_mode,
                            tag_bytes,
                            buf.as_slice(),
                            request_kind,
                        ),
                        Err(err) => Err(err),
                    }
                }
            };
            result.map_err(|ct_err| {
                ct_err.into_hashing_error(CtMerkleHashingErrorParams {
                    recovery: CtMerkleSingleUseRecovery::Empty,
                })
            })
        }
        HashingDigestSourceInput::SingleUseMaterial(single_use_prod) => {
            if let Err(err) =
                declaration.admit_single_use_input_form(AdmitCtMerkleSingleUseInputFormParams {
                    input_form: single_use_prod.form(),
                })
            {
                return Err(CtMerkleError::Declaration(err).into_hashing_error(
                    CtMerkleHashingErrorParams {
                        recovery: CtMerkleSingleUseRecovery::SingleUseProduct(single_use_prod),
                    },
                ));
            }

            let encoded_output_result = {
                match single_use_prod.decode_receipt(DecodeHashingSingleUseInputParams {
                    accepted_form: single_use_prod.form(),
                }) {
                    Err(err) => Err(CtMerkleError::HashingDeclaration(err)),
                    Ok(decoded) => {
                        let single_use_slice = decoded.view.single_use_input.expose_secret_bytes();
                        match decoded_prefix.as_deref() {
                            None => run_sponge_and_encode_output(
                                sponge_mode,
                                tag_bytes,
                                single_use_slice,
                                request_kind,
                            ),
                            Some(prefix_slice) => {
                                match ZeroizingBuffer::from_prefix_and_source(
                                    prefix_slice,
                                    single_use_slice,
                                    HashingInputSlot::DigestSource,
                                ) {
                                    Ok(buf) => run_sponge_and_encode_output(
                                        sponge_mode,
                                        tag_bytes,
                                        buf.as_slice(),
                                        request_kind,
                                    ),
                                    Err(err) => Err(err),
                                }
                            }
                        }
                    }
                }
            };

            let encoded_output = match encoded_output_result {
                Ok(output) => output,
                Err(ct_err) => {
                    return Err(ct_err.into_hashing_error(CtMerkleHashingErrorParams {
                        recovery: CtMerkleSingleUseRecovery::SingleUseProduct(single_use_prod),
                    }));
                }
            };

            match single_use_prod.commit_for_output_emission() {
                Ok(_receipt) => Ok(encoded_output),
                Err(commit_err) => {
                    let reason = commit_err.reason;
                    let unconsumed = commit_err.into_unconsumed();
                    Err(CtMerkleError::HashingDeclaration(
                        HashingDeclarationError::SingleUseWrapper(reason),
                    )
                    .into_hashing_error(CtMerkleHashingErrorParams {
                        recovery: CtMerkleSingleUseRecovery::UnconsumedWrapper(unconsumed),
                    }))
                }
            }
        }
    }
}

pub(super) fn execute_digest_bytes64(
    declaration: &CtMerkleDeclaration,
    domain_tag: &HashingDomainTag,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
    expected_digest_form: HashingDigestOutputForm,
) -> HashingPortReturn {
    let output_target = match expected_digest_form {
        HashingDigestOutputForm::PublicDigest(_) => CtMerkleDigestOutputTarget::PublicFixed,
        HashingDigestOutputForm::SecretDigest(sec_form) => {
            match declaration.admit_secret_output_form(AdmitCtMerkleSecretOutputFormParams {
                operation_kind: HashingOperationKind::DigestBytes64,
                output_form: sec_form,
            }) {
                Ok(output_secret_form) => {
                    CtMerkleDigestOutputTarget::SecretWrapped { output_secret_form }
                }
                Err(err) => {
                    return Err(CtMerkleError::Declaration(err).into_hashing_error(
                        CtMerkleHashingErrorParams {
                            recovery: CtMerkleSingleUseRecovery::DigestSource(source),
                        },
                    ));
                }
            }
        }
    };
    let request_kind = SpongeRequestKind::DigestBytes64 {
        expected_digest_form,
        output_target,
    };
    execute_sponge_with_source(
        declaration,
        domain_tag,
        public_prefix,
        source,
        &request_kind,
    )
}

pub(super) fn execute_expand_xof(
    declaration: &CtMerkleDeclaration,
    domain_tag: &HashingDomainTag,
    public_prefix: Option<HashingByteInputProduct>,
    source: HashingDigestSourceInput,
    expected_xof_form: HashingXofOutputEnvelopeForm,
) -> HashingPortReturn {
    let output_target = match expected_xof_form {
        HashingXofOutputEnvelopeForm::PublicStream(pub_form) => {
            let Ok(output_byte_length) = usize::try_from(pub_form.output_byte_length) else {
                return Err(CtMerkleError::XofOutputLengthOutOfRange {
                    min_bytes: 1,
                    max_bytes: CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
                    actual_bytes: usize::MAX,
                }
                .into_hashing_error(CtMerkleHashingErrorParams {
                    recovery: CtMerkleSingleUseRecovery::DigestSource(source),
                }));
            };
            CtMerkleXofOutputTarget::PublicStream { output_byte_length }
        }
        HashingXofOutputEnvelopeForm::SecretStream(sec_form) => {
            match declaration.admit_secret_output_form(AdmitCtMerkleSecretOutputFormParams {
                operation_kind: HashingOperationKind::ExpandXof,
                output_form: sec_form,
            }) {
                Ok(output_secret_form) => {
                    CtMerkleXofOutputTarget::SecretWrapped { output_secret_form }
                }
                Err(err) => {
                    return Err(CtMerkleError::Declaration(err).into_hashing_error(
                        CtMerkleHashingErrorParams {
                            recovery: CtMerkleSingleUseRecovery::DigestSource(source),
                        },
                    ));
                }
            }
        }
    };
    let request_kind = SpongeRequestKind::ExpandXof {
        expected_xof_form,
        output_target,
    };
    execute_sponge_with_source(
        declaration,
        domain_tag,
        public_prefix,
        source,
        &request_kind,
    )
}
