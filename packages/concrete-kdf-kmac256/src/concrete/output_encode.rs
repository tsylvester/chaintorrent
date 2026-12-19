//! Target [`kdf_port::port::KdfOutput`] encoding with inherited provenance and post-encode single-use `OutputEmission` commit discipline for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use kdf_port::declaration::{
    KdfDeclarationError, KdfInputSlot, KdfOutputFormDescriptor, KdfOutputKind,
};
use kdf_port::error::{KdfUnconsumedInputs, KdfUnconsumedKeyInput};
use kdf_port::port::{KdfInput, KdfKeyInput, KdfOutput};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, EncapsulatedKeyFormDescriptor, EncapsulatedKeyProduct,
    EncapsulatedKeyProductConstructorParams, EncapsulatedKeyView, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParams, PieceGroupKeyView, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams, SingleUsePieceGroupKeyProduct,
    SingleUsePieceGroupKeyProductConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use tiny_keccak::{Hasher, Kmac};

use crate::error::Kmac256Error;

use super::interface::{
    EncodeTargetOutputParams, InternalCommitInputsReturn, InternalCommitKeyReturn,
    InternalDigestReturn, InternalKdfOutputReturn, SingleUseCommitFailure,
    SingleUseKeyCommitFailure, ZeroizedSecretBytes,
};

const PUBLIC_PARAM_SET_DIGEST_KEY: &[u8] =
    b"chaintorrent.concrete-kdf-kmac256.public-param-set-digest.key.v1";
const PUBLIC_PARAM_SET_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.concrete-kdf-kmac256.public-param-set-digest.v1";

fn derive_public_transcript_parameter_set_digest(
    encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    customization_bytes: &[u8],
    public_context_bytes: &[u8],
    output_kind: KdfOutputKind,
) -> InternalDigestReturn {
    let mut kmac = Kmac::v256(
        PUBLIC_PARAM_SET_DIGEST_KEY,
        PUBLIC_PARAM_SET_DIGEST_CUSTOMIZATION,
    );
    kmac.update(&[encapsulated_key_form.wire_code()]);
    let custom_len_bytes = u64::try_from(customization_bytes.len())
        .unwrap_or(u64::MAX)
        .to_be_bytes();
    kmac.update(&custom_len_bytes);
    kmac.update(customization_bytes);
    let ctx_len_bytes = u64::try_from(public_context_bytes.len())
        .unwrap_or(u64::MAX)
        .to_be_bytes();
    kmac.update(&ctx_len_bytes);
    kmac.update(public_context_bytes);
    let mut digest_bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
    kmac.finalize(&mut digest_bytes);
    if digest_bytes.iter().all(|&byte| byte == 0_u8) {
        digest_bytes[0] = 0x01_u8;
    }
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: digest_bytes,
        },
    })
    .map_err(|err| Kmac256Error::OutputEncode {
        output_kind,
        source: Box::new(err),
    })
}

fn resolve_encapsulated_key_digest(
    encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    customization_bytes: &[u8],
    public_context_bytes: &[u8],
    context_digest: Option<ParameterSetDigest>,
    primary_key_digest: Option<ParameterSetDigest>,
    output_kind: KdfOutputKind,
) -> InternalDigestReturn {
    if let Some(digest) = context_digest {
        return Ok(digest);
    }
    if let Some(digest) = primary_key_digest {
        return Ok(digest);
    }
    derive_public_transcript_parameter_set_digest(
        encapsulated_key_form,
        customization_bytes,
        public_context_bytes,
        output_kind,
    )
}

pub(super) fn encode_target_output(
    encode_params: EncodeTargetOutputParams<'_>,
    mut derived_bytes: ZeroizedSecretBytes,
) -> InternalKdfOutputReturn {
    let target_form = encode_params.port_params.target_output_form();
    let output_kind = target_form.kind();

    match target_form {
        KdfOutputFormDescriptor::MultiUseSecret { secret_form } => {
            let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            Ok(KdfOutput::MultiUseSecret(wrapper))
        }
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
            let secret_form = match single_use_form {
                SingleUseFormDescriptor::Unscoped { secret_form }
                | SingleUseFormDescriptor::AssetScoped { secret_form }
                | SingleUseFormDescriptor::EntitlementScoped { secret_form } => secret_form,
                SingleUseFormDescriptor::PublicUnscoped { .. } => {
                    return Err(Kmac256Error::OutputEncode {
                        output_kind,
                        source: Box::new(KdfDeclarationError::PublicSingleUseOutputForbidden),
                    });
                }
            };
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: single_use_form,
                material: SingleUseMaterial::Secret(secret),
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            Ok(KdfOutput::SingleUseSecret(wrapper))
        }
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form,
        } => {
            let Some(provenance) = encode_params.piece_group_provenance else {
                return Err(Kmac256Error::OutputEncode {
                    output_kind,
                    source: Box::new(KdfDeclarationError::ProfileOutputFormIncompatible {
                        domain_profile: encode_params.port_params.domain_profile(),
                        output_kind,
                        output_bytes: derived_bytes.len(),
                    }),
                });
            };
            let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                },
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            let product = PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
                form_descriptor: piece_group_key_form,
                view: PieceGroupKeyView {
                    deployment_id: provenance.deployment_id,
                    group_index: provenance.group_index,
                    counter_layout: provenance.counter_layout,
                    key_material,
                },
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            Ok(KdfOutput::MultiUsePieceGroupKey(product))
        }
        KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form,
        } => {
            let Some(provenance) = encode_params.piece_group_provenance else {
                return Err(Kmac256Error::OutputEncode {
                    output_kind,
                    source: Box::new(KdfDeclarationError::ProfileOutputFormIncompatible {
                        domain_profile: encode_params.port_params.domain_profile(),
                        output_kind,
                        output_bytes: derived_bytes.len(),
                    }),
                });
            };
            let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                },
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            let product = SingleUsePieceGroupKeyProduct::try_new(
                SingleUsePieceGroupKeyProductConstructorParams {
                    form_descriptor: piece_group_key_form,
                    view: PieceGroupKeyView {
                        deployment_id: provenance.deployment_id,
                        group_index: provenance.group_index,
                        counter_layout: provenance.counter_layout,
                        key_material,
                    },
                },
            )
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            Ok(KdfOutput::SingleUsePieceGroupKey(product))
        }
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form,
        } => {
            let parameter_set_digest = resolve_encapsulated_key_digest(
                encapsulated_key_form,
                encode_params.port_params.effective_customization_bytes(),
                encode_params.public_context_bytes,
                encode_params.context_digest,
                encode_params.primary_key_digest,
                output_kind,
            )?;
            let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: derived_bytes.len(),
                },
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            let product =
                EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
                    form_descriptor: encapsulated_key_form,
                    view: EncapsulatedKeyView {
                        form_descriptor: encapsulated_key_form,
                        parameter_set_digest,
                        key_material,
                    },
                })
                .map_err(|err| Kmac256Error::OutputEncode {
                    output_kind,
                    source: Box::new(err),
                })?;
            Ok(KdfOutput::MultiUseEncapsulatedKey(product))
        }
        KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form,
        } => {
            let parameter_set_digest = resolve_encapsulated_key_digest(
                encapsulated_key_form,
                encode_params.port_params.effective_customization_bytes(),
                encode_params.public_context_bytes,
                encode_params.context_digest,
                encode_params.primary_key_digest,
                output_kind,
            )?;
            let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: derived_bytes.len(),
                },
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            let product = SingleUseEncapsulatedKeyProduct::try_new(
                SingleUseEncapsulatedKeyProductConstructorParams {
                    form_descriptor: encapsulated_key_form,
                    view: EncapsulatedKeyView {
                        form_descriptor: encapsulated_key_form,
                        parameter_set_digest,
                        key_material,
                    },
                },
            )
            .map_err(|err| Kmac256Error::OutputEncode {
                output_kind,
                source: Box::new(err),
            })?;
            Ok(KdfOutput::SingleUseEncapsulatedKey(product))
        }
    }
}

fn commit_single_use_key(slot: KdfInputSlot, key: KdfKeyInput) -> InternalCommitKeyReturn {
    let commit_params = SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    };
    match key {
        KdfKeyInput::MultiUseSecret(_) | KdfKeyInput::MultiUseEncapsulatedKey(_) => Ok(()),
        KdfKeyInput::SingleUseSecret(wrapper) => match wrapper.commit(commit_params) {
            Ok(_) => Ok(()),
            Err(commit_err) => Err(Box::new(SingleUseKeyCommitFailure {
                error: Kmac256Error::InputDecode {
                    slot,
                    source: Box::new(commit_err.reason),
                },
                unconsumed_key: Some(KdfUnconsumedKeyInput::SecretMaterial(commit_err.unconsumed)),
            })),
        },
        KdfKeyInput::SingleUseEncapsulatedKey(product) => match product.commit(commit_params) {
            Ok(_) => Ok(()),
            Err(commit_err) => {
                let reason = commit_err.reason().clone();
                let unconsumed = commit_err.into_unconsumed();
                Err(Box::new(SingleUseKeyCommitFailure {
                    error: Kmac256Error::InputDecode {
                        slot,
                        source: Box::new(reason),
                    },
                    unconsumed_key: Some(KdfUnconsumedKeyInput::EncapsulatedKey(unconsumed)),
                }))
            }
        },
    }
}

pub(super) fn commit_single_use_inputs(input: KdfInput) -> InternalCommitInputsReturn {
    let KdfInput {
        primary_key,
        secondary_key,
        derivation_context: _,
    } = input;

    if let Err(failure) = commit_single_use_key(KdfInputSlot::PrimaryKey, primary_key) {
        let SingleUseKeyCommitFailure {
            error,
            unconsumed_key: recovered_primary,
        } = *failure;
        return Err(Box::new(SingleUseCommitFailure {
            error,
            unconsumed_inputs: KdfUnconsumedInputs {
                primary_key: recovered_primary,
                secondary_key: secondary_key.and_then(KdfKeyInput::into_unconsumed_key_input),
            },
        }));
    }

    if let Some(secondary) = secondary_key
        && let Err(failure) = commit_single_use_key(KdfInputSlot::SecondaryKey, secondary)
    {
        let SingleUseKeyCommitFailure {
            error,
            unconsumed_key: recovered_secondary,
        } = *failure;
        return Err(Box::new(SingleUseCommitFailure {
            error,
            unconsumed_inputs: KdfUnconsumedInputs {
                primary_key: None,
                secondary_key: recovered_secondary,
            },
        }));
    }

    Ok(())
}
