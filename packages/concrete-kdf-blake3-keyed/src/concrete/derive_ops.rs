//! Private `BLAKE3` keyed key-schedule and XOF expansion, secret and piece-group key target
//! output construction, and post-construction single-use primary-key commit helpers for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use kdf_port::declaration::{KdfContextKind, KdfDomainProfile, KdfOutputFormDescriptor};
use kdf_port::error::{KdfUnconsumedInputs, KdfUnconsumedKeyInput};
use kdf_port::port::{KdfKeyInput, KdfOutput};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleAndKeyFormsError, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParams, PieceGroupKeyView, SingleUsePieceGroupKeyProduct,
    SingleUsePieceGroupKeyProductConstructorParams,
};
use zeroize::Zeroizing;

use crate::error::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfFailureDetail,
};

use super::framing::map_codec_error_reason;
use super::interface::{
    BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT, BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
    BLAKE3_KEYED_SUBKEY_BYTES, DecodedPieceGroupBinding, FramedPrimaryKey, InternalCommitReturn,
    InternalDerivedBytesReturn, InternalOutputBuildReturn, PrimaryKeyCommitFailure,
};

fn map_capsule_output_error(err: CapsuleAndKeyFormsError) -> Blake3KeyedKdfFailureDetail {
    match err {
        CapsuleAndKeyFormsError::SecretWrapper(source) => {
            Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source }
        }
        CapsuleAndKeyFormsError::SingleUseWrapper(source) => {
            Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody { source }
        }
        CapsuleAndKeyFormsError::ZeroPieceGroupKey => {
            Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed {
                expected_bytes: AES_256_PIECE_GROUP_KEY_BYTES,
                actual_bytes: 0_usize,
            }
        }
        CapsuleAndKeyFormsError::PieceGroupKeyByteLengthMismatch {
            expected_bytes,
            actual_bytes,
        } => Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed {
            expected_bytes,
            actual_bytes,
        },
        CapsuleAndKeyFormsError::CanonicalCodec(codec_err) => {
            Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                stage: Blake3KeyedFramingStage::OutputDescriptor,
                reason: map_codec_error_reason(&codec_err),
                actual_bytes: AES_256_PIECE_GROUP_KEY_BYTES,
                max_bytes: BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
            }
        }
        CapsuleAndKeyFormsError::DeploymentIdentity(_)
        | CapsuleAndKeyFormsError::PieceGeometry(_)
        | CapsuleAndKeyFormsError::CredentialForms(_)
        | CapsuleAndKeyFormsError::EmptyProductEncoding
        | CapsuleAndKeyFormsError::UnsupportedEncodingVersion { .. }
        | CapsuleAndKeyFormsError::UnknownIdentifierName { .. }
        | CapsuleAndKeyFormsError::UnknownWireCode { .. }
        | CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination { .. }
        | CapsuleAndKeyFormsError::DigestContextExceedsMaximum { .. }
        | CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow { .. }
        | CapsuleAndKeyFormsError::CapsuleFormMismatch { .. }
        | CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch { .. }
        | CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch { .. }
        | CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch { .. }
        | CapsuleAndKeyFormsError::SidecarEntryFormMismatch { .. }
        | CapsuleAndKeyFormsError::CredentialFormMismatch { .. }
        | CapsuleAndKeyFormsError::IdentityScopeMismatch { .. }
        | CapsuleAndKeyFormsError::WrapSuiteMismatch { .. }
        | CapsuleAndKeyFormsError::CounterLayoutMismatch { .. }
        | CapsuleAndKeyFormsError::ZeroCapsuleComponent
        | CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding
        | CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey
        | CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch { .. }
        | CapsuleAndKeyFormsError::EncapsulatedKeyByteLengthMismatch { .. }
        | CapsuleAndKeyFormsError::ZeroEncapsulatedKey
        | CapsuleAndKeyFormsError::PieceGroupKeyMaterialMismatch { .. } => {
            Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                stage: Blake3KeyedFramingStage::OutputDescriptor,
                reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                actual_bytes: AES_256_PIECE_GROUP_KEY_BYTES,
                max_bytes: BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
            }
        }
    }
}

/// Extracts a `Zeroizing<[u8; 32]>` `BLAKE3` keyed subkey via `blake3::derive_key` and expands
/// `requested_output_bytes` via `Zeroizing<blake3::Hasher::new_keyed>` over all three canonical
/// frames in fixed order (`DomainCustomization`, `PublicTranscript`, `OutputDescriptor`).
pub(super) fn derive_keyed_xof_bytes(
    framed_primary_key: &FramedPrimaryKey,
    domain_frame: &[u8],
    public_transcript_frame: &[u8],
    output_descriptor_frame: &[u8],
    requested_output_bytes: usize,
) -> InternalDerivedBytesReturn {
    let subkey: Zeroizing<[u8; BLAKE3_KEYED_SUBKEY_BYTES]> = Zeroizing::new(blake3::derive_key(
        BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT,
        &framed_primary_key.framed_bytes,
    ));
    let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(&subkey));
    hasher.update(domain_frame);
    hasher.update(public_transcript_frame);
    hasher.update(output_descriptor_frame);
    let mut derived = Zeroizing::new(vec![0_u8; requested_output_bytes]);
    let mut reader = Zeroizing::new(hasher.finalize_xof());
    reader.fill(&mut derived);
    if derived.len() != requested_output_bytes {
        return Err(Blake3KeyedKdfFailureDetail::KeyMaterialScheduleFailed {
            expected_bytes: requested_output_bytes,
            actual_bytes: derived.len(),
        });
    }
    Ok(derived)
}

/// Constructs the target `KdfOutput` secret wrapper or piece-group key product before committing
/// single-use inputs.
pub(super) fn build_target_output(
    domain_profile: KdfDomainProfile,
    output_form: KdfOutputFormDescriptor,
    context_kind: KdfContextKind,
    piece_group_binding: Option<DecodedPieceGroupBinding>,
    mut derived_bytes: Zeroizing<Vec<u8>>,
) -> InternalOutputBuildReturn {
    match output_form {
        KdfOutputFormDescriptor::MultiUseSecret { secret_form } => {
            let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|source| Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source })?;
            Ok(KdfOutput::MultiUseSecret(wrapper))
        }
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => {
            let Some(secret_form) = single_use_form.secret_form() else {
                return Err(Blake3KeyedKdfFailureDetail::DomainProfileRefused { domain_profile });
            };
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|source| Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source })?;
            let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: single_use_form,
                material: SingleUseMaterial::Secret(secret),
            })
            .map_err(|source| Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody { source })?;
            Ok(KdfOutput::SingleUseSecret(single_use))
        }
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form,
        } => {
            let Some(binding) = piece_group_binding else {
                return Err(Blake3KeyedKdfFailureDetail::ContextKindRefused { context_kind });
            };
            let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                },
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|source| Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source })?;
            let product = PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
                form_descriptor: piece_group_key_form,
                view: PieceGroupKeyView {
                    deployment_id: binding.deployment_id,
                    group_index: binding.group_index,
                    counter_layout: binding.counter_layout,
                    key_material,
                },
            })
            .map_err(map_capsule_output_error)?;
            Ok(KdfOutput::MultiUsePieceGroupKey(product))
        }
        KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form,
        } => {
            let Some(binding) = piece_group_binding else {
                return Err(Blake3KeyedKdfFailureDetail::ContextKindRefused { context_kind });
            };
            let key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                },
                secret_bytes: std::mem::take(&mut *derived_bytes),
            })
            .map_err(|source| Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source })?;
            let product = SingleUsePieceGroupKeyProduct::try_new(
                SingleUsePieceGroupKeyProductConstructorParams {
                    form_descriptor: piece_group_key_form,
                    view: PieceGroupKeyView {
                        deployment_id: binding.deployment_id,
                        group_index: binding.group_index,
                        counter_layout: binding.counter_layout,
                        key_material,
                    },
                },
            )
            .map_err(map_capsule_output_error)?;
            Ok(KdfOutput::SingleUsePieceGroupKey(product))
        }
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => {
            Err(Blake3KeyedKdfFailureDetail::DomainProfileRefused { domain_profile })
        }
    }
}

/// Commits any single-use primary key input under `SingleUseCommitMode::OutputEmission`, or drops
/// multi-use inputs with zeroize-on-drop, returning unconsumed single-use material by move on
/// commit refusal.
pub(super) fn commit_primary_key_input(primary_key: KdfKeyInput) -> InternalCommitReturn {
    let commit_params = SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    };
    match primary_key {
        KdfKeyInput::MultiUseSecret(_) | KdfKeyInput::MultiUseEncapsulatedKey(_) => Ok(()),
        KdfKeyInput::SingleUseSecret(wrapper) => match wrapper.commit(commit_params) {
            Ok(_receipt) => Ok(()),
            Err(commit_err) => {
                let source = commit_err.reason;
                let unconsumed = commit_err.into_unconsumed();
                Err(Box::new(PrimaryKeyCommitFailure {
                    detail: Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody { source },
                    unconsumed_inputs: KdfUnconsumedInputs {
                        primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(unconsumed)),
                        secondary_key: None,
                    },
                }))
            }
        },
        KdfKeyInput::SingleUseEncapsulatedKey(product) => match product.commit(commit_params) {
            Ok(_receipt) => Ok(()),
            Err(commit_err) => {
                let detail = map_capsule_output_error(commit_err.reason().clone());
                let unconsumed = commit_err.into_unconsumed();
                Err(Box::new(PrimaryKeyCommitFailure {
                    detail,
                    unconsumed_inputs: KdfUnconsumedInputs {
                        primary_key: Some(KdfUnconsumedKeyInput::EncapsulatedKey(unconsumed)),
                        secondary_key: None,
                    },
                }))
            }
        },
    }
}
